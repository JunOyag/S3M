//! Serveur du canal d'administration — id `deploiement.appairage-admin`.
//! Réf. spec : docs/07-deploiement/appairage-admin.md. Mode temporaire :
//! appairage SPAKE2 par code ; mode définitif : TOTP (RFC 6238) ou clé de
//! sécurité (`securite.mfa#noeud`). Les
//! opérations `status` et `action` sont celles du dashboard local.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use hmac::{Hmac, Mac};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{identity, mdns, tcp, yamux, Multiaddr, PeerId, StreamProtocol};
use s3m_protocol::admin::{
    confirm_mac, pake_finish, pake_start, AdminRequest, AdminResponse, Side, MODE_LOCKED, MODE_NODE, MODE_SETUP,
    VERSION,
};
use s3m_protocol::mfa::{action_binding, assertion_of, binding, Assertion, ASSERTION_FIELD, CODE_FIELD, LOGIN};
use s3m_protocol::phrase_backup;
use sha1::Sha1;

use crate::local_http::{ActionFn, StatusFn};

/// Pas TOTP (s).
pub const TOTP_STEP: u64 = 30;
/// Expiration d'une session inactive.
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// Échecs tolérés par adresse avant blocage.
pub const MAX_FAILURES: u32 = 5;
/// Échecs tolérés par jour pour l'ensemble des adresses jamais connectées.
pub const MAX_STRANGER_FAILURES: u32 = 100;
/// Durée du décompte ci-dessus, et d'oubli des échecs d'une adresse.
const FAILURE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// Adresses connectées retenues au plus.
const MAX_KNOWN: usize = 64;
/// Appairages commencés au plus.
const MAX_PAKES: usize = 64;
const TOO_MANY: &str = "trop d'essais : réessayez plus tard";
/// Actions réservées au dashboard local.
pub const LOCAL_ONLY: &[&str] = &[
    "show_totp",
    "regenerate_totp",
    "vault_plain",
    "mfa_challenge",
    "key_challenge",
    s3m_protocol::phrase_proof::OPEN_ACTION,
    phrase_backup::SHOW,
    phrase_backup::VERIFY,
    phrase_backup::VERIFY_WHOLE,
    phrase_backup::REMINDER,
    "add_security_key",
    "remove_security_key",
];
/// Actions qui exigent un nouveau facteur (code 2FA ou clé de sécurité) par ce
/// canal, session ouverte ou non ; le tableau de bord local ne le demande pas.
pub const REMOTE_CODE: &[&str] = &["restart_node"];

/// Facteur obligatoire des actions de [`REMOTE_CODE`], dans l'état envoyé à
/// distance : code (`code`), clé de sécurité (`key`), l'un ou l'autre.
fn add_remote_code(status: &mut serde_json::Value, code: bool, key: bool) {
    let Some(actions) = status.get_mut("actions").and_then(serde_json::Value::as_array_mut) else {
        return;
    };
    for a in actions {
        if !a["nom"].as_str().is_some_and(|n| REMOTE_CODE.contains(&n)) {
            continue;
        }
        if key {
            a["mfa"] = serde_json::json!({ "key": true, "only": !code });
        }
        if !code {
            continue;
        }
        a["champs"] = serde_json::json!([CODE_FIELD]);
        a["types"] = serde_json::json!({ CODE_FIELD: "secret" });
        a["formats"] = serde_json::json!({ CODE_FIELD: s3m_protocol::code_2fa::format(false, false) });
        a["aide"] = serde_json::json!({ CODE_FIELD:
            "Demandé à distance seulement : code à 6 chiffres de votre application d'authentification. Le code qui a servi à vous connecter n'est plus accepté : attendez le suivant." });
    }
}

/// HOTP (RFC 4226) sur HMAC-SHA1, `digits` chiffres.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("toute longueur");
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let v = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    v % 10u32.pow(digits)
}

/// URI d'enrôlement (`otpauth://`) du secret TOTP.
pub fn otpauth_uri(secret: &[u8], node_id: &[u8; 32]) -> String {
    format!(
        "otpauth://totp/S3m:{}?secret={}&issuer=S3m&algorithm=SHA1&digits=6&period={TOTP_STEP}",
        &hex::encode(node_id)[..8],
        s3m_core::identity_derivation::base32_encode(secret)
    )
}

/// QR code SVG d'un texte (correction d'erreur M).
pub fn qr_svg(text: &str) -> String {
    match qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M) {
        Ok(c) => c
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(220, 220)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

const NO_KEY: &str = "aucune clé de sécurité enregistrée sur ce Nœud";
const KEY_ONLY: &str = "ce Nœud n'accepte pas de code : utilisez votre clé de sécurité";

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Secret TOTP courant (`None` : administration à distance impossible).
pub type SecretFn = Arc<dyn Fn() -> Option<[u8; 20]> + Send + Sync>;
/// Essai de la phrase de passe ; `Err(None)` : phrase incorrecte.
pub type UnlockFn = Arc<dyn Fn(&str) -> Result<(), Option<String>> + Send + Sync>;

/// Clés de sécurité de l'opérateur, tenues par le Nœud ; `peer` : client du
/// canal.
pub trait OperatorKeys: Send + Sync {
    /// Identifiants des clés enregistrées.
    fn credentials(&self) -> Vec<Vec<u8>>;
    /// Nouveau défi : `(nonce, échéance)`.
    fn challenge(&self, peer: &[u8], op: &str, binding: [u8; 32], now: u64) -> Result<([u8; 32], u64), String>;
    /// Vérifie la réponse d'une clé et consomme le défi.
    fn verify(&self, peer: &[u8], op: &str, binding: [u8; 32], a: &Assertion, now: u64) -> Result<(), String>;
    /// Action critique autorisée par la réponse d'une clé, dans `body`.
    fn act(&self, peer: &[u8], name: &str, body: serde_json::Value) -> Result<serde_json::Value, String>;
}

/// Mode du serveur.
#[derive(Clone)]
pub enum Mode {
    /// Identité temporaire : appairage par code.
    Setup { code: String },
    /// Identité définitive : TOTP ou clé de sécurité ; `unlock` : `PeerId`
    /// de déverrouillage annoncé au client.
    Node { secret: SecretFn, keys: Option<Arc<dyn OperatorKeys>>, unlock: Option<String> },
    /// Nœud verrouillé, sous sa clé de déverrouillage : seule la phrase de
    /// passe est acceptée (`deploiement.packaging#coffre-local`).
    Locked { unlock: UnlockFn },
}

/// Facteur qui a ouvert une session ; retiré ou remplacé, elle se ferme.
enum Opened {
    Pairing,
    Code([u8; 20]),
    Key(Vec<u8>),
}

struct Session {
    peer: PeerId,
    last: Instant,
    by: Opened,
}

/// Auteur d'une requête : identité de sa connexion, adresse d'où elle vient.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub peer: PeerId,
    pub ip: IpAddr,
}

struct Failures {
    count: u32,
    last: Instant,
    until: Option<Instant>,
}

/// Essais limités (`deploiement.appairage-admin#canal`), par adresse : une
/// identité de pair se fabrique à volonté, elle ne compte pas.
#[derive(Default)]
struct Tries {
    sources: HashMap<IpAddr, Failures>,
    /// Adresses qui ont réussi à se connecter, la plus récente en dernier.
    known: Vec<IpAddr>,
    /// Échecs des autres adresses depuis le début du décompte.
    strangers: u32,
    since: Option<Instant>,
}

/// Unité de décompte : l'adresse IPv4, le réseau /64 en IPv6.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

impl Tries {
    fn blocked(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = source_of(ip);
        let own = self.sources.get(&ip).and_then(|f| f.until).is_some_and(|t| now < t);
        let all = self.strangers >= MAX_STRANGER_FAILURES
            && self.since.is_some_and(|t| now.saturating_duration_since(t) < FAILURE_WINDOW)
            && !self.known.contains(&ip);
        own || all
    }

    fn failed(&mut self, ip: IpAddr, now: Instant) {
        let ip = source_of(ip);
        self.sources.retain(|_, f| now.saturating_duration_since(f.last) < FAILURE_WINDOW);
        let f = self.sources.entry(ip).or_insert(Failures { count: 0, last: now, until: None });
        f.count += 1;
        f.last = now;
        if f.count >= MAX_FAILURES {
            let n = (f.count - MAX_FAILURES).min(6);
            f.until = Some(now + Duration::from_secs((60u64 << n).min(3600)));
        }
        if !self.known.contains(&ip) {
            if self.since.is_none_or(|t| now.saturating_duration_since(t) >= FAILURE_WINDOW) {
                (self.since, self.strangers) = (Some(now), 0);
            }
            self.strangers += 1;
        }
    }

    fn succeeded(&mut self, ip: IpAddr) {
        let ip = source_of(ip);
        self.sources.remove(&ip);
        self.known.retain(|k| *k != ip);
        self.known.push(ip);
        if self.known.len() > MAX_KNOWN {
            self.known.remove(0);
        }
    }
}

/// Règles d'authentification, indépendantes du transport (testables).
pub struct Auth {
    mode: Mode,
    node_peer: PeerId,
    pakes: HashMap<PeerId, Vec<u8>>,
    sessions: HashMap<String, Session>,
    tries: Tries,
    last_step: u64,
    /// Points de la carte du monde (opération `map`), si exposée.
    map: Option<StatusFn>,
}

impl Auth {
    pub fn new(mode: Mode, node_peer: PeerId) -> Self {
        Self {
            mode,
            node_peer,
            pakes: HashMap::new(),
            sessions: HashMap::new(),
            tries: Tries::default(),
            last_step: 0,
            map: None,
        }
    }

    /// Expose la carte du monde (opération `map`).
    pub fn with_map(mut self, map: Option<StatusFn>) -> Self {
        self.map = map;
        self
    }

    fn fail(&mut self, from: Caller, now: Instant) -> AdminResponse {
        self.tries.failed(from.ip, now);
        AdminResponse::Error("authentification refusée".into())
    }

    fn open(&mut self, from: Caller, by: Opened, now: Instant) -> String {
        self.tries.succeeded(from.ip);
        let mut t = [0u8; 32];
        getrandom::getrandom(&mut t).expect("aléa système");
        let token = hex::encode(t);
        self.sessions.insert(
            token.clone(),
            Session {
                peer: from.peer,
                last: now,
                by,
            },
        );
        token
    }

    /// Code TOTP valide (fenêtre ±1 pas), jamais deux fois le même pas.
    fn totp_ok(&mut self, secret: &[u8; 20], code: &str, unix: u64) -> bool {
        let Some(c) = s3m_protocol::code_2fa::totp(code).and_then(|c| c.parse::<u32>().ok()) else {
            return false;
        };
        let step = unix / TOTP_STEP;
        match [step.wrapping_sub(1), step, step + 1]
            .into_iter()
            .find(|s| *s > self.last_step && hotp(secret, *s, 6) == c)
        {
            Some(s) => {
                self.last_step = s;
                true
            }
            None => false,
        }
    }

    /// Nouveau facteur exigé par une action de [`REMOTE_CODE`] ; les codes
    /// essayés comptent avec ceux de la connexion.
    fn check_action_code(&mut self, from: Caller, name: &str, body: &serde_json::Value, now: Instant, unix: u64) -> Result<(), String> {
        if let Some(a) = assertion_of(body)? {
            let keys = self.keys().ok_or(NO_KEY)?;
            return keys.verify(&from.peer.to_bytes(), name, action_binding(name, body), &a, unix);
        }
        if self.tries.blocked(from.ip, now) {
            return Err(TOO_MANY.into());
        }
        let code = body.get(CODE_FIELD).and_then(serde_json::Value::as_str).unwrap_or("");
        // Pas un code (champ vide, faute de frappe) : essai non compté.
        if s3m_protocol::code_2fa::totp(code).is_none() {
            return Err(s3m_protocol::code_2fa::TOTP_EXPECTED.into());
        }
        let secret = self.current_secret().ok_or(KEY_ONLY)?;
        if !self.totp_ok(&secret, code, unix) {
            self.tries.failed(from.ip, now);
            return Err("code 2FA invalide ou déjà utilisé".into());
        }
        self.tries.succeeded(from.ip);
        Ok(())
    }

    fn current_secret(&self) -> Option<[u8; 20]> {
        match &self.mode {
            Mode::Node { secret, .. } => secret(),
            _ => None,
        }
    }

    fn keys(&self) -> Option<Arc<dyn OperatorKeys>> {
        match &self.mode {
            Mode::Node { keys, .. } => keys.clone().filter(|k| !k.credentials().is_empty()),
            _ => None,
        }
    }

    /// Le facteur qui a ouvert la session est toujours en vigueur.
    fn still_open(&self, by: &Opened) -> bool {
        match by {
            Opened::Pairing => matches!(self.mode, Mode::Setup { .. }),
            Opened::Code(s) => self.current_secret().as_ref() == Some(s),
            Opened::Key(id) => self.keys().is_some_and(|k| k.credentials().contains(id)),
        }
    }

    /// Traite une requête de `from` ; `unix` = heure courante (TOTP).
    pub fn handle(
        &mut self,
        from: Caller,
        req: AdminRequest,
        now: Instant,
        unix: u64,
        status: &StatusFn,
        action: &ActionFn,
    ) -> AdminResponse {
        let setup = matches!(self.mode, Mode::Setup { .. });
        let peer = from.peer;
        match req {
            AdminRequest::Hello {} => AdminResponse::Hello {
                mode: match &self.mode {
                    Mode::Setup { .. } => MODE_SETUP,
                    Mode::Node { .. } => MODE_NODE,
                    Mode::Locked { .. } => MODE_LOCKED,
                }
                .into(),
                version: VERSION,
                unlock: match &self.mode {
                    Mode::Node { unlock, .. } => unlock.clone(),
                    _ => None,
                },
            },
            AdminRequest::Unlock { passphrase } => {
                let Mode::Locked { unlock } = &self.mode else {
                    return AdminResponse::Error("Nœud non verrouillé".into());
                };
                if self.tries.blocked(from.ip, now) {
                    return AdminResponse::Error(TOO_MANY.into());
                }
                let unlock = unlock.clone();
                match unlock(&passphrase) {
                    Ok(()) => {
                        self.tries.succeeded(from.ip);
                        AdminResponse::Result(serde_json::json!({ "ok": true }))
                    }
                    Err(None) => self.fail(from, now),
                    Err(Some(e)) => AdminResponse::Error(e),
                }
            }
            AdminRequest::PakeStart { msg } => {
                let Mode::Setup { code } = &self.mode else {
                    return AdminResponse::Error("Nœud déjà configuré : code 2FA attendu".into());
                };
                if self.tries.blocked(from.ip, now) {
                    return AdminResponse::Error(TOO_MANY.into());
                }
                let Ok(msg) = hex::decode(msg) else {
                    return AdminResponse::Error("message invalide".into());
                };
                let (state, mine) = pake_start(code);
                match pake_finish(state, &msg) {
                    Ok(k) => {
                        // Appairages commencés sans suite : bornés.
                        if self.pakes.len() >= MAX_PAKES {
                            self.pakes.retain(|p, _| *p == peer);
                        }
                        self.pakes.insert(peer, k);
                        AdminResponse::PakeReply {
                            msg: hex::encode(mine),
                        }
                    }
                    Err(e) => AdminResponse::Error(e),
                }
            }
            AdminRequest::PakeConfirm { mac } => {
                if self.tries.blocked(from.ip, now) {
                    return AdminResponse::Error(TOO_MANY.into());
                }
                let Some(k) = self.pakes.remove(&peer) else {
                    return AdminResponse::Error("appairage non commencé".into());
                };
                let (np, cp) = (self.node_peer.to_bytes(), peer.to_bytes());
                let want = confirm_mac(&k, Side::Client, &np, &cp);
                if hex::decode(mac).ok().as_deref() != Some(&want[..]) {
                    return self.fail(from, now);
                }
                let token = self.open(from, Opened::Pairing, now);
                AdminResponse::Session {
                    token,
                    mac: Some(hex::encode(confirm_mac(&k, Side::Node, &np, &cp))),
                }
            }
            AdminRequest::MfaChallenge { op, binding } => {
                let Some(keys) = self.keys() else {
                    return AdminResponse::Error(NO_KEY.into());
                };
                let Some(binding) = hex::decode(binding).ok().and_then(|b| b.try_into().ok()) else {
                    return AdminResponse::Error("message invalide".into());
                };
                match keys.challenge(&peer.to_bytes(), &op, binding, unix) {
                    Ok((nonce, expires_at)) => AdminResponse::MfaChallenge {
                        nonce: hex::encode(nonce),
                        expires_at,
                        credentials: keys.credentials().iter().map(hex::encode).collect(),
                    },
                    Err(e) => AdminResponse::Error(e),
                }
            }
            // Une signature ne se devine pas : ni compteur ni blocage.
            AdminRequest::Login { assertion: Some(a), .. } => {
                let Some(keys) = self.keys() else {
                    return AdminResponse::Error(NO_KEY.into());
                };
                match keys.verify(&peer.to_bytes(), LOGIN, binding(&[]), &a, unix) {
                    Ok(()) => AdminResponse::Session {
                        token: self.open(from, Opened::Key(a.credential_id), now),
                        mac: None,
                    },
                    Err(e) => AdminResponse::Error(e),
                }
            }
            AdminRequest::Login { totp, assertion: None } => {
                if setup {
                    return AdminResponse::Error(
                        "Nœud à configurer : code d'appairage attendu".into(),
                    );
                }
                if self.tries.blocked(from.ip, now) {
                    return AdminResponse::Error(TOO_MANY.into());
                }
                // Pas un code (champ vide, faute de frappe) : essai non compté.
                if s3m_protocol::code_2fa::totp(&totp).is_none() {
                    return AdminResponse::Error(s3m_protocol::code_2fa::TOTP_EXPECTED.into());
                }
                let Some(secret) = self.current_secret() else {
                    let e = if self.keys().is_some() { KEY_ONLY } else { "administration à distance indisponible" };
                    return AdminResponse::Error(e.into());
                };
                if self.totp_ok(&secret, &totp, unix) {
                    AdminResponse::Session {
                        token: self.open(from, Opened::Code(secret), now),
                        mac: None,
                    }
                } else {
                    self.fail(from, now)
                }
            }
            AdminRequest::Call {
                token,
                op,
                name,
                body,
            } => {
                let valid = self.sessions.get(&token).is_some_and(|s| {
                    s.peer == peer && now.duration_since(s.last) < SESSION_IDLE && self.still_open(&s.by)
                });
                if let Some(s) = self.sessions.get_mut(&token).filter(|_| valid) {
                    s.last = now;
                } else {
                    // Session expirée de ce pair : oubliée ; jamais celle d'un autre.
                    if self.sessions.get(&token).is_some_and(|s| s.peer == peer) {
                        self.sessions.remove(&token);
                    }
                    return AdminResponse::Error("session expirée : reconnectez-vous".into());
                }
                match op.as_str() {
                    "status" => {
                        let mut v = status();
                        if self.map.is_none() {
                            if let Some(o) = v.as_object_mut() {
                                o.remove("carte");
                            }
                        }
                        if !setup {
                            add_remote_code(&mut v, self.current_secret().is_some(), self.keys().is_some());
                            phrase_backup::strip_remote(&mut v, phrase_backup::Owner::Node);
                        }
                        AdminResponse::Result(v)
                    }
                    "map" => match &self.map {
                        Some(f) => AdminResponse::Result(f()),
                        None => AdminResponse::Error("carte non disponible".into()),
                    },
                    "action" => {
                        let name = name.unwrap_or_default();
                        if !setup && LOCAL_ONLY.contains(&name.as_str()) {
                            return AdminResponse::Error(
                                "action réservée au tableau de bord local du Nœud".into(),
                            );
                        }
                        let mut body = body;
                        if !setup && REMOTE_CODE.contains(&name.as_str()) {
                            if let Err(e) = self.check_action_code(from, &name, &body, now, unix) {
                                return AdminResponse::Error(e);
                            }
                            if let Some(o) = body.as_object_mut() {
                                o.remove(CODE_FIELD);
                                o.remove(ASSERTION_FIELD);
                            }
                        }
                        let r = match self.keys().filter(|_| body.get(ASSERTION_FIELD).is_some()) {
                            Some(k) => k.act(&peer.to_bytes(), &name, body),
                            None => action(&name, body),
                        };
                        match r {
                            Ok(v) => AdminResponse::Result(v),
                            Err(e) => AdminResponse::Error(e),
                        }
                    }
                    _ => AdminResponse::Error(format!("opération inconnue : {op}")),
                }
            }
        }
    }
}

use behaviour::{AdminBehaviour, AdminBehaviourEvent};

/// À part : `derive(NetworkBehaviour)` produit des branches inatteignables
/// pour un comportement sans message vers ses connexions (mDNS).
#[allow(unreachable_code)]
mod behaviour {
    use super::*;

    #[derive(NetworkBehaviour)]
    pub(super) struct AdminBehaviour {
        pub(super) doors: crate::doors::Doors,
        pub(super) rr: request_response::json::Behaviour<AdminRequest, AdminResponse>,
        pub(super) mdns: Toggle<mdns::tokio::Behaviour>,
    }
}

/// Adresse illisible : toutes celles-là partagent le même décompte.
const NO_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

fn ip_of(a: &Multiaddr) -> IpAddr {
    a.iter()
        .find_map(|p| match p {
            Protocol::Ip4(i) => Some(IpAddr::V4(i)),
            Protocol::Ip6(i) => Some(IpAddr::V6(i)),
            _ => None,
        })
        .unwrap_or(NO_IP)
}

/// Serveur en cours ; s'arrête par [`AdminServer::stop`] (ou à l'abandon).
pub struct AdminServer {
    task: tokio::task::JoinHandle<()>,
    pub listen: Arc<Mutex<Vec<Multiaddr>>>,
}

impl AdminServer {
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Démarre le canal sur `listen` avec l'identité `key` ; `announce` : annonce
/// mDNS (identité temporaire).
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    key: identity::Keypair,
    listen: &str,
    ipv6: bool,
    announce: bool,
    mode: Mode,
    status: StatusFn,
    action: ActionFn,
    map: Option<StatusFn>,
) -> Result<AdminServer, String> {
    let twin: Option<Multiaddr> = s3m_protocol::network::dual_listen(&[listen.to_string()], ipv6)
        .get(1)
        .and_then(|a| a.parse().ok());
    let listen: Multiaddr = listen.parse().map_err(|e| format!("admin_listen : {e}"))?;
    let me = key.public().to_peer_id();
    // Prologue Noise et protocole du réseau (`network.reseaux`).
    let n = s3m_protocol::network::current();
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(tcp::Config::default(), crate::net::noise_upgrade(n), yamux::Config::default)
        .map_err(|e| e.to_string())?
        .with_behaviour(|k| {
            Ok(AdminBehaviour {
                doors: crate::doors::Doors::new(crate::doors::ADMIN),
                rr: request_response::json::Behaviour::new(
                    [(StreamProtocol::new(s3m_protocol::network::admin_protocol(n)), ProtocolSupport::Inbound)],
                    request_response::Config::default(),
                ),
                mdns: Toggle::from(
                    announce
                        .then(|| {
                            mdns::tokio::Behaviour::new(
                                mdns::Config::default(),
                                k.public().to_peer_id(),
                            )
                            .ok()
                        })
                        .flatten(),
                ),
            })
        })
        .map_err(|e| e.to_string())?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.listen_on(listen).map_err(|e| e.to_string())?;
    // Machine sans IPv6 : l'écoute IPv4 suffit.
    if let Some(t) = twin {
        let _ = swarm.listen_on(t);
    }
    let addrs = Arc::new(Mutex::new(Vec::new()));
    let a2 = addrs.clone();
    let mut auth = Auth::new(mode, me).with_map(map);
    let task = tokio::spawn(async move {
        // Adresse d'origine de chaque connexion.
        let mut ips: HashMap<ConnectionId, IpAddr> = HashMap::new();
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { connection_id, endpoint, .. } => {
                    ips.insert(connection_id, ip_of(endpoint.get_remote_address()));
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    ips.remove(&connection_id);
                }
                SwarmEvent::NewListenAddr { address, .. } => a2.lock().unwrap().push(address),
                SwarmEvent::Behaviour(AdminBehaviourEvent::Rr(
                    request_response::Event::Message {
                        peer,
                        connection_id,
                        message:
                            request_response::Message::Request {
                                request, channel, ..
                            },
                    },
                )) => {
                    let from = Caller { peer, ip: ips.get(&connection_id).copied().unwrap_or(NO_IP) };
                    let resp = match auth.handle(from, request, Instant::now(), now_s(), &status, &action) {
                        // Aucun texte français vers le connecteur : clés du catalogue.
                        AdminResponse::Result(mut v) => {
                            s3m_protocol::i18n::keyify(&mut v);
                            AdminResponse::Result(v)
                        }
                        AdminResponse::Error(e) => AdminResponse::Error(s3m_protocol::i18n::keyed(&e)),
                        r => r,
                    };
                    let _ = swarm.behaviour_mut().rr.send_response(channel, resp);
                }
                _ => {}
            }
        }
    });
    // Laisse le temps d'ouvrir l'écoute (erreur de port signalée tôt).
    for _ in 0..20 {
        if !addrs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(AdminServer {
        task,
        listen: addrs,
    })
}
