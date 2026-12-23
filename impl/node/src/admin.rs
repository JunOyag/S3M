//! Serveur du canal d'administration — id `deploiement.appairage-admin`.
//! Réf. spec : docs/07-deploiement/appairage-admin.md. Mode temporaire :
//! appairage SPAKE2 par code ; mode définitif : TOTP (RFC 6238). Les
//! opérations `status` et `action` sont celles du dashboard local.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use hmac::{Hmac, Mac};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identity, mdns, tcp, yamux, Multiaddr, PeerId, StreamProtocol};
use s3m_protocol::admin::{
    confirm_mac, pake_finish, pake_start, AdminRequest, AdminResponse, Side, MODE_LOCKED, MODE_NODE, MODE_SETUP,
    VERSION,
};
use sha1::Sha1;

use crate::local_http::{ActionFn, StatusFn};

/// Pas TOTP (s).
pub const TOTP_STEP: u64 = 30;
/// Expiration d'une session inactive.
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// Échecs tolérés avant blocage.
pub const MAX_FAILURES: u32 = 5;
/// Actions réservées au dashboard local.
pub const LOCAL_ONLY: &[&str] = &["show_totp", "regenerate_totp", "vault_plain", "planification"];
/// Actions qui exigent un nouveau code 2FA par ce canal, session ouverte ou
/// non ; le tableau de bord local ne le demande pas.
pub const REMOTE_CODE: &[&str] = &["restart_node"];
/// Écrans servis seulement par le tableau de bord local.
const LOCAL_PAGES: &[&str] = &["planification"];

const CODE_FIELD: &str = "code 2FA";

/// Champ « code 2FA » obligatoire des actions de [`REMOTE_CODE`], dans l'état
/// envoyé à distance.
fn add_remote_code(status: &mut serde_json::Value) {
    let Some(actions) = status.get_mut("actions").and_then(serde_json::Value::as_array_mut) else {
        return;
    };
    for a in actions {
        if !a["nom"].as_str().is_some_and(|n| REMOTE_CODE.contains(&n)) {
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

/// Mode du serveur.
#[derive(Clone)]
pub enum Mode {
    /// Identité temporaire : appairage par code.
    Setup { code: String },
    /// Identité définitive : TOTP ; `unlock` : `PeerId` de déverrouillage
    /// annoncé au client.
    Node { secret: SecretFn, unlock: Option<String> },
    /// Nœud verrouillé, sous sa clé de déverrouillage : seule la phrase de
    /// passe est acceptée (`deploiement.packaging#coffre-local`).
    Locked { unlock: UnlockFn },
}

struct Session {
    peer: PeerId,
    last: Instant,
    /// Secret TOTP en vigueur à l'ouverture (changement de série : fermée).
    secret: Option<[u8; 20]>,
}

/// Règles d'authentification, indépendantes du transport (testables).
pub struct Auth {
    mode: Mode,
    node_peer: PeerId,
    pakes: HashMap<PeerId, Vec<u8>>,
    sessions: HashMap<String, Session>,
    failures: u32,
    locked_until: Option<Instant>,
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
            failures: 0,
            locked_until: None,
            last_step: 0,
            map: None,
        }
    }

    /// Expose la carte du monde (opération `map`).
    pub fn with_map(mut self, map: Option<StatusFn>) -> Self {
        self.map = map;
        self
    }

    fn locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|t| now < t)
    }

    fn fail(&mut self, now: Instant) -> AdminResponse {
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            let n = (self.failures - MAX_FAILURES).min(6);
            let d = Duration::from_secs((60u64 << n).min(3600));
            self.locked_until = Some(now + d);
        }
        AdminResponse::Error("authentification refusée".into())
    }

    fn open(&mut self, peer: PeerId, secret: Option<[u8; 20]>, now: Instant) -> String {
        self.failures = 0;
        self.locked_until = None;
        let mut t = [0u8; 32];
        getrandom::getrandom(&mut t).expect("aléa système");
        let token = hex::encode(t);
        self.sessions.insert(
            token.clone(),
            Session {
                peer,
                last: now,
                secret,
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

    /// Nouveau code exigé par une action de [`REMOTE_CODE`] ; essais comptés
    /// avec ceux de la connexion.
    fn check_action_code(&mut self, body: &serde_json::Value, now: Instant, unix: u64) -> Result<(), String> {
        if self.locked(now) {
            return Err("trop d'essais : réessayez plus tard".into());
        }
        let code = body.get(CODE_FIELD).and_then(serde_json::Value::as_str).unwrap_or("");
        // Pas un code (champ vide, faute de frappe) : essai non compté.
        if s3m_protocol::code_2fa::totp(code).is_none() {
            return Err(s3m_protocol::code_2fa::TOTP_EXPECTED.into());
        }
        let secret = self.current_secret().ok_or("administration à distance indisponible")?;
        if !self.totp_ok(&secret, code, unix) {
            self.fail(now);
            return Err("code 2FA invalide ou déjà utilisé".into());
        }
        self.failures = 0;
        self.locked_until = None;
        Ok(())
    }

    fn current_secret(&self) -> Option<[u8; 20]> {
        match &self.mode {
            Mode::Node { secret, .. } => secret(),
            _ => None,
        }
    }

    /// Traite une requête de `peer` ; `unix` = heure courante (TOTP).
    pub fn handle(
        &mut self,
        peer: PeerId,
        req: AdminRequest,
        now: Instant,
        unix: u64,
        status: &StatusFn,
        action: &ActionFn,
    ) -> AdminResponse {
        let setup = matches!(self.mode, Mode::Setup { .. });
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
                if self.locked(now) {
                    return AdminResponse::Error("trop d'essais : réessayez plus tard".into());
                }
                let unlock = unlock.clone();
                match unlock(&passphrase) {
                    Ok(()) => {
                        self.failures = 0;
                        AdminResponse::Result(serde_json::json!({ "ok": true }))
                    }
                    Err(None) => self.fail(now),
                    Err(Some(e)) => AdminResponse::Error(e),
                }
            }
            AdminRequest::PakeStart { msg } => {
                let Mode::Setup { code } = &self.mode else {
                    return AdminResponse::Error("Nœud déjà configuré : code 2FA attendu".into());
                };
                if self.locked(now) {
                    return AdminResponse::Error("trop d'essais : réessayez plus tard".into());
                }
                let Ok(msg) = hex::decode(msg) else {
                    return AdminResponse::Error("message invalide".into());
                };
                let (state, mine) = pake_start(code);
                match pake_finish(state, &msg) {
                    Ok(k) => {
                        self.pakes.insert(peer, k);
                        AdminResponse::PakeReply {
                            msg: hex::encode(mine),
                        }
                    }
                    Err(e) => AdminResponse::Error(e),
                }
            }
            AdminRequest::PakeConfirm { mac } => {
                if self.locked(now) {
                    return AdminResponse::Error("trop d'essais : réessayez plus tard".into());
                }
                let Some(k) = self.pakes.remove(&peer) else {
                    return AdminResponse::Error("appairage non commencé".into());
                };
                let (np, cp) = (self.node_peer.to_bytes(), peer.to_bytes());
                let want = confirm_mac(&k, Side::Client, &np, &cp);
                if hex::decode(mac).ok().as_deref() != Some(&want[..]) {
                    return self.fail(now);
                }
                let token = self.open(peer, None, now);
                AdminResponse::Session {
                    token,
                    mac: Some(hex::encode(confirm_mac(&k, Side::Node, &np, &cp))),
                }
            }
            AdminRequest::Login { totp } => {
                if setup {
                    return AdminResponse::Error(
                        "Nœud à configurer : code d'appairage attendu".into(),
                    );
                }
                if self.locked(now) {
                    return AdminResponse::Error("trop d'essais : réessayez plus tard".into());
                }
                // Pas un code (champ vide, faute de frappe) : essai non compté.
                if s3m_protocol::code_2fa::totp(&totp).is_none() {
                    return AdminResponse::Error(s3m_protocol::code_2fa::TOTP_EXPECTED.into());
                }
                let Some(secret) = self.current_secret() else {
                    return AdminResponse::Error("administration à distance indisponible".into());
                };
                if self.totp_ok(&secret, &totp, unix) {
                    AdminResponse::Session {
                        token: self.open(peer, Some(secret), now),
                        mac: None,
                    }
                } else {
                    self.fail(now)
                }
            }
            AdminRequest::Call {
                token,
                op,
                name,
                body,
            } => {
                let secret = self.current_secret();
                let valid = match self.sessions.get_mut(&token) {
                    Some(s)
                        if s.peer == peer
                            && now.duration_since(s.last) < SESSION_IDLE
                            && s.secret == secret =>
                    {
                        s.last = now;
                        true
                    }
                    _ => false,
                };
                if !valid {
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
                        if let Some(p) = v.get_mut("pages").and_then(serde_json::Value::as_array_mut) {
                            p.retain(|p| !p["id"].as_str().is_some_and(|i| LOCAL_PAGES.contains(&i)));
                        }
                        if !setup {
                            add_remote_code(&mut v);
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
                            if let Err(e) = self.check_action_code(&body, now, unix) {
                                return AdminResponse::Error(e);
                            }
                            if let Some(o) = body.as_object_mut() {
                                o.remove(CODE_FIELD);
                            }
                        }
                        match action(&name, body) {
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

#[derive(NetworkBehaviour)]
struct AdminBehaviour {
    rr: request_response::json::Behaviour<AdminRequest, AdminResponse>,
    mdns: Toggle<mdns::tokio::Behaviour>,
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
pub async fn serve(
    key: identity::Keypair,
    listen: &str,
    announce: bool,
    mode: Mode,
    status: StatusFn,
    action: ActionFn,
    map: Option<StatusFn>,
) -> Result<AdminServer, String> {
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
    let addrs = Arc::new(Mutex::new(Vec::new()));
    let a2 = addrs.clone();
    let mut auth = Auth::new(mode, me).with_map(map);
    let task = tokio::spawn(async move {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => a2.lock().unwrap().push(address),
                SwarmEvent::Behaviour(AdminBehaviourEvent::Rr(
                    request_response::Event::Message {
                        peer,
                        message:
                            request_response::Message::Request {
                                request, channel, ..
                            },
                    },
                )) => {
                    let resp = match auth.handle(peer, request, Instant::now(), now_s(), &status, &action) {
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
