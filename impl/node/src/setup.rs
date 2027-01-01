//! Premier lancement du Nœud sous identité temporaire — id
//! `deploiement.appairage-admin` § Identité temporaire. Deux choix
//! (nouvelle identité, identité existante), code d'appairage pour la
//! configuration depuis un Connecteur du réseau local ; la phrase de
//! récupération n'est écrite qu'après confirmation. D'ici là, elle est masquée
//! et peut être vérifiée (`deploiement.packaging#sauvegarde-phrase`).

use std::sync::{Arc, Mutex};

use s3m_protocol::phrase_backup::{self, Backup, Owner, SECTIONS_NODE};
use s3m_protocol::phrase_history::{History, Kind};
use s3m_protocol::phrase_proof;
use s3m_protocol::presence::Answer;
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::admin::{self, otpauth_uri, qr_svg, Mode};
use crate::daemon::{generate_mnemonic, node_seed_from_mnemonic, start_phrase_history, unix_now, Config};
use crate::node2fa::random_secret;
use crate::local_http::{ActionFn, StatusFn, Switch};

/// Saisie d'une identité existante : phrase de 12 à 24 mots (casse et
/// espaces indifférents). Rend la phrase normalisée.
pub fn parse_recovery(input: &str) -> Result<String, String> {
    let words = input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    bip39::Mnemonic::parse_normalized(&words)
        .map(|m| m.to_string())
        .map_err(|e| format!("phrase de récupération : {e}"))
}

/// Enrôlement du TOTP `secret` pour l'identité `mnemonic` : `(secret base32, QR SVG)`.
pub fn totp_enrolment(mnemonic: &str, index: u32, secret: &[u8; 20]) -> Result<(String, String), String> {
    let seed = node_seed_from_mnemonic(mnemonic, index).map_err(|e| e.to_string())?;
    let node_id = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    Ok((
        s3m_core::identity_derivation::base32_encode(secret),
        qr_svg(&otpauth_uri(secret, &node_id)),
    ))
}

/// Historique d'une phrase neuve et essais de vérification.
struct Kept {
    history: Mutex<History>,
    tries: Mutex<phrase_proof::State>,
}

impl Kept {
    fn backup<'a>(&'a self, phrase: &'a str) -> Backup<'a> {
        Backup { owner: Owner::Node, history: &self.history, tries: &self.tries, phrase }
    }
}

enum Phase {
    Choose,
    /// `totp` : secret tiré au hasard, enregistré à la confirmation ; `kept` :
    /// `None` pour une identité restaurée, dont la phrase est déjà notée.
    Reveal { mnemonic: String, kept: Option<Box<Kept>>, totp: [u8; 20] },
    Done,
}

struct State {
    phase: Phase,
    /// Adresses du canal d'administration (`…/p2p/<identité temporaire>`).
    listen: Vec<String>,
    done: Option<oneshot::Sender<()>>,
}

fn existing_identity() -> Value {
    let mut a = s3m_protocol::phrase_backup::typed("existing_identity", "Restaurer");
    a["titre"] = json!("Identité existante (restauration)");
    a
}

fn status(st: &State, cfg: &Config, code: &str, temp: &str) -> Value {
    match &st.phase {
        Phase::Choose => json!({
            "titre": "S3m Nœud — premier lancement",
            "identité": {
                "état": "temporaire : aucune donnée, aucun partenaire, rien de publié",
                "identifiant temporaire": temp,
                "code d'appairage": code,
                "adresses d'administration": st.listen,
            },
            "configuration depuis un autre ordinateur": "Dans S3m (Connecteur) sur le même réseau local : « Configurer un Nœud », puis saisir le code d'appairage.",
            "actions": [
                { "nom": "new_identity", "titre": "Nouvelle identité", "libellé": "Créer une nouvelle identité", "champs": [] },
                existing_identity()
            ]
        }),
        Phase::Reveal { mnemonic, kept, totp } => {
            let mut v = json!({ "titre": "S3m Nœud — identité à confirmer" });
            let mut start = json!({ "nom": "confirm", "libellé": "Démarrer et restaurer le Nœud", "champs": [] });
            if let Some(k) = kept {
                let node = node_seed_from_mnemonic(mnemonic, cfg.identity_index)
                    .map(|s| ed25519_dalek::SigningKey::from_bytes(&s).verifying_key().to_bytes())
                    .unwrap_or_default();
                let mut s = json!({});
                k.backup(mnemonic).show_in(&mut s, unix_now(), &|_| String::new(), &[("nœud", s3m_protocol::pseudo::display(&[], &node))]);
                let mut phrase = s[SECTIONS_NODE.0].take();
                phrase["_contenu"]["important"] =
                    json!("Seule cette phrase permet de reconstruire le Nœud et ses données. Gardez-la hors de cette machine.");
                v["1. phrase de récupération (à noter sur papier, ne pas photographier)"] = phrase;
                v[SECTIONS_NODE.1] = s[SECTIONS_NODE.1].take();
                start["libellé"] = json!("Démarrer le Nœud");
                if k.history.lock().unwrap().can_show() {
                    start["confirmer"] = json!("Vous n'avez pas vérifié la phrase de récupération du Nœud. Sans elle, ses données sont perdues si cette machine tombe en panne. Le tableau de bord vous le rappellera. Démarrer sans la vérifier ?");
                    start["oui"] = json!("Vérifier plus tard");
                }
            }
            let (secret, qr) = totp_enrolment(mnemonic, cfg.identity_index, totp)
                .unwrap_or_default();
            v["2. double authentification (administration à distance)"] = json!({
                "QR code 2FA": qr,
                "clé": secret,
                "aide": if kept.is_none() {
                    "Scannez ce nouveau QR code avec votre application d'authentification : celui de l'ancienne installation ne vaut plus. Vous pouvez passer cette étape si vous aviez enregistré une clé de sécurité."
                } else {
                    "Scannez ce QR code (et lui seul) avec votre application d'authentification."
                },
            });
            v["actions"] = json!([
                start,
                { "nom": "back", "libellé": "Revenir au choix", "champs": [] }
            ]);
            v
        }
        Phase::Done => {
            json!({ "titre": "S3m Nœud — démarrage…", "état": "identité enregistrée, démarrage du Nœud" })
        }
    }
}

fn act(st: &mut State, cfg: &Config, name: &str, v: &Value) -> Result<Value, String> {
    match (name, &st.phase) {
        ("new_identity", Phase::Choose) => {
            let mnemonic = generate_mnemonic().map_err(|e| e.to_string())?;
            let history = start_phrase_history(cfg, &mnemonic, Kind::Created)?;
            st.phase = Phase::Reveal {
                mnemonic,
                kept: Some(Box::new(Kept { history: Mutex::new(history), tries: Default::default() })),
                totp: random_secret()?,
            };
            Ok(
                json!({ "ok": true, "message": "Nouvelle identité créée : notez la phrase avant de démarrer" }),
            )
        }
        ("existing_identity", Phase::Choose) => {
            let input = v
                .get("phrase de récupération")
                .and_then(|x| x.as_str())
                .unwrap_or_default();
            let mnemonic = parse_recovery(input)?;
            st.phase = Phase::Reveal {
                mnemonic,
                kept: None,
                totp: random_secret()?,
            };
            Ok(json!({ "ok": true, "message": "Identité reconnue" }))
        }
        ("back", Phase::Reveal { .. }) => {
            st.phase = Phase::Choose;
            Ok(json!({ "ok": true, "message": "Retour au choix" }))
        }
        (_, Phase::Reveal { mnemonic, kept: Some(k), .. }) if name == phrase_proof::OPEN_ACTION => k.backup(mnemonic).open(unix_now()),
        // Le code Windows n'est pas demandé : l'assistant peut être ouvert
        // depuis un autre ordinateur (appairage).
        (_, Phase::Reveal { mnemonic, kept: Some(k), .. }) if phrase_backup::ACTIONS.contains(&name) => {
            k.backup(mnemonic).act(name, v, &unix_now, &|_| Answer::Unavailable)
        }
        ("confirm", Phase::Reveal { mnemonic, kept, totp }) => {
            let seed_file = &cfg.seed_file;
            let seed = node_seed_from_mnemonic(mnemonic, cfg.identity_index).map_err(|e| e.to_string())?;
            crate::secrets::enrol(&cfg.data_dir, &seed, *totp)?;
            // Identité neuve : aucune sauvegarde à chercher au démarrage.
            let marker = crate::daemon::new_identity_marker(seed_file);
            if kept.is_none() {
                start_phrase_history(cfg, mnemonic, Kind::Typed)?;
                let _ = std::fs::remove_file(&marker);
            } else if let Some(dir) = marker.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                std::fs::write(&marker, b"").map_err(|e| e.to_string())?;
            }
            if let Some(dir) = seed_file.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            s3m_protocol::vault::create(seed_file, mnemonic).map_err(|e| e.to_string())?;
            st.phase = Phase::Done;
            if let Some(tx) = st.done.take() {
                let _ = tx.send(());
            }
            Ok(json!({ "ok": true, "message": "Identité enregistrée : le Nœud démarre" }))
        }
        _ => Err("action indisponible à cette étape".into()),
    }
}

/// Identité fixée (`deploiement.appairage-admin#temporaire`) : ouverture
/// de port UPnP activée, enregistrée dans `node.json` ; l'annonce mDNS
/// garde son réglage (`network.bootstrap#reseau-local`).
pub fn on_identity_fixed(config: &mut Config) -> Result<(), String> {
    config.upnp = true;
    if let Some(path) = config.source.as_deref() {
        crate::settings::edit_raw(path, |file| {
            file["upnp"] = json!(true);
        })?;
    }
    Ok(())
}

/// Assistant sous identité temporaire ; rend quand la phrase est écrite,
/// configuration réseau basculée ([`on_identity_fixed`]).
pub async fn run(config: &mut Config, switch: &Arc<Switch>) -> Result<(), String> {
    let key = libp2p::identity::Keypair::generate_ed25519();
    let temp = key.public().to_peer_id().to_string();
    let mut r = [0u8; 5];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let code = s3m_protocol::admin::pairing_code(r);
    let (tx, rx) = oneshot::channel();
    let state = Arc::new(Mutex::new(State {
        phase: Phase::Choose,
        listen: Vec::new(),
        done: Some(tx),
    }));
    let st_fn: StatusFn = {
        let (state, cfg, code, temp) = (state.clone(), config.clone(), code.clone(), temp.clone());
        Arc::new(move || status(&state.lock().unwrap(), &cfg, &code, &temp))
    };
    let act_fn: ActionFn = {
        let (state, cfg) = (state.clone(), config.clone());
        Arc::new(move |n, v| act(&mut state.lock().unwrap(), &cfg, n, &v))
    };
    switch.set(st_fn, act_fn, None);
    let server = admin::serve(
        key,
        &config.admin_listen,
        config.ipv6,
        config.mdns,
        Mode::Setup { code: code.clone() },
        switch.status_fn(),
        switch.action_fn(),
        None,
    )
    .await;
    println!("{}", s3m_protocol::i18n::tr(&format!("Nœud à configurer (identité temporaire {temp}).")));
    println!("{}", s3m_protocol::i18n::tr(&format!("Code d'appairage : {code}")));
    match &server {
        Ok(s) => {
            let addrs: Vec<String> = s
                .listen
                .lock()
                .unwrap()
                .iter()
                .map(|a| format!("{a}/p2p/{temp}"))
                .collect();
            println!("{}", s3m_protocol::i18n::tr(&format!("Configuration à distance : {}", addrs.join(" "))));
            state.lock().unwrap().listen = addrs;
        }
        Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("configuration à distance indisponible : {e}"))),
    }
    let _ = rx.await;
    // Laisse partir la réponse à « confirm » avant de fermer le canal.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    if let Ok(s) = server {
        s.stop().await;
    }
    on_identity_fixed(config)
}
