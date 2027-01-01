//! `securite.mfa` côté Connecteur : le tableau de bord présente les défis du
//! Nœud à une clé (logicielle ici) et lui transmet les réponses.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_protocol::mfa::from_base64url;
use s3m_protocol::webauthn::soft::SoftKey;
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x25; 32];
const ORIGIN: &str = "http://localhost:4567";
const NOW: u64 = 1_000_000;

type Service = Arc<ServiceLock<NodeService>>;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("s3m-cles-connecteur-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

/// Nœud (service d'échange) et Connecteur rattaché.
async fn pair(d: &Path) -> (Service, BlockServer, Arc<Shared>) {
    pair_with(d, None).await
}

/// `addr` : adresse du Nœud dans la configuration, si ce n'est pas celui
/// d'essai.
async fn pair_with(d: &Path, addr: Option<String>) -> (Service, BlockServer, Arc<Shared>) {
    std::fs::write(d.join("user.seed"), MNEMONIC).unwrap();
    let (_, user) = user_keys(MNEMONIC, 0).unwrap();
    let mut ns = NodeService::new(NODE);
    ns.users.insert(user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &[7; 16]), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock.clone()).await.unwrap();
    let path = d.join("connector.json");
    let cfg = json!({
        "seed_file": "user.seed", "identity_index": 0, "data_dir": "data",
        "node": { "addr": addr.unwrap_or(node.listen_addr().await.unwrap().to_string()), "node_id": hex::encode(pk(&NODE)), "salt": "07".repeat(16) },
        "api_port": 0, "q_max_bytes": DEFAULT_Q_MAX_BYTES, "watch_interval_s": 3600, "access": "web", "dht_bootstrap": [],
        "auto_attach": true, "emergency_write": false, "n_secours": 4, "free_after_days": 0, "keep_offline": []
    });
    std::fs::write(&path, cfg.to_string()).unwrap();
    let mut c = Config::load(&path).unwrap();
    c.source = Some(path);
    let sh = start(c, clock).await.unwrap().0;
    (service, node, sh)
}

fn read(d: &Value) -> ([u8; 32], Vec<u8>) {
    (from_base64url(d["challenge"].as_str().unwrap()).unwrap().try_into().unwrap(), hex::decode(d["nonce"].as_str().unwrap()).unwrap())
}

fn act(s: &Shared, name: &str, v: Value) -> Result<Value, String> {
    s3m_connector::mfa::action(s, name, &v)
}

fn answer(k: &mut SoftKey, r: &Value, mut v: Value) -> Value {
    let (c, nonce) = read(&r["données"]);
    v["assertion"] = serde_json::to_value(k.get(&nonce, &c, ORIGIN)).unwrap();
    v
}

/// `v` complétée par la réponse de `k` au défi de l'action `name`.
fn signed(s: &Shared, k: &mut SoftKey, name: &str, v: Value) -> Value {
    let r = act(s, "mfa_challenge", json!({ "action": name, "valeurs": v })).unwrap();
    answer(k, &r, v)
}

fn register(s: &Shared, k: &SoftKey, v: Value) -> Result<Value, String> {
    let (c, nonce) = read(&act(s, "key_challenge", v.clone())?["données"]);
    let (att, cd) = k.create(&c, ORIGIN);
    Ok(json!({ "nom de la clé": v["nom de la clé"], "nonce": hex::encode(nonce),
        "attestation_object": hex::encode(att), "client_data_json": hex::encode(cd) }))
}

fn shown(s: &Shared) -> Value {
    let v = status(s);
    s3m_protocol::i18n::assert_no_french(&v);
    v
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

/// Tout formulaire qui demande un code 2FA propose aussi une clé.
fn assert_codes_offer_a_key(v: &Value) {
    match v {
        Value::Object(m) => {
            let code = m.get("champs").and_then(Value::as_array).is_some_and(|c| c.iter().any(|x| x == "code 2FA"));
            assert!(!code || m.get("mfa").is_some_and(|k| k["key"] == true), "code sans clé : {v}");
            m.values().for_each(assert_codes_offer_a_key);
        }
        Value::Array(a) => a.iter().for_each(assert_codes_offer_a_key),
        _ => {}
    }
}

/// Attend que le Connecteur ait lu l'état du MFA chez le Nœud.
async fn joined(sh: &Arc<Shared>) {
    for _ in 0..100 {
        if sh.security.lock().unwrap().is_some() && sh.session.keys_supported().is_some() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("Nœud non joint");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_protects_the_account_with_a_key_alone() {
    let d = dir("compte");
    let (service, _node, sh) = pair(&d.0).await;
    joined(&sh).await;
    let s = sh.clone();
    let words = blocking(move || {
        let mut k = SoftKey::es256();
        let name = json!({ "nom de la clé": "Bureau" });
        assert!(act(&s, "mfa_challenge", json!({ "action": "purge_versions", "valeurs": {} })).is_err(), "aucune clé");
        // Bouton « clé » partout où un code est demandé, même sans clé : il
        // mène alors à l'ajout.
        let rotate = |st: &Value| st["actions"].as_array().unwrap().iter().find(|a| a["nom"] == "rotate_identity").unwrap()["mfa"].clone();
        let none = shown(&s);
        assert_eq!(rotate(&none)["montrer"], "mes clés de sécurité");
        assert!(rotate(&none)["absente"].is_string());
        assert_codes_offer_a_key(&none);
        assert!(register(&s, &k, name.clone()).is_err(), "phrase non prouvée");
        let form = shown(&s)["mes clés de sécurité"]["_formulaires"][0].clone();
        assert!(form["register"] == true && form["preuve_phrase"] == true, "{form}");
        let mut proof = name.clone();
        let words: Vec<&str> = MNEMONIC.split_whitespace().collect();
        let asked = s3m_connector::daemon::security_action(&s, "phrase_challenge", &json!({})).unwrap();
        for p in asked["données"]["positions"].as_array().unwrap() {
            let p = p.as_u64().unwrap() as usize;
            proof[format!("mot {p}")] = words[p - 1].into();
        }
        // Premier facteur : codes de secours remis une fois.
        let v = register(&s, &k, proof).unwrap();
        let r = act(&s, "add_security_key", v).unwrap();
        let codes: Vec<String> = r["révéler"]["à copier"].as_str().unwrap().lines().map(Into::into).collect();
        assert_eq!(codes.len(), 10);
        let st = shown(&s);
        assert_eq!(st["mes clés de sécurité"]["_contenu"][0]["nom"], "Bureau");
        assert_eq!(rotate(&st), json!({ "key": true }));
        assert_codes_offer_a_key(&st);
        assert!(!st["bandeau"].to_string().contains("double authentification"), "plus d'invitation : {}", st["bandeau"]);
        assert!(!st["mes clés de sécurité"]["_formulaires"][0].to_string().contains("preuve_phrase"));
        assert!(st["sécurité renforcée (2FA)"]["_formulaires"][0].get("mfa").is_none(), "ajout de l'application : sans facteur à ce stade");

        // Purge : sans facteur refusée, avec la clé aussitôt.
        let e = purge_versions(&s, &json!({ "avant": "0" })).unwrap_err();
        assert!(e.contains("clé de sécurité"), "{e}");
        let v = signed(&s, &mut k, "purge_versions", json!({ "avant": "0" }));
        purge_versions(&s, &v).unwrap();
        assert!(purge_versions(&s, &v).unwrap_err().contains("refusée"), "rejeu");
        let v = signed(&s, &mut k, "purge_versions", json!({ "avant": "5" }));
        let mut other = v.clone();
        other["avant"] = "0".into();
        assert!(purge_versions(&s, &other).is_err(), "autre date");

        // Application ajoutée : ni phrase ni nouveaux codes, mais un facteur.
        security_action(&s, "prepare_2fa", &json!({})).unwrap();
        let (secret, none) = s.twofa_setup.lock().unwrap().clone().unwrap();
        assert!(none.is_empty());
        shown(&s);
        let code = |step: u64| format!("{:06}", s3m_node::admin::hotp(&secret, NOW / 30 + step, 6));
        assert!(security_action(&s, "confirm_2fa", &json!({ "code": code(0) })).is_err());
        let v = signed(&s, &mut k, "confirm_2fa", json!({ "code": code(0) }));
        security_action(&s, "confirm_2fa", &v).unwrap();
        let st = shown(&s);
        assert_eq!(st["sécurité renforcée (2FA)"]["_formulaires"].as_array().unwrap().len(), 2);
        // Puis retirée seule, avec un code de secours : la clé reste.
        security_action(&s, "remove_2fa", &json!({ "application seule": "oui", "code 2FA": codes[0] })).unwrap();
        {
            let sec = s.security.lock().unwrap().clone().unwrap();
            assert!(sec.active && !sec.totp && sec.keys.len() == 1);
        }
        // Seconde clé autorisée par la première, puis retirée.
        let second = SoftKey::ed25519();
        let v = register(&s, &second, json!({ "nom de la clé": "Coffre" })).unwrap();
        assert!(act(&s, "add_security_key", v).is_err(), "sans facteur");
        let v = register(&s, &second, json!({ "nom de la clé": "Coffre" })).unwrap();
        let v = signed(&s, &mut k, "add_security_key", v);
        assert!(act(&s, "add_security_key", v).unwrap().get("révéler").is_none());
        let v = signed(&s, &mut k, "remove_security_key", json!({ "clé": hex::encode(&second.credential_id) }));
        act(&s, "remove_security_key", v).unwrap();

        // Changement d'identité : la clé signe la nouvelle identité, tirée
        // au moment du défi.
        let ask = json!({ "je confirme": true });
        assert!(act(&s, "mfa_challenge", json!({ "action": "rotate_identity", "valeurs": {} })).is_err(), "case non cochée");
        let old = signed(&s, &mut k, "rotate_identity", ask.clone());
        signed(&s, &mut k, "rotate_identity", ask.clone());
        assert!(rotate_identity(&s, &old).is_err(), "défi remplacé");
        let v = signed(&s, &mut k, "rotate_identity", ask);
        rotate_identity(&s, &v).unwrap()["révéler"]["24 mots"].as_str().unwrap().to_string()
    })
    .await;
    let (_, new_user) = user_keys(&words, 0).unwrap();
    assert_eq!(service.lock().unwrap().twofa[&new_user].keys[0].name, "Bureau", "la clé suit le compte");
}

/// Appel HTTP du tableau de bord distant, comme la page.
fn post(url: &str, action: &str, v: &Value) -> Result<Value, String> {
    use std::io::{Read, Write};
    let (base, token) = url.split_once("/#token=").unwrap();
    let host = base.trim_start_matches("http://");
    let body = v.to_string();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", host.rsplit(':').next().unwrap().parse::<u16>().unwrap())).unwrap();
    write!(s, "POST /api/action/{action} HTTP/1.1\r\nHost: {host}\r\nOrigin: {base}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    if head.starts_with("HTTP/1.1 200") { Ok(serde_json::from_str(body).unwrap()) } else { Err(body.into()) }
}

/// Nœud réel administré à distance avec une clé seule : connexion, puis
/// action critique depuis le tableau de bord distant.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_administered_remotely_with_a_key() {
    let (d, dn) = (dir("admin"), dir("noeud"));
    std::fs::write(dn.0.join("node.seed"), MNEMONIC).unwrap();
    let cfg = json!({
        "seed_file": dn.0.join("node.seed"), "data_dir": dn.0.join("data"), "identity_index": 0, "bootstrap": [],
        "volumes": [{ "volume_id": 1, "mount_path": dn.0.join("vol"), "max_capacity_bytes": 100u64 << 30 }],
        "listen": "/ip4/127.0.0.1/tcp/0", "admin_listen": "/ip4/127.0.0.1/tcp/0",
        "api_port": 0, "upnp": false, "mdns": false, "remote_admin": true,
    });
    let (n, _url) = s3m_node::daemon::start(serde_json::from_value(cfg).unwrap()).await.unwrap();
    let listen = n.admin.lock().unwrap().as_ref().unwrap().listen.lock().unwrap()[0].clone();
    let blocks = format!("/ip4/127.0.0.1/tcp/9/p2p/{}", n.peer_id);
    let (_service, _node, sh) = pair_with(&d.0, Some(blocks)).await;
    let typed = s3m_connector::admin_client::admin_addr_text(&listen).unwrap();
    let prefilled = |sh: &Shared| {
        let st = s3m_connector::daemon::status(sh);
        let f = st["actions"].as_array().unwrap().iter().find(|a| a["nom"] == "admin_node").unwrap().clone();
        f["valeurs"]["adresse d'administration"].as_str().unwrap().to_string()
    };
    blocking(move || {
        assert_eq!(prefilled(&sh), "127.0.0.1:4003", "jamais connecté : port par défaut");
        // Adresse qui désigne un autre Nœud : refusée avant tout envoi.
        let other = format!("{listen}/p2p/{}", libp2p::PeerId::random());
        let e = admin_node(&sh, &json!({ "code 2FA": "123456", "adresse d'administration": other })).unwrap_err();
        assert!(e.contains("autre Nœud"), "{e}");
        let shown = s3m_node::daemon::status(&n, 1)["administration à distance"]["adresse à saisir dans S3m"].clone();
        assert_eq!(shown, typed, "affichée sur le tableau de bord du Nœud");
        let values = json!({ "adresse d'administration": typed });
        let ask = json!({ "action": "admin_node", "valeurs": values });
        let e = act(&sh, "mfa_challenge", ask.clone()).unwrap_err();
        assert!(s3m_protocol::i18n::render_fr(&e).contains("aucune clé"), "{e}");
        // Clé enregistrée depuis le tableau de bord local du Nœud.
        let mut k = SoftKey::es256();
        let port = n.dashboard_port;
        let mut v = json!({ "nom de la clé": "USB" });
        let _ = s3m_node::daemon::status(&n, 1);
        let words: Vec<&str> = MNEMONIC.split_whitespace().collect();
        let asked = s3m_node::daemon::act(&n, "phrase_challenge", json!({})).unwrap();
        for p in asked["données"]["positions"].as_array().unwrap() {
            let p = p.as_u64().unwrap() as usize;
            v[format!("mot {p}")] = words[p - 1].into();
        }
        let (c, nonce) = read(&s3m_node::daemon::act(&n, "key_challenge", v).unwrap()["données"]);
        let (att, cd) = k.create(&c, &format!("http://localhost:{port}"));
        s3m_node::daemon::act(&n, "add_security_key", json!({ "nom de la clé": "USB", "nonce": hex::encode(nonce),
            "attestation_object": hex::encode(att), "client_data_json": hex::encode(cd) })).unwrap();

        let v = signed(&sh, &mut k, "admin_node", values.clone());
        let url = admin_node(&sh, &v).unwrap()["ouvrir"].as_str().unwrap().to_string();
        assert!(admin_node(&sh, &v).is_err(), "rejeu");
        assert_eq!(prefilled(&sh), typed, "dernière adresse qui a fonctionné");
        // Écrans en cadre : tous servis à distance, planification comprise.
        for p in s3m_node::daemon::status(&n, 1)["pages"].as_array().unwrap() {
            if let Some(f) = p["cadre"].as_str() {
                assert!(s3m_connector::remote::ASSETS.iter().any(|a| a.0 == f), "{f} non servi");
            }
        }
        assert!(post(&url, "planification", &json!({ "span": 3600 })).unwrap()["jobs"].is_array());
        // Action critique : défi demandé par la page distante.
        let id = json!({ "clé": "00" });
        let e = post(&url, "remove_security_key", &id).unwrap_err();
        assert!(s3m_protocol::i18n::render_fr(&e).contains("local"), "{e}");
        let r = post(&url, "mfa_challenge", &json!({ "action": "disable_node_2fa", "valeurs": {} })).unwrap();
        post(&url, "disable_node_2fa", &answer(&mut k, &r, json!({}))).unwrap();
        let st = n.node2fa.lock().unwrap().clone();
        assert!(st.pending.is_empty() && st.totp_disabled && st.active());
        // Sans facteur : différée de 72 h.
        post(&url, "disable_node_2fa", &json!({})).unwrap();
        assert_eq!(n.node2fa.lock().unwrap().pending.len(), 1);
    })
    .await;
}
