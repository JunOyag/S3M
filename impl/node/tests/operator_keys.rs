//! `securite.mfa#noeud` : clés de sécurité de l'opérateur, jouées contre un
//! Nœud démarré, avec un authentificateur logiciel.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use libp2p::PeerId;
use s3m_node::admin::{hotp, Auth, Caller, Mode, SecretFn};
use s3m_node::daemon::*;
use s3m_node::local_http::{ActionFn, StatusFn};
use s3m_protocol::admin::{AdminRequest, AdminResponse};
use s3m_protocol::mfa::{action_binding, binding, challenge, from_base64url, Assertion};
use s3m_protocol::webauthn::soft::SoftKey;
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct Node {
    sh: Arc<Shared>,
    dir: PathBuf,
    origin: String,
    now: u64,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn node(name: &str) -> Node {
    let dir = std::env::temp_dir().join(format!("s3m-cles-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("node.seed"), MNEMONIC).unwrap();
    let cfg = json!({
        "seed_file": dir.join("node.seed"), "data_dir": dir.join("data"), "identity_index": 0, "bootstrap": [],
        "volumes": [{ "volume_id": 1, "mount_path": dir.join("vol"), "max_capacity_bytes": 100u64 << 30 }],
        "listen": "/ip4/127.0.0.1/tcp/0", "admin_listen": "/ip4/127.0.0.1/tcp/0",
        "api_port": 0, "upnp": false, "mdns": false, "remote_admin": false,
    });
    let (sh, url) = start(serde_json::from_value(cfg).unwrap()).await.unwrap();
    let now = clock();
    Node { sh, dir, origin: url.split("/#").next().unwrap().to_string(), now }
}

fn clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

impl Node {
    fn act(&self, name: &str, v: Value) -> Result<Value, String> {
        act(&self.sh, name, v)
    }
    fn status(&self) -> Value {
        let v = status(&self.sh, self.now);
        s3m_protocol::i18n::assert_no_french(&v);
        v
    }
    fn proof(&self, mut v: Value) -> Value {
        self.status();
        let words: Vec<&str> = MNEMONIC.split_whitespace().collect();
        let r = self.act("phrase_challenge", json!({})).unwrap();
        for p in r["données"]["positions"].as_array().unwrap() {
            let p = p.as_u64().unwrap() as usize;
            v[format!("mot {p}")] = words[p - 1].into();
        }
        v
    }
    /// Valeurs envoyées par la page pour enregistrer `k`.
    fn registration(&self, k: &SoftKey, ask: Value, origin: &str) -> Result<Value, String> {
        let r = self.act("key_challenge", ask.clone())?;
        let (c, nonce) = read(&r["données"]);
        let (att, cd) = k.create(&c, origin);
        Ok(json!({ "nom de la clé": ask["nom de la clé"], "nonce": hex::encode(nonce),
            "attestation_object": hex::encode(att), "client_data_json": hex::encode(cd) }))
    }
    fn add_first(&self, k: &SoftKey) {
        let v = self.registration(k, self.proof(json!({ "nom de la clé": "Bureau" })), &self.origin).unwrap();
        assert_eq!(self.act("add_security_key", v).unwrap()["message"], "Clé de sécurité enregistrée");
    }
    /// `v` complétée par la réponse de `k` au défi de l'action `name`.
    fn signed(&self, k: &mut SoftKey, name: &str, v: Value) -> Value {
        let r = self.act("mfa_challenge", json!({ "action": name, "valeurs": v })).unwrap();
        let (c, nonce) = read(&r["données"]);
        with(v, k.get(&nonce, &c, &self.origin))
    }
    /// Code de la période courante (`before` : de celle d'avant), à
    /// l'heure de l'appel : une machine lente dépasse la tolérance depuis le
    /// début du test. Jamais en fin de période.
    fn code(&self, before: bool) -> String {
        while clock() % 30 > 25 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        format!("{:06}", hotp(&admin_secret(&self.sh).unwrap(), clock() / 30 - u64::from(before), 6))
    }
    fn pending(&self) -> usize {
        self.sh.node2fa.lock().unwrap().pending.len()
    }
}

fn read(d: &Value) -> ([u8; 32], Vec<u8>) {
    (from_base64url(d["challenge"].as_str().unwrap()).unwrap().try_into().unwrap(), hex::decode(d["nonce"].as_str().unwrap()).unwrap())
}

fn with(mut v: Value, a: Assertion) -> Value {
    v["assertion"] = serde_json::to_value(a).unwrap();
    v
}

/// Premier facteur : phrase prouvée, clé de cette page seulement ; ensuite
/// chaque facteur ajouté ou retiré est une action critique.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_replaces_the_code_on_the_local_dashboard() {
    let n = node("local").await;
    let mut k = SoftKey::es256();
    let name = json!({ "nom de la clé": "Bureau" });
    let first = n.status()["clés de sécurité du nœud"]["_formulaires"][0].to_string();
    assert!(first.contains("preuve_phrase") && !first.contains("code 2FA"), "première clé : la phrase suffit, {first}");
    assert!(n.registration(&k, name.clone(), &n.origin).is_err(), "phrase non prouvée");
    assert!(n.registration(&k, n.proof(json!({ "nom de la clé": " " })), &n.origin).unwrap_err().contains("nom"));
    // Secret TOTP affiché mais pas confirmé : oublié avec la première clé.
    n.act("show_totp", n.proof(json!({}))).unwrap();
    assert!(admin_secret(&n.sh).is_some());
    let elsewhere = n.registration(&k, n.proof(name.clone()), "http://localhost:1").unwrap();
    assert!(n.act("add_security_key", elsewhere).is_err(), "autre page");
    let mut unproven = n.registration(&k, n.proof(name.clone()), &n.origin).unwrap();
    unproven["nonce"] = "00".repeat(32).into();
    assert!(n.act("add_security_key", unproven).is_err());
    n.add_first(&k);
    assert_eq!(admin_secret(&n.sh), None);
    let st = n.status();
    assert!(!st["bandeau"].to_string().contains("double authentification"), "MFA actif : plus d'invitation, {}", st["bandeau"]);
    assert_eq!(st["clés de sécurité du nœud"]["_contenu"][0]["nom"], "Bureau");
    let form = &st["clés de sécurité du nœud"]["_formulaires"][0];
    assert!(form["mfa"]["key"] == true && !form.to_string().contains("preuve_phrase"), "{form}");
    // Les deux boutons sont expliqués, et le nom contrôlé avant la grille.
    assert_eq!(form["texte"].as_array().unwrap().len(), 2, "{form}");
    assert!(form["formats"]["nom de la clé"]["regexp"].is_string(), "{form}");
    assert!(!st.to_string().contains("\"code 2FA\""), "aucun code à saisir");

    // Clé : aussitôt. Code : refusé. Rien : 72 h.
    let e = n.act("disable_node_2fa", json!({ "code 2FA": "123456" })).unwrap_err();
    assert!(e.contains("clé de sécurité"), "{e}");
    assert!(n.act("regenerate_totp", n.proof(json!({}))).unwrap()["message"].as_str().unwrap().contains("72 h"));
    assert_eq!(n.pending(), 1);
    // Réponse liée à l'action et à ses valeurs, une seule fois.
    let v = n.signed(&mut k, "remove_security_key", json!({ "clé": "00" }));
    assert!(n.act("disable_node_2fa", v.clone()).is_err(), "autre action");
    let v = n.signed(&mut k, "remove_security_key", json!({ "clé": "00" }));
    let mut other = v.clone();
    other["clé"] = hex::encode(&k.credential_id).into();
    assert!(n.act("remove_security_key", other).is_err(), "autres valeurs");
    assert_eq!(n.act("remove_security_key", v.clone()).unwrap_err(), "clé de sécurité inconnue");
    assert!(n.act("remove_security_key", v).unwrap_err().contains("refusée"), "rejeu");

    // Application ajoutée à côté : critique, puis code et clé valent tous deux.
    let r = n.act("show_totp", n.proof(json!({}))).unwrap();
    assert!(r["message"].as_str().unwrap().contains("72 h"));
    assert_eq!(admin_secret(&n.sh), None);
    let v = n.signed(&mut k, "show_totp", json!({}));
    n.act("show_totp", n.proof(v)).unwrap();
    n.act("show_totp", n.proof(json!({}))).unwrap();
    n.act("enable_node_2fa", json!({ "code": n.code(true) })).unwrap();
    // Seconde clé : code ; doublon refusé aussitôt.
    let second = SoftKey::ed25519();
    let mut v = n.registration(&second, json!({ "nom de la clé": "Coffre" }), &n.origin).unwrap();
    v["code 2FA"] = n.code(false).into();
    n.act("add_security_key", v).unwrap();
    let v = n.registration(&second, json!({ "nom de la clé": "Coffre" }), &n.origin).unwrap();
    assert!(n.act("add_security_key", v).unwrap_err().contains("déjà"));
    // Sans facteur : enregistrement différé, clé déjà vérifiée.
    let third = SoftKey::es256();
    let v = n.registration(&third, json!({ "nom de la clé": "Tiers" }), &n.origin).unwrap();
    n.act("add_security_key", v).unwrap();
    assert_eq!(n.sh.node2fa.lock().unwrap().keys.len(), 2);
    let op = n.sh.node2fa.lock().unwrap().pending.last().unwrap().clone();
    assert_eq!(op.label, "ajout d'une clé de sécurité");
    n.act("cancel_node_op", json!({ "id": op.id.to_string() })).unwrap();
    // Codes bloqués : la clé passe et lève le blocage.
    for _ in 0..5 {
        let _ = n.act("disable_node_2fa", json!({ "code 2FA": "000000" }));
    }
    assert!(n.status()["2FA du nœud"]["_formulaires"][1]["mfa"]["key"] == true);
    let v = n.signed(&mut k, "disable_node_2fa", json!({}));
    n.act("disable_node_2fa", v).unwrap();
    assert!(n.sh.node2fa.lock().unwrap().code_locked(n.now).is_none());
    assert!(n.status()["2FA du nœud"]["état"].is_null());
    // État gardé sur le disque ; dernières clés retirées : MFA désactivé.
    assert_eq!(n.sh.secrets.lock().unwrap().get().operator.keys.len(), 2);
    for id in [second.credential_id.clone(), k.credential_id.clone()] {
        let v = n.signed(&mut k, "remove_security_key", json!({ "clé": hex::encode(id) }));
        n.act("remove_security_key", v).unwrap();
    }
    assert!(!n.sh.node2fa.lock().unwrap().active());
}

/// Le brouillon des volumes fait partie de ce que la clé autorise.
#[tokio::test(flavor = "multi_thread")]
async fn a_volume_draft_changed_after_the_challenge_is_not_authorised() {
    let n = node("brouillon").await;
    let mut k = SoftKey::es256();
    n.add_first(&k);
    let path = n.dir.join("vol2").display().to_string();
    n.act("volume_draft_add", json!({ "chemin": path, "capacité (Go)": "1" })).unwrap();
    let v = n.signed(&mut k, "volume_apply", json!({}));
    n.act("volume_draft_clear", json!({})).unwrap();
    n.act("volume_draft_add", json!({ "chemin": n.dir.join("vol3").display().to_string(), "capacité (Go)": "1" })).unwrap();
    assert!(n.act("volume_apply", v).unwrap_err().contains("refusée"));
}

/// Canal d'administration : connexion, redémarrage et actions critiques par
/// clé ; enregistrement réservé au tableau de bord local.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_opens_and_guards_the_remote_channel() {
    let n = node("distance").await;
    let peer = PeerId::random();
    let (sh1, sh2, sh3) = (n.sh.clone(), n.sh.clone(), n.sh.clone());
    let secret: SecretFn = Arc::new(move || sh1.node2fa.lock().unwrap().login_secret());
    let st: StatusFn = Arc::new(move || status(&sh2, 1));
    let act: ActionFn = Arc::new(move |name, v| if name == "restart_node" { Ok(json!({ "ok": v })) } else { act(&sh3, name, v) });
    let mut auth = Auth::new(Mode::Node { secret, keys: Some(remote_operator(&n.sh)), unlock: None }, peer);
    let t0 = Instant::now();
    let mut ask = |p: PeerId, r: AdminRequest| auth.handle(Caller { peer: p, ip: [192, 0, 2, 1].into() }, r, t0, n.now, &st, &act);
    let pub_node = ed25519_dalek::SigningKey::from_bytes(&n.sh.priv_node).verifying_key().to_bytes();
    let login = |b: [u8; 32]| AdminRequest::MfaChallenge { op: "login".into(), binding: hex::encode(b) };
    let none = binding(&[]);
    assert!(matches!(ask(peer, login(none)), AdminResponse::Error(_)), "aucune clé");

    let mut k = SoftKey::es256();
    n.add_first(&k);
    // Le port du Connecteur est inconnu du Nœud : tout port de localhost.
    let mut sign = |r: AdminResponse, op: &str, b: [u8; 32]| {
        let AdminResponse::MfaChallenge { nonce, credentials, expires_at } = r else { panic!("{r:?}") };
        assert_eq!((credentials, expires_at), (vec![hex::encode(&k.credential_id)], n.now + 120));
        let nonce = hex::decode(nonce).unwrap();
        k.get(&nonce, &challenge(&pub_node, &[], op, &b, &nonce), "http://localhost:51234")
    };
    let enter = |a| AdminRequest::Login { totp: String::new(), assertion: Some(a) };
    let a = sign(ask(peer, login(none)), "login", none);
    assert!(matches!(ask(PeerId::random(), enter(a.clone())), AdminResponse::Error(_)), "défi d'un autre pair");
    let AdminResponse::Session { token, mac: None } = ask(peer, enter(a.clone())) else { panic!() };
    assert!(matches!(ask(peer, enter(a)), AdminResponse::Error(_)), "rejeu");
    let r = ask(peer, AdminRequest::Login { totp: "123456".into(), assertion: None });
    assert!(matches!(r, AdminResponse::Error(ref e) if e.contains("clé de sécurité")), "{r:?}");

    let call = |op: &str, name: Option<&str>, body: Value| AdminRequest::Call { token: token.clone(), op: op.into(), name: name.map(Into::into), body };
    let AdminResponse::Result(v) = ask(peer, call("status", None, Value::Null)) else { panic!() };
    let restart = v["actions"].as_array().unwrap().iter().find(|a| a["nom"] == "restart_node").unwrap();
    assert_eq!(restart["mfa"], json!({ "key": true, "only": true }));
    // Redémarrage : nouveau facteur, retiré des valeurs transmises.
    let fresh = |b: Value| (AdminRequest::MfaChallenge { op: "restart_node".into(), binding: hex::encode(action_binding("restart_node", &b)) }, action_binding("restart_node", &b));
    assert!(matches!(ask(peer, call("action", Some("restart_node"), json!({}))), AdminResponse::Error(_)));
    let (r, b) = fresh(json!({}));
    let a = sign(ask(peer, r), "restart_node", b);
    let body = with(json!({}), a);
    assert_eq!(ask(peer, call("action", Some("restart_node"), body.clone())), AdminResponse::Result(json!({ "ok": {} })));
    assert!(matches!(ask(peer, call("action", Some("restart_node"), body)), AdminResponse::Error(_)), "rejeu");
    for name in ["key_challenge", "mfa_challenge", "add_security_key", "remove_security_key", "show_totp"] {
        let r = ask(peer, call("action", Some(name), with(json!({}), Assertion::default())));
        assert!(matches!(r, AdminResponse::Error(ref e) if e.contains("local")), "{name} : {r:?}");
    }
    // Action critique à distance.
    let b = action_binding("disable_node_2fa", &json!({}));
    let r = ask(peer, AdminRequest::MfaChallenge { op: "disable_node_2fa".into(), binding: hex::encode(b) });
    let a = sign(r, "disable_node_2fa", b);
    assert!(matches!(ask(peer, call("action", Some("disable_node_2fa"), with(json!({}), a))), AdminResponse::Result(_)));
    assert_eq!(n.pending(), 0);
    // Clé retirée : sa session se ferme.
    n.sh.node2fa.lock().unwrap().keys.clear();
    assert!(matches!(ask(peer, call("status", None, Value::Null)), AdminResponse::Error(_)));
}

/// Clé copiée (compteur qui recule) : refusée et consignée.
#[tokio::test(flavor = "multi_thread")]
async fn a_copied_key_is_refused_and_logged() {
    let n = node("copie").await;
    let mut k = SoftKey::es256();
    n.add_first(&k);
    k.count = 9;
    let v = n.signed(&mut k, "remove_security_key", json!({ "clé": "00" }));
    assert_eq!(n.act("remove_security_key", v).unwrap_err(), "clé de sécurité inconnue");
    k.count = 1;
    let v = n.signed(&mut k, "remove_security_key", json!({ "clé": "00" }));
    assert!(n.act("remove_security_key", v).unwrap_err().contains("refusée"));
    assert!(n.sh.journal.lock().unwrap().iter().any(|(_, t)| t.contains("security key refused")));
}
