//! Phrase de récupération d'une identité (`deploiement.packaging#coffre-local`,
//! `#phrase-a-ressaisir`) : jamais remplacée ni effacée d'office, contrôlée au
//! démarrage, ressaisie au besoin. Le magasin du système est simulé en mémoire.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use s3m_connector::daemon::{generate_mnemonic, user_keys, Config};
use s3m_connector::identities::{list, next_dir, purge, set_aside};
use s3m_connector::setup::*;
use s3m_protocol::vault::{self, auto_protect, memory, read, storage, Storage};
use serde_json::{json, Value};

/// Le magasin simulé est commun au processus : un essai à la fois.
fn store() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    memory::enable();
    memory::lock(false);
    g
}

fn app(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-phrase-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn configure(dir: &Path) {
    let peer = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
    let choice = AccessChoice { access: Some("web".into()), ..Default::default() };
    write_config(dir, &prepare(dir).unwrap(), &format!("/ip4/127.0.0.1/tcp/9/p2p/{peer}"), &choice).unwrap();
}

/// Identité configurée, phrase au coffre, preuve d'identité calculée.
fn identity(app: &Path) -> (PathBuf, String) {
    let (_, dir) = next_dir(app).unwrap();
    let words = prepare(&dir).unwrap().mnemonic;
    assert_eq!(storage(&dir.join("user.seed")), Storage::System, "au coffre dès la création");
    assert!(!dir.join("user.seed").exists());
    configure(&dir);
    assert_eq!(auto_protect(&dir.join("user.seed")), Storage::System);
    prove(&dir, &words);
    assert_eq!(phrase_problem(&dir), None);
    (dir, words)
}

/// Trace laissée par la preuve d'identité de `words`.
fn prove(dir: &Path, words: &str) {
    let (a, b) = user_keys(words, 0).unwrap();
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::write(dir.join("data/vdf_proof.id"), hex::encode(s3m_protocol::entries::user_identity(&a, &b).unwrap())).unwrap();
}

fn phrase(dir: &Path) -> String {
    read(&dir.join("user.seed")).unwrap().trim().to_string()
}

/// Référence partagée, comme l'écrivait la 0.1.0-beta.5.
fn legacy(dir: &Path, account: &str) {
    std::fs::write(dir.join("user.seed.coffre"), json!({ "v": 1, "mode": "systeme", "compte": account }).to_string()).unwrap();
}

#[test]
fn an_identity_added_in_place_of_an_archived_one_leaves_its_phrase() {
    let _g = store();
    let a = app("place");
    let (d1, w1) = identity(&a);
    identity(&a);
    let kept = set_aside(&a, &d1, 7).unwrap();
    let (d2, w2) = identity(&a);
    assert_eq!(d1, d2, "même dossier");
    assert_eq!((phrase(&kept), phrase(&d2)), (w1, w2.clone()));
    let before = memory::len();
    purge(&a, &kept).unwrap();
    assert_eq!(memory::len(), before - 1, "phrase de l'identité supprimée retirée");
    assert_eq!(phrase(&d2), w2);
    // Rotation : nouvelle entrée, l'ancienne retirée.
    let w3 = generate_mnemonic().unwrap();
    vault::write(&d2.join("user.seed"), &w3).unwrap();
    assert_eq!((phrase(&d2), memory::len()), (w3, before - 1));
}

#[test]
fn an_entry_shared_by_an_older_version_is_kept_for_the_other_identity() {
    let _g = store();
    let a = app("partage");
    let (d1, w1) = identity(&a);
    identity(&a);
    let kept = set_aside(&a, &d1, 7).unwrap();
    let (d2, w2) = identity(&a);
    // Les deux désignent la même entrée, écrasée par la seconde.
    memory::set("user.seed:0011", &w2).unwrap();
    legacy(&kept, "user.seed:0011");
    legacy(&d2, "user.seed:0011");
    assert_eq!(phrase_problem(&kept), Some(PhraseProblem::Foreign), "écrasement reconnu");
    assert_eq!(phrase_problem(&d2), None);
    // Ressaisie de l'archivée : l'autre garde la sienne.
    assert!(reenter(&kept, &w2).unwrap_err().contains("autre identité"));
    reenter(&kept, &w1.to_uppercase()).unwrap();
    assert_eq!((phrase(&kept), phrase(&d2)), (w1, w2.clone()));
    // Suppression d'une identité qui partage encore l'entrée.
    legacy(&kept, "user.seed:0011");
    purge(&a, &kept).unwrap();
    assert_eq!(phrase(&d2), w2);
    // Dernière à l'utiliser : effacée avec elle.
    vault::remove(&d2.join("user.seed"));
    legacy(&d2, "user.seed:0011");
    assert!(read(&d2.join("user.seed")).is_err());
}

#[test]
fn a_new_phrase_goes_straight_to_the_store_or_to_a_file_if_it_refuses() {
    let _g = store();
    let a = app("creation");
    let (_, dir) = next_dir(&a).unwrap();
    let seed = dir.join("user.seed");
    // Magasin en panne : fichier, repris par le magasin au démarrage suivant.
    memory::lock(true);
    let w = prepare(&dir).unwrap().mnemonic;
    assert_eq!((storage(&seed), phrase(&dir)), (Storage::Plain, w.clone()));
    memory::lock(false);
    assert_eq!(prepare(&dir).unwrap().mnemonic, w);
    assert_eq!((auto_protect(&seed), phrase(&dir)), (Storage::System, w));
    // Identité reprise à la place de celle préparée : rien en clair, une
    // seule entrée.
    let entries = memory::len();
    let other = generate_mnemonic().unwrap();
    restore(&dir, &other).unwrap();
    assert_eq!((storage(&seed), phrase(&dir), memory::len()), (Storage::System, other.clone(), entries));
    assert!(!seed.exists());
    // Reprise alors que la phrase préparée est restée dans un fichier.
    vault::remove(&seed);
    std::fs::write(&seed, "mots\n").unwrap();
    restore(&dir, &other).unwrap();
    assert_eq!((storage(&seed), phrase(&dir)), (Storage::System, other));
    assert!(!seed.exists());
    vault::remove(&seed);
}

#[test]
fn an_unreadable_phrase_is_never_replaced() {
    let _g = store();
    let a = app("illisible");
    let (d, w) = identity(&a);
    let seed = d.join("user.seed");
    let file = std::fs::read(d.join("user.seed.coffre")).unwrap();
    let entries = memory::len();
    // Magasin verrouillé, avec puis sans configuration.
    memory::lock(true);
    assert!(matches!(phrase_problem(&d), Some(PhraseProblem::Unreadable(_))));
    assert!(needs_assistant(&d) && prepare(&d).is_err() && reenter(&d, &w).is_err());
    std::fs::rename(d.join("connector.json"), d.join("x.json")).unwrap();
    assert!(phrase_problem(&d).is_some() && prepare(&d).is_err());
    assert_eq!(std::fs::read(d.join("user.seed.coffre")).unwrap(), file, "référence inchangée");
    memory::lock(false);
    assert_eq!((phrase_problem(&d), phrase(&d), memory::len()), (None, w.clone(), entries));
    std::fs::rename(d.join("x.json"), d.join("connector.json")).unwrap();
    // Fichier du coffre abîmé : identité toujours là, puis réparée.
    std::fs::write(d.join("user.seed.coffre"), "{").unwrap();
    assert_eq!(storage(&seed), Storage::Unreadable);
    assert_eq!(auto_protect(&seed), Storage::Unreadable);
    assert_eq!(list(&a), vec![(1, d.clone())]);
    assert!(prepare(&d).is_err());
    reenter(&d, &w).unwrap();
    assert_eq!((phrase_problem(&d), phrase(&d)), (None, w.clone()));
    assert!(d.join("user.seed.coffre.abime").exists() && !seed.with_extension("abime").exists());
    // Phrase disparue d'une identité qui a servi : pas de nouvelle phrase.
    vault::remove(&seed);
    assert!(matches!(phrase_problem(&d), Some(PhraseProblem::Unreadable(_))));
    // Premier lancement : rien à ressaisir.
    let (_, fresh) = next_dir(&app("neuf")).unwrap();
    assert!(phrase_problem(&fresh).is_none() && needs_assistant(&fresh));
}

// Verrou gardé exprès : un seul essai à la fois sur le magasin simulé.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn the_page_asks_for_the_phrase_then_the_identity_starts() {
    let _g = store();
    let a = app("page");
    let (d, w) = identity(&a);
    let other = generate_mnemonic().unwrap();
    vault::write(&d.join("user.seed"), &other).unwrap();
    // Le démarrage lui-même refuse la phrase d'une autre identité.
    let c = Config::load(&config_path(&d)).unwrap();
    let e = s3m_connector::daemon::start(c, Arc::new(|| 1)).await.err().expect("refusé");
    assert!(e.to_string().contains("autre identité"), "{e}");

    let (_url, mut done, server) = serve_setup_in_place(d.clone()).await.unwrap();
    let kept: Value = serde_json::from_slice(&std::fs::read(d.join("data/dashboard.json")).unwrap()).unwrap();
    let (port, token) = (kept["port"].as_u64().unwrap() as u16, kept["token"].as_str().unwrap().to_string());
    let call = |method: &'static str, path: &str, body: Value| {
        let (token, path, body) = (token.clone(), path.to_string(), body.to_string());
        tokio::task::spawn_blocking(move || http(port, &token, method, &path, &body))
    };
    let st = call("GET", "/api/status", Value::Null).await.unwrap().1;
    let v: Value = serde_json::from_str(&st).unwrap();
    let form = &v["phrase de récupération à ressaisir"]["_formulaires"][0];
    assert_eq!(form["panneau"]["formulaires"][0]["cases"]["phrase de récupération"], 24, "{form}");
    assert!(st.contains("⟦phrase.foreign⟧") && !st.contains(&other) && !st.contains("24 mots\":"), "{st}");
    for (name, words) in [("retry", ""), ("reenter", &other), ("reenter", "pas une phrase"), ("start", "")] {
        let r = call("POST", &format!("/api/action/{name}"), json!({ "phrase de récupération": words })).await.unwrap();
        assert_ne!(r.0, 200, "{name} : {}", r.1);
        assert!(done.try_recv().is_err());
    }
    let r = call("POST", "/api/action/reenter", json!({ "phrase de récupération": w })).await.unwrap();
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(done.await.unwrap(), config_path(&d));
    server.stop();
    assert!(!needs_assistant(&d));
    assert_eq!(phrase(&d), w);
}

/// `deploiement.packaging#sauvegarde-phrase` : l'assistant masque la phrase,
/// inscrit chaque affichage, et laisse démarrer sans vérification.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn the_assistant_hides_the_phrase_until_asked() {
    let _g = store();
    let (_, d) = next_dir(&app("masquee")).unwrap();
    let (_url, _done, server) = serve_setup_in_place(d.clone()).await.unwrap();
    let words = phrase(&d);
    let kept: Value = serde_json::from_slice(&std::fs::read(d.join("data/dashboard.json")).unwrap()).unwrap();
    let (port, token) = (kept["port"].as_u64().unwrap() as u16, kept["token"].as_str().unwrap().to_string());
    let call = |method: &'static str, path: &str, body: Value| {
        let (token, path, body) = (token.clone(), path.to_string(), body.to_string());
        tokio::task::spawn_blocking(move || http(port, &token, method, &path, &body))
    };
    let act = |name: &str, body: Value| call("POST", &format!("/api/action/{name}"), body);
    let st = || async { serde_json::from_str::<Value>(&call("GET", "/api/status", Value::Null).await.unwrap().1).unwrap() };
    let start = |v: &Value| v["démarrer"]["_formulaires"][0].clone();
    let first: Vec<&str> = words.split(' ').take(3).collect();

    let v = st().await;
    s3m_protocol::i18n::assert_no_french(&v);
    assert!(!v.to_string().contains(&first.join(" ")));
    assert!(start(&v)["confirmer"].is_string() && start(&v)["oui"].is_string(), "« Plus tard » possible");
    let r = act("phrase_show", json!({})).await.unwrap();
    assert!(r.0 == 200 && r.1.contains(&words), "{}", r.1);
    assert!(!st().await.to_string().contains(&first.join(" ")), "jamais dans l'état");
    let r = act("phrase_verify_whole", json!({ "phrase de récupération": words, "affichages reconnus": "oui" })).await.unwrap();
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(act("phrase_show", json!({})).await.unwrap().0, 400);
    assert!(start(&st().await)["confirmer"].is_null());

    // Identité reprise : déjà notée, jamais affichée. Un bouton ouvre la grille.
    let form = &st().await["j'ai déjà une identité S3m"]["_formulaires"][0];
    assert!(form["champs"].is_null() && form["panneau"]["formulaires"][0]["nom"] == "restore", "{form}");
    let other = generate_mnemonic().unwrap();
    act("restore", json!({ "phrase de récupération": other })).await.unwrap();
    assert_eq!(act("phrase_show", json!({})).await.unwrap().0, 400);
    assert!(!st().await.to_string().contains(&other));
    server.stop();
    vault::remove(&d.join("user.seed"));
}

/// Requête HTTP minimale : code et corps.
fn http(port: u16, token: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let code = out.split(' ').nth(1).unwrap().parse().unwrap();
    (code, out.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default())
}
