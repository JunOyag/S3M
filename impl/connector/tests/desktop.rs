//! Application de bureau `S3m` sous Linux (`deploiement.packaging#application-linux`).
#![cfg(all(target_os = "linux", feature = "tray"))]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use s3m_connector::daemon::{TrayState, TrayView, MASS_CHANGE_TEXT};
use s3m_connector::desktop::{autostart_entry, autostart_file, transitions, Act, Phase};
use s3m_protocol::network::Network;
use serde_json::{json, Value};

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-bureau-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_autostart_entry_quotes_the_program_and_names_the_network() {
    let e = autostart_entry("/home/léa/mes outils/100% $S3m\\", Network::Testnet);
    assert!(e.contains("Exec=\"/home/léa/mes outils/100%% \\\\$S3m\\\\\\\\\" --net testnet --session\n"), "{e}");
    assert!(e.starts_with("[Desktop Entry]\nType=Application\n"));
    assert_eq!(autostart_file(Path::new("/c"), Network::Mainnet), Path::new("/c/autostart/s3m.desktop"));
    assert_eq!(autostart_file(Path::new("/c"), Network::Testnet), Path::new("/c/autostart/s3m-testnet.desktop"));
}

#[test]
fn the_only_identity_cannot_be_archived() {
    for p in [Phase::Unmounted, Phase::Setup, Phase::Starting, Phase::Running, Phase::Failed] {
        assert!(!Act::offered(p, false).contains(&Act::Archive));
        assert!(Act::offered(p, true).contains(&Act::Archive));
    }
    assert!(Act::offered(Phase::Stopping, true).is_empty());
}

fn view(state: TrayState, text: &str) -> TrayView {
    TrayView {
        state,
        text: text.into(),
        pending: 0,
        conflict: false,
        sync_error: None,
        reachable: Some(true),
        offline_since: None,
        attached_quota: None,
        attach_error: None,
        mounted: true,
        mount_point: None,
        messages_received: 0,
        unread_messages: 0,
        last_message: None,
        files_missing: false,
        twofa_missing: None,
        audit_alert: false,
    }
}

#[test]
fn each_event_is_notified_once() {
    let calm = view(TrayState::Ok, "À jour");
    assert!(transitions(None, &calm).is_empty());
    let mut v = calm.clone();
    v.conflict = true;
    v.attached_quota = Some(1);
    v.messages_received = 1;
    v.last_message = Some("bonjour".into());
    let n = transitions(Some(&calm), &v);
    assert_eq!(n.len(), 3, "{n:?}");
    assert!(n[2].ends_with("bonjour"));
    assert!(transitions(Some(&v), &v).is_empty());
    // Au lancement : rappel des messages non lus, sans annoncer les anciens.
    v.unread_messages = 2;
    let n = transitions(None, &v);
    assert!(n.iter().any(|t| t.starts_with("Vous avez 2 message")) && !n.iter().any(|t| t.contains("bonjour")), "{n:?}");
    let mass = view(TrayState::Paused, MASS_CHANGE_TEXT);
    assert_eq!(transitions(Some(&calm), &mass), [MASS_CHANGE_TEXT]);
}

struct App {
    child: Child,
    home: PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn command(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_S3m"));
    c.args(["--net", "testnet"])
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("S3M_HEADLESS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    c
}

fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "attendu : {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn app_dir(home: &Path) -> PathBuf {
    home.join(".local/share/S3m/testnet")
}

/// Port et jeton d'une page, dans son `dashboard.json`.
fn page(dir: &Path) -> Option<(u16, String)> {
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join("dashboard.json")).ok()?).ok()?;
    Some((v["port"].as_u64()? as u16, v["token"].as_str()?.to_string()))
}

fn http((port, token): &(u16, String), method: &str, path: &str, body: &Value) -> Option<(u16, String)> {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", *port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let body = body.to_string();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).ok()?;
    let mut r = String::new();
    s.read_to_string(&mut r).ok()?;
    let code = r.split(' ').nth(1)?.parse().ok()?;
    Some((code, r.split_once("\r\n\r\n")?.1.to_string()))
}

impl App {
    fn start(home: &Path) -> App {
        let child = command(home).spawn().unwrap();
        let app = App { child, home: home.to_path_buf() };
        until("page « Mes identités »", || app.try_status());
        app
    }

    fn dir(&self) -> PathBuf {
        app_dir(&self.home)
    }

    fn try_status(&self) -> Option<Value> {
        let (code, body) = http(&page(&self.dir())?, "GET", "/api/status", &Value::Null)?;
        (code == 200).then(|| serde_json::from_str(&body).ok())?
    }

    fn act(&self, name: &str, v: Value) -> (u16, String) {
        http(&page(&self.dir()).unwrap(), "POST", &format!("/api/action/{name}"), &v).unwrap()
    }

    fn rows(&self) -> Vec<Value> {
        self.try_status().and_then(|s| s["mes identités"]["_contenu"].as_array().cloned()).unwrap_or_default()
    }

    /// Attend qu'une identité propose l'action `name` ; rend ses paramètres.
    fn offered(&self, row: usize, name: &str) -> Value {
        until(name, || {
            let r = self.rows();
            r.get(row)?["_actions"].as_array()?.iter().find(|a| a["nom"] == name).map(|a| a["valeurs"].clone())
        })
    }

    /// Termine l'assistant de l'identité `n` (accès web, Nœud injoignable).
    fn finish_wizard(&self, n: u32) {
        let data = self.dir().join(format!("identites/{n}/data"));
        let p = until("assistant", || {
            let p = page(&data)?;
            http(&p, "GET", "/api/status", &Value::Null)?.1.contains("_assistant").then_some(p)
        });
        let peer = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let body = json!({ "adresse du nœud": format!("/ip4/127.0.0.1/tcp/9/p2p/{peer}"), "accès": "web", "langue choisie": "fr" });
        let r = http(&p, "POST", "/api/action/start", &body).unwrap();
        assert_eq!(r.0, 200, "{}", r.1);
    }
}

#[test]
fn several_identities_live_together() {
    let home = temp("identites");
    let mut app = App::start(&home);
    let dir = app.dir();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&dir), mode(&dir.join("dashboard.json"))), (0o700, 0o600));

    // Premier lancement : l'assistant, puis le tableau de bord ; la langue de
    // l'assistant devient celle de S3m.
    app.finish_wizard(1);
    let one = app.offered(0, "sync");
    assert_eq!(std::fs::read_to_string(dir.join("langue")).unwrap(), "fr");
    assert_eq!(app.act("archive", one.clone()).0, 400, "seule identité");

    // Seconde identité, sans arrêter la première.
    assert_eq!(app.act("add", json!({})).0, 200);
    assert_eq!(app.act("add", json!({})).0, 400, "un assistant à la fois");
    app.finish_wizard(2);
    let two = app.offered(1, "sync");
    let url: Value = serde_json::from_str(&app.act("dashboard", one.clone()).1).unwrap();
    assert!(url["ouvrir"].as_str().unwrap().contains("/#token="));

    // Chaque identité est réservée : pas de second programme dessus.
    assert!(s3m_connector::cli::lock_identity(&dir.join("identites/1")).is_err());

    // Démontée, puis montée ; l'autre continue.
    assert_eq!(app.act("unmount", one.clone()).0, 200);
    app.offered(0, "mount");
    assert!(dir.join("identites/1/demontee").exists());
    assert!(s3m_connector::cli::lock_identity(&dir.join("identites/1")).is_ok());
    app.offered(1, "sync");
    assert_eq!(app.act("sync", one.clone()).0, 400, "démontée");
    assert_eq!(app.act("mount", one.clone()).0, 200);
    app.offered(0, "sync");

    // Archivée, réactivée, puis supprimée définitivement avec confirmation.
    assert_eq!(app.act("archive", two).0, 200);
    let archived = || app.try_status().and_then(|s| s["identités archivées"][0]["_actions"][0]["valeurs"].as_object().cloned());
    let which = Value::Object(until("identité archivée", archived));
    assert_eq!(app.rows().len(), 1);
    assert_eq!(app.act("restore", which).0, 200);
    let two = app.offered(1, "archive");
    app.offered(1, "sync");
    assert_eq!(app.act("archive", two).0, 200);
    let mut which = Value::Object(until("identité archivée", archived));
    let gone = dir.join("identites").join(which["dossier"].as_str().unwrap());
    assert_eq!(app.act("purge", which.clone()).0, 400);
    assert!(gone.join("user.seed").exists());
    which["je confirme"] = json!(true);
    assert_eq!(app.act("purge", json!({ "dossier": "../1", "je confirme": true })).0, 400);
    assert_eq!(app.act("purge", which).0, 200);
    assert!(!gone.exists());

    // Second lancement : l'adresse de la page, à usage unique, sans jeton.
    let token = page(&dir).unwrap().1;
    let o = command(&home).stderr(Stdio::piped()).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let url = std::fs::read_to_string(dir.join("setup.url")).unwrap();
    assert!(url.contains("/ouvrir/") && !url.contains(&token), "{url}");

    // Démarrage avec la session.
    let entry = home.join(".config/autostart/s3m-testnet.desktop");
    assert!(!entry.exists(), "décoché au départ");
    assert_eq!(app.act("autostart", json!({})).0, 200);
    assert!(std::fs::read_to_string(&entry).unwrap().contains("--net testnet --session"));
    assert_eq!(app.act("autostart", json!({})).0, 200);
    assert!(!entry.exists());

    let r = app.act("language", json!({ "langue de S3m": "KO" }));
    assert!(r.0 == 200 && r.1.contains("\"KO\""), "{r:?}");
    assert_eq!(std::fs::read_to_string(dir.join("langue")).unwrap(), "ko");

    assert_eq!(app.act("quit", json!({})).0, 200);
    let code = until("arrêt", || app.child.try_wait().unwrap());
    assert!(code.success());
    assert!(!dir.join("s3m.sock").exists());
}

/// Phrase d'une autre identité au démarrage
/// (`deploiement.packaging#phrase-a-ressaisir`) : ressaisie, puis tableau de
/// bord à la même adresse.
#[test]
fn a_wrong_phrase_is_asked_again_before_the_identity_starts() {
    let home = temp("phrase");
    let app = App::start(&home);
    app.finish_wizard(1);
    let dir = app.dir().join("identites/1");
    let running = |dir: &Path| {
        let (_, body) = http(&page(&dir.join("data"))?, "GET", "/api/status", &Value::Null)?;
        (!body.contains("_assistant")).then_some(())
    };
    until("tableau de bord", || running(&dir));
    drop(app);
    let seed = dir.join("user.seed");
    let words = std::fs::read_to_string(&seed).unwrap();
    // Les clés dépendent du réseau.
    let id = s3m_protocol::network::with(Network::Testnet, || {
        let (a, b) = s3m_connector::daemon::user_keys(&words, 0).unwrap();
        s3m_protocol::entries::user_identity(&a, &b).unwrap()
    });
    std::fs::write(dir.join("data/vdf_proof.id"), hex::encode(id)).unwrap();
    std::fs::write(&seed, s3m_connector::daemon::generate_mnemonic().unwrap()).unwrap();

    let _app = App::start(&home);
    let p = until("page de ressaisie", || {
        let p = page(&dir.join("data"))?;
        http(&p, "GET", "/api/status", &Value::Null)?.1.contains("phrase.foreign").then_some(p)
    });
    let r = http(&p, "POST", "/api/action/reenter", &json!({ "phrase de récupération": words })).unwrap();
    assert_eq!(r.0, 200, "{}", r.1);
    until("tableau de bord", || running(&dir));
    assert_eq!(page(&dir.join("data")).unwrap(), p, "même adresse");
    assert_eq!(std::fs::read_to_string(&seed).unwrap().trim(), words.trim());
}

#[test]
fn a_termination_signal_stops_the_application_cleanly() {
    let home = temp("arret");
    let mut app = App::start(&home);
    Command::new("kill").arg(app.child.id().to_string()).status().unwrap();
    let code = until("arrêt", || app.child.try_wait().unwrap());
    assert!(code.success(), "{code}");
    let log = std::fs::read_to_string(app.dir().join("logs/s3m.log")).unwrap();
    assert!(log.contains("stopped"), "{log}");
}

#[test]
fn without_a_screen_the_command_line_program_is_suggested() {
    let o = command(&temp("sans-ecran")).env_remove("S3M_HEADLESS").args(["--lang", "fr"]).stderr(Stdio::piped()).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("s3m-connector"), "{o:?}");
}

#[test]
fn the_installer_adds_the_application_and_removes_only_it() {
    let (home, archive) = (temp("installeur"), temp("archive"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../linux/installer.sh");
    std::fs::copy(script, archive.join("installer.sh")).unwrap();
    let run = |arg: &[&str]| {
        let mut c = Command::new("bash");
        c.arg(archive.join("installer.sh")).args(arg).env_clear().env("HOME", &home);
        c.env("PATH", std::env::var("PATH").unwrap_or_default()).output().unwrap()
    };
    // Archive incomplète : rien n'est installé.
    assert!(!run(&[]).status.success());
    assert!(!home.join(".local").exists());
    for f in ["S3m", "s3m-connector", "s3m-node", "s3m.png"] {
        std::fs::write(archive.join(f), f).unwrap();
    }
    let identity = app_dir(&home).join("identites/1/user.seed");
    std::fs::create_dir_all(identity.parent().unwrap()).unwrap();
    std::fs::write(&identity, "phrase").unwrap();
    let o = run(&[]);
    assert!(o.status.success(), "{o:?}");
    let (bin, entry) = (home.join(".local/bin/S3m"), home.join(".local/share/applications/s3m.desktop"));
    assert_eq!(std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777, 0o755);
    let text = std::fs::read_to_string(&entry).unwrap();
    assert!(text.contains(&format!("Exec=\"{}\"\n", bin.display())), "{text}");
    // Mise à jour, puis retrait.
    assert!(run(&[]).status.success());
    assert!(run(&["--retirer"]).status.success());
    assert!(!bin.exists() && !entry.exists());
    assert!(identity.exists());
}
