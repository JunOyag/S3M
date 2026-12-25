//! `s3m-connector` sans argument (`deploiement.packaging#ligne-de-commande`).

use s3m_connector::cli::{has_screen, identity_of, lock_identity, only_identity, single_instance, tunnel_command};

fn temp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_second_instance_is_refused_until_the_first_one_ends() {
    let d = temp("lock");
    let first = single_instance(&d).unwrap().expect("libre");
    assert!(single_instance(&d).unwrap().is_none());
    drop(first);
    // Un programme lancé au même moment par un autre essai garde une copie du
    // verrou jusqu'à son démarrage effectif.
    let free = (0..40).any(|_| {
        single_instance(&d).unwrap().is_some() || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            false
        }
    });
    assert!(free, "verrou relâché");
}

#[test]
fn one_identity_is_chosen_several_are_listed() {
    let d = temp("identites");
    let one = only_identity(&d).unwrap();
    assert_eq!(one, d.join("identites").join("1"));
    assert!(one.is_dir(), "créée pour l'assistant");
    std::fs::write(one.join("connector.json"), "{}").unwrap();
    // Démontée, mais seule : lancée quand même.
    s3m_connector::identities::set_mounted(&one, false).unwrap();
    assert_eq!(only_identity(&d).unwrap(), one);
    s3m_connector::identities::set_mounted(&one, true).unwrap();
    // Reconnue par le chemin de sa configuration, et servie une seule fois.
    assert_eq!(identity_of(&d, &one.join("connector.json")), Some(std::fs::canonicalize(&one).unwrap()));
    let held = lock_identity(&one).unwrap();
    assert!(lock_identity(&one).is_err());
    drop(held);
    let elsewhere = temp("ailleurs").join("connector.json");
    std::fs::write(&elsewhere, "{}").unwrap();
    assert_eq!(identity_of(&d, &elsewhere), None);
    let two = d.join("identites").join("2");
    std::fs::create_dir_all(&two).unwrap();
    std::fs::write(two.join("connector.json"), "{}").unwrap();
    let e = only_identity(&d).unwrap_err();
    assert!(e.contains(&one.display().to_string()) && e.contains(&two.display().to_string()), "{e}");
    // Une seule montée : celle-là.
    s3m_connector::identities::set_mounted(&one, false).unwrap();
    assert_eq!(only_identity(&d).unwrap(), two);
}

#[test]
fn a_browser_opens_only_in_a_session_with_a_screen() {
    let env = |list: &'static [(&'static str, &'static str)]| {
        move |k: &str| list.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    };
    if cfg!(target_os = "linux") {
        assert!(!has_screen(env(&[])));
        assert!(!has_screen(env(&[("DISPLAY", "")])));
        assert!(has_screen(env(&[("DISPLAY", ":0")])));
        assert!(has_screen(env(&[("WAYLAND_DISPLAY", "wayland-0")])));
    }
    // Affichage déporté : le navigateur est sur l'autre ordinateur.
    assert!(!has_screen(env(&[("DISPLAY", ":10"), ("SSH_CONNECTION", "10.0.0.2 5000 10.0.0.9 22")])));
    assert_eq!(
        tunnel_command("http://localhost:8766/#token=ab", env(&[("USER", "lea"), ("SSH_CONNECTION", "10.0.0.2 5000 10.0.0.9 22")])).unwrap(),
        "ssh -L 8766:localhost:8766 lea@10.0.0.9"
    );
}

/// Programme réel, sans écran : première fois, fois suivantes, seconde
/// instance, port pris et droits des fichiers.
#[cfg(unix)]
mod program {
    use super::temp;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct Running {
        child: Child,
        url: String,
        seen: String,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn command(home: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_s3m-connector"));
        c.args(["--net", "testnet", "--lang", "fr"])
            .env_clear()
            .env("HOME", home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped());
        c
    }

    /// Lance le programme et attend la ligne qui commence par `label`.
    fn run(home: &Path, label: &str) -> Running {
        let mut child = command(home).spawn().unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || BufReader::new(out).lines().map_while(Result::ok).for_each(|l| drop(tx.send(l))));
        let (mut seen, until) = (String::new(), Instant::now() + Duration::from_secs(60));
        let url = loop {
            let Ok(l) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) else {
                let _ = child.kill();
                let mut e = String::new();
                child.stderr.take().unwrap().read_to_string(&mut e).unwrap();
                panic!("« {label} » attendu : {seen}{e}");
            };
            seen.push_str(&l);
            seen.push('\n');
            if let Some(u) = l.strip_prefix(label) {
                break u.trim().to_string();
            }
        };
        // La suite de la sortie continue d'être lue.
        std::thread::sleep(Duration::from_millis(300));
        seen.extend(rx.try_iter().map(|l| l + "\n"));
        std::thread::spawn(move || rx.iter().for_each(drop));
        Running { child, url, seen }
    }

    fn port_token(url: &str) -> (u16, String) {
        let (a, t) = url.strip_prefix("http://localhost:").unwrap().split_once("/#token=").unwrap();
        (a.parse().unwrap(), t.to_string())
    }

    fn http(url: &str, method: &str, path: &str, body: &str) -> Option<String> {
        let (port, token) = port_token(url);
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).ok()?;
        let mut r = String::new();
        s.read_to_string(&mut r).ok()?;
        Some(r)
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_first_run_opens_the_assistant_then_the_dashboard_at_the_same_address() {
        let home = temp("lancement");
        let app = home.join(".local/share/S3m/testnet");
        let id = app.join("identites/1");
        let r = run(&home, "Assistant :");
        assert!(r.seen.contains("ssh -L "), "sans écran, commande du tunnel : {}", r.seen);
        let words = std::fs::read_to_string(id.join("user.seed")).unwrap();
        assert!(!r.seen.contains(words.trim()), "phrase jamais dans la console");
        assert!(http(&r.url, "GET", "/api/status", "").unwrap().contains("\"_assistant\":true"));
        for d in [app.clone(), id.join("data")] {
            assert_eq!(mode(&d), 0o700, "{}", d.display());
        }
        assert_eq!(mode(&id.join("data/dashboard.json")), 0o600);

        // Seconde instance : refusée, sans gêner la première.
        let o = command(&home).output().unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("déjà lancé"), "{o:?}");

        // Nœud injoignable : le Connecteur démarre quand même.
        let peer = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let body = format!("{{\"adresse du nœud\":\"/ip4/127.0.0.1/tcp/9/p2p/{peer}\",\"accès\":\"web\"}}");
        let a = http(&r.url, "POST", "/api/action/start", &body).unwrap();
        assert!(a.starts_with("HTTP/1.1 200"), "{a}");
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            assert!(Instant::now() < until, "tableau de bord attendu à la même adresse");
            // Même port, même jeton.
            if http(&r.url, "GET", "/api/status", "").is_some_and(|s| s.starts_with("HTTP/1.1 200") && !s.contains("_assistant")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        let url = r.url.clone();
        drop(r);

        // Fois suivantes : pas d'assistant, même adresse.
        let again = run(&home, "Tableau de bord :");
        assert_eq!(again.url, url);
        assert!(!again.seen.contains("Assistant"), "{}", again.seen);
    }

    #[test]
    fn an_abandoned_assistant_comes_back_with_the_same_phrase_on_a_free_port() {
        // Port habituel pris : un autre est choisi.
        let busy = std::net::TcpListener::bind(("127.0.0.1", s3m_connector::setup::CLI_PORT));
        let home = temp("abandon");
        let seed = home.join(".local/share/S3m/testnet/identites/1/user.seed");
        let first = run(&home, "Assistant :");
        // Tenu par ce test, ou par l'autre au même moment.
        if busy.is_ok() {
            assert_ne!(port_token(&first.url).0, s3m_connector::setup::CLI_PORT);
        }
        let words = std::fs::read_to_string(&seed).unwrap();
        let url = first.url.clone();
        drop(first);
        let second = run(&home, "Assistant :");
        assert_eq!(second.url, url);
        assert_eq!(std::fs::read_to_string(&seed).unwrap(), words);
    }
}

#[cfg(windows)]
#[test]
fn windows_points_to_the_application() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_s3m-connector")).args(["--lang", "fr"]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("S3m.exe"));
}
