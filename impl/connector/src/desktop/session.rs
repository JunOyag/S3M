//! Session du bureau : journal, notifications, navigateur, démarrage
//! automatique, second lancement.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use s3m_protocol::i18n::{english, tr};
use s3m_protocol::network::{self, Network};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{clock, colon, Msg, Tx};
use crate::{cli, daemon};

static LOG: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Ligne du journal, en anglais.
pub fn log(msg: &str) {
    if let Some(f) = LOG.lock().unwrap().as_mut() {
        let _ = writeln!(f, "{} {msg}", clock());
    }
}

/// Ouvre `logs/s3m.log` ; lignes au-delà de la conservation retirées, puis
/// chaque jour.
pub fn start_log(app: &Path) {
    let logs = app.join("logs");
    let _ = s3m_protocol::vault::private_dir(&logs);
    let purge = move || {
        let mut f = LOG.lock().unwrap();
        let path = logs.join("s3m.log");
        let _ = daemon::purge_log(&path, daemon::log_days(&logs), clock());
        *f = std::fs::OpenOptions::new().create(true).append(true).open(path).ok();
    };
    purge();
    std::panic::set_hook(Box::new(|p| log(&format!("panic: {p}"))));
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(86_400));
        purge();
    });
}

/// Mode d'essai (`S3M_HEADLESS`) : ni navigateur ni notification ; la dernière
/// adresse à ouvrir est écrite dans `setup.url`.
pub fn headless() -> bool {
    std::env::var_os("S3M_HEADLESS").is_some()
}

/// Ouvre une adresse ou un dossier avec le programme du bureau.
pub fn open(app: &Path, target: &str) -> std::io::Result<()> {
    if headless() {
        return s3m_protocol::vault::write_private(&app.join("setup.url"), target.as_bytes());
    }
    cli::open(target)
}

/// Texte sans balise pour un service qui interprète du HTML simple.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Notification du bureau dans la langue de S3m ; `prefix` : nom de
/// l'identité, jamais traduit.
pub fn notify(prefix: Option<&str>, text: &str) {
    let (shown, logged) = match prefix {
        Some(p) => (format!("{p}{}{}", colon(), tr(text)), format!("{p}: {}", english(text))),
        None => (tr(text), english(text)),
    };
    log(&format!("notification: {logged}"));
    if headless() {
        return;
    }
    tokio::spawn(async move {
        if let Err(e) = send_notification(&shown).await {
            log(&format!("notification: {e}"));
        }
    });
}

async fn send_notification(text: &str) -> zbus::Result<()> {
    const NAME: &str = "org.freedesktop.Notifications";
    const PATH: &str = "/org/freedesktop/Notifications";
    let bus = zbus::Connection::session().await?;
    let caps: Vec<String> = bus.call_method(Some(NAME), PATH, Some(NAME), "GetCapabilities", &()).await?.body().deserialize()?;
    let body = if caps.iter().any(|c| c == "body-markup") { escape(text) } else { text.to_string() };
    let hints: std::collections::HashMap<&str, zbus::Variant> = Default::default();
    // Application, remplace, icône, titre, texte, boutons, indices, durée.
    let args = ("S3m", 0u32, "s3m", "S3m", body, Vec::<&str>::new(), hints, -1i32);
    bus.call_method(Some(NAME), PATH, Some(NAME), "Notify", &args).await?;
    Ok(())
}

/// Fichier de démarrage avec la session, un par réseau.
pub fn autostart_file(config_home: &Path, net: Network) -> PathBuf {
    let name = match net {
        Network::Mainnet => "s3m.desktop".to_string(),
        n => format!("s3m-{n}.desktop"),
    };
    config_home.join("autostart").join(name)
}

/// Contenu de ce fichier pour le programme `exe`.
pub fn autostart_entry(exe: &str, net: Network) -> String {
    // Argument entre guillemets (échappement de la ligne de commande), puis
    // échappement des textes du fichier : chaque `\` est doublé.
    let mut arg = String::new();
    for c in exe.chars() {
        match c {
            '"' | '`' | '$' | '\\' => arg.extend(['\\', c]),
            '%' => arg.push_str("%%"),
            c => arg.push(c),
        }
    }
    let arg = arg.replace('\\', "\\\\");
    format!("[Desktop Entry]\nType=Application\nName=S3m\nExec=\"{arg}\" --net {net} --session\nIcon=s3m\nTerminal=false\n")
}

fn own_autostart() -> PathBuf {
    // Un chemin relatif est à ignorer (spécification XDG).
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| s3m_protocol::local_fs::home().join(".config"));
    autostart_file(&base, network::current())
}

pub fn autostart_enabled() -> bool {
    // Les réglages du bureau peuvent désactiver l'entrée sans l'effacer.
    std::fs::read_to_string(own_autostart()).is_ok_and(|s| {
        !s.lines().any(|l| matches!(l.trim(), "Hidden=true" | "X-GNOME-Autostart-enabled=false"))
    })
}

pub fn set_autostart(on: bool) -> std::io::Result<()> {
    let file = own_autostart();
    if on {
        let exe = std::env::current_exe()?.display().to_string();
        // Programme remplacé par une mise à jour pendant qu'il tourne.
        let exe = exe.trim_end_matches(" (deleted)");
        std::fs::create_dir_all(file.parent().expect("dossier autostart"))?;
        return std::fs::write(&file, autostart_entry(exe, network::current()));
    }
    match std::fs::remove_file(&file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Prise du second lancement, dans le dossier de l'application (réservé au
/// compte).
fn socket(app: &Path) -> PathBuf {
    app.join("s3m.sock")
}

pub fn forget_socket(app: &Path) {
    let _ = std::fs::remove_file(socket(app));
}

/// Répond aux lancements suivants par l'adresse de la page à ouvrir.
pub fn listen(app: &Path, tx: Tx) {
    forget_socket(app);
    let l = match tokio::net::UnixListener::bind(socket(app)) {
        Ok(l) => l,
        Err(e) => return log(&format!("second start: {e}")),
    };
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (reply, url) = tokio::sync::oneshot::channel();
            if tx.send(Msg::PageUrl(reply)).is_err() {
                return;
            }
            if let Ok(u) = url.await {
                let _ = s.write_all(u.as_bytes()).await;
            }
        }
    });
}

/// Adresse de la page de l'instance qui tourne déjà ; `None` si c'est
/// `s3m-connector`, qui n'en a pas.
pub async fn ask_running(app: &Path) -> Option<String> {
    let mut s = tokio::net::UnixStream::connect(socket(app)).await.ok()?;
    let mut url = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_string(&mut url)).await.ok()?.ok()?;
    (!url.is_empty()).then_some(url)
}

/// Demande d'arrêt : Ctrl+C, SIGTERM, ou fin de session (SIGHUP).
pub async fn stop_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let wait = |k| async move {
        match signal(k) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = wait(SignalKind::terminate()) => {}
        _ = wait(SignalKind::interrupt()) => {}
        _ = wait(SignalKind::hangup()) => {}
    }
}
