//! `s3m-connector` sans argument — id `deploiement.packaging`
//! § Premier lancement en ligne de commande : rangement de l'application,
//! instance unique, assistant servi à l'adresse du futur tableau de bord.

use std::path::{Path, PathBuf};

use s3m_protocol::i18n::tr;

use crate::{identities, setup};

/// Verrou d'instance unique, commun à `S3m` et à `s3m-connector` : relâché
/// quand le fichier rendu est fermé, même après un arrêt brutal. `None` :
/// une autre instance tourne.
pub fn single_instance(app: &Path) -> std::io::Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(app.join("s3m.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Réserve l'identité rangée dans `dir` : jamais servie par deux programmes
/// (`S3m`, `s3m-connector` avec ou sans configuration).
pub fn lock_identity(dir: &Path) -> Result<std::fs::File, String> {
    s3m_protocol::vault::private_dir(dir).map_err(|e| e.to_string())?;
    single_instance(dir)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "S3m est déjà lancé sous ce compte.".into())
}

/// Dossier de l'identité dont `config` est la configuration, si elle est dans
/// le rangement `app` de l'application.
pub fn identity_of(app: &Path, config: &Path) -> Option<PathBuf> {
    let (app, config) = (std::fs::canonicalize(app).ok()?, std::fs::canonicalize(config).ok()?);
    let dir = config.parent()?;
    (dir.parent()? == identities::identities_dir(&app)).then(|| dir.to_path_buf())
}

/// Identité à lancer dans le rangement `app` : la seule montée. Plusieurs :
/// une commande par identité, sans choisir à la place de l'utilisateur.
pub fn only_identity(app: &Path) -> Result<PathBuf, String> {
    identities::arrange(app)?;
    let all = identities::list(app);
    let mounted: Vec<&PathBuf> = all.iter().map(|(_, d)| d).filter(|d| identities::is_mounted(d)).collect();
    match (mounted.as_slice(), all.as_slice()) {
        ([one], _) => Ok((*one).clone()),
        // La seule identité est démontée : son lancement est demandé ici.
        ([], [(_, one)]) => Ok(one.clone()),
        _ => {
            let net = s3m_protocol::network::current();
            let cmds: String = all
                .iter()
                .map(|(_, d)| format!("\n  s3m-connector --net {net} \"{}\"", d.display()))
                .collect();
            Err(format!("{}{cmds}", tr("Plusieurs identités sur cet ordinateur : lancez celle de votre choix.")))
        }
    }
}

/// Un navigateur peut s'ouvrir dans cette session : écran présent, pas de
/// connexion SSH.
pub fn has_screen(var: impl Fn(&str) -> Option<String>) -> bool {
    let set = |k: &str| var(k).is_some_and(|v| !v.is_empty());
    !set("SSH_CONNECTION") && (cfg!(any(windows, target_os = "macos")) || set("DISPLAY") || set("WAYLAND_DISPLAY"))
}

/// Commande à lancer sur l'ordinateur de l'utilisateur pour ouvrir ici, dans
/// son navigateur, l'adresse `url`.
pub fn tunnel_command(url: &str, var: impl Fn(&str) -> Option<String>) -> Option<String> {
    let port: u16 = url.strip_prefix("http://localhost:")?.split('/').next()?.parse().ok()?;
    let user = var("USER").filter(|u| !u.is_empty()).unwrap_or_else(|| "<compte>".into());
    // SSH_CONNECTION : client, port, serveur, port.
    let host = var("SSH_CONNECTION")
        .and_then(|c| c.split_whitespace().nth(2).map(str::to_string))
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string()).filter(|h| !h.is_empty()))
        .unwrap_or_else(|| "<ordinateur>".into());
    Some(format!("ssh -L {port}:localhost:{port} {user}@{host}"))
}

/// Ouvre une adresse ou un dossier avec le programme du bureau.
pub fn open(target: &str) -> std::io::Result<()> {
    let program = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let mut child = std::process::Command::new(program)
        .arg(target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    // Attendu à part : pas de processus zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// Premier lancement : assistant jusqu'à l'écriture de la configuration,
/// rendue une fois l'adresse libérée pour le tableau de bord.
pub async fn first_run(dir: PathBuf) -> Result<PathBuf, String> {
    let reenter = setup::phrase_problem(&dir).is_some();
    let (url, done, server) = setup::serve_setup_in_place(dir).await?;
    println!("{}", tr(if reenter {
        "La phrase de récupération de cette identité ne se lit pas : ressaisissez-la dans votre navigateur."
    } else {
        "Premier lancement : terminez la configuration dans votre navigateur."
    }));
    println!("{}", tr(&format!("Assistant : {url}")));
    let var = |k: &str| std::env::var(k).ok();
    let opened = has_screen(var)
        && server.opener().url().and_then(|u| open(&u)).is_ok();
    if !opened {
        if let Some(c) = tunnel_command(&url, var) {
            println!("{}", tr("Cet ordinateur n'a pas d'écran ? Depuis le vôtre, lancez cette commande, puis ouvrez l'adresse ci-dessus :"));
            println!("  {c}");
        }
    }
    let path = done.await.map_err(|_| "assistant interrompu".to_string())?;
    release(&url, &server).await;
    if !reenter {
        println!("{}", tr("Le premier rattachement demande un calcul d'une à deux minutes, plus sur un petit ordinateur. Laissez S3m ouvert pendant ce temps : l'arrêter le fait recommencer."));
    }
    Ok(path)
}

/// Arrête l'assistant servi à `url` : réponse au dernier clic partie,
/// connexions fermées, puis port libre pour le tableau de bord.
pub async fn release(url: &str, server: &crate::local_http::ServerStop) {
    let port = url.trim_start_matches("http://localhost:").split('/').next().and_then(|p| p.parse().ok()).unwrap_or(0);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    server.stop();
    for _ in 0..50 {
        if s3m_protocol::local_api::bind_loopback(port).is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
