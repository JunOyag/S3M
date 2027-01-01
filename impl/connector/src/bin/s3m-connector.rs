//! `s3m-connector` — exécutable du Connecteur (`deploiement.packaging`).
//!
//! ```text
//! s3m-connector                     assistant, puis démarrage (Linux, macOS)
//! s3m-connector init <répertoire>   phrase de récupération, sel, config
//! s3m-connector <config.json>       démarre le Connecteur
//! ```

use std::path::{Path, PathBuf};

use s3m_connector::daemon::*;

fn system_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn init(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    s3m_protocol::vault::private_dir(dir)?;
    let seed = dir.join("user.seed");
    if s3m_protocol::vault::storage(&seed) != s3m_protocol::vault::Storage::Missing {
        return Err(format!("{} existe déjà", seed.display()).into());
    }
    let mnemonic = generate_mnemonic()?;
    s3m_protocol::vault::write_private(&seed, (mnemonic.clone() + "\n").as_bytes())?;
    start_phrase_history(&seed, &dir.join("data"), (&mnemonic, 0), s3m_protocol::phrase_history::Kind::Created, system_clock())?;
    let (_, pub_user) = user_keys(&mnemonic, 0)?;
    let salt = hex::encode(&random32()?[..16]);
    let config = Config {
        seed_file: "user.seed".into(),
        identity_index: 0,
        data_dir: "data".into(),
        node: NodeLink {
            addr: "/ip4/<IP du Nœud>/tcp/4001/p2p/<PeerId du Nœud>".into(),
            node_id: "<node_id du Nœud>".into(),
            salt: salt.clone(),
        },
        api_port: 8766,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: DEFAULT_WATCH_INTERVAL_S,
        mount_point: Some("P:".into()),
        access: None,
        folder: None,
        dht_bootstrap: vec![],
        auto_attach: true,
        emergency_write: true,
        n_secours: s3m_connector::emergency::DEFAULT_N_SECOURS,
        free_after_days: 0,
        always_free: false,
        free_dispersed_only: false,
        keep_offline: vec![],
        cache_dir: None,
        cache_max_bytes: s3m_connector::block_cache::DEFAULT_MAX_BYTES,
        audit: Default::default(),
        source: None,
    };
    let cfg = dir.join("connector.json");
    std::fs::write(&cfg, serde_json::to_string_pretty(&config)?)?;
    println!("{}", s3m_protocol::i18n::tr(&format!(
        "Phrase de récupération écrite dans {} : copiez-la hors de cet ordinateur.",
        seed.display()
    )));
    println!("{}", s3m_protocol::i18n::tr("Rattachement automatique activé : si le Nœud l'accepte, son opérateur n'a rien à faire."));
    println!("{}", s3m_protocol::i18n::tr("Sinon, transmettez ceci à l'opérateur du Nœud (action « Rattacher un utilisateur ») :"));
    println!("  user_id: {}", hex::encode(pub_user));
    println!("  salt:    {salt}");
    println!("{}", s3m_protocol::i18n::tr(&format!(
        "Renseignez ensuite l'adresse et le node_id du Nœud dans {}.",
        cfg.display()
    )));
    Ok(())
}

/// Fichier de configuration désigné en argument : un dossier vaut son
/// `connector.json` ; dossier sans configuration : message qui indique `init`.
fn config_arg(arg: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(arg);
    if p.is_dir() {
        let f = p.join("connector.json");
        if f.is_file() {
            return Ok(f);
        }
        return Err(format!(
            "{} est un dossier sans connector.json : créez d'abord le Connecteur avec « s3m-connector{net} init {} »",
            p.display(),
            p.display(),
            net = match s3m_protocol::network::current() {
                s3m_protocol::network::Network::Mainnet => String::new(),
                n => format!(" --net {n}"),
            }
        ));
    }
    if !p.exists() {
        return Err(format!("{} introuvable", p.display()));
    }
    Ok(p)
}

/// Coffre local : phrase en clair rangée dans celui du système, puis démarrage.
async fn start_protected(c: Config) -> Result<(std::sync::Arc<Shared>, String), DaemonError> {
    s3m_protocol::vault::auto_protect(&c.seed_file);
    start(c, std::sync::Arc::new(system_clock)).await
}

/// Démarre le Connecteur ; quand l'identité doit redémarrer (nouveau Nœud
/// après une migration, sel retrouvé, rotation), il s'arrête et repart sur
/// la configuration relue, dans le même processus.
async fn run(path: &Path, net: s3m_protocol::network::Network, in_app: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::Ordering::SeqCst;
    loop {
        let c = Config::load(path)?;
        // Rangement de l'application : déjà propre au réseau.
        let c = if in_app { c } else { c.for_network(net) };
        let (shared, url) = start_protected(c.with_trusted_bootstrap(net)).await?;
        println!("{}", s3m_protocol::i18n::tr("Connecteur démarré."));
        println!("{}", s3m_protocol::i18n::tr(&format!("Tableau de bord : {url}")));
        let restart = async {
            while !shared.restart_identity.load(SeqCst) {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };
        tokio::select! {
            _ = stop_signal() => {
                shutdown(shared).await;
                // Un envoi interrompu ne retient pas le programme : le journal
                // local le reprendra.
                std::process::exit(0);
            }
            _ = restart => {}
        }
        println!("{}", s3m_protocol::i18n::tr("Redémarrage de l'identité avec sa configuration mise à jour."));
        stop(shared).await;
    }
}

/// Sans argument (`deploiement.packaging#ligne-de-commande`) : l'identité du
/// rangement de l'application, créée par l'assistant la première fois.
async fn run_app(net: s3m_protocol::network::Network) -> Result<(), Box<dyn std::error::Error>> {
    use s3m_connector::{cli, setup};
    if cfg!(windows) {
        return Err("lancez S3m.exe : il ouvre l'assistant et garde vos identités. Cette commande demande une configuration.".into());
    }
    let app = setup::app_dir();
    s3m_protocol::vault::private_dir(&app)?;
    let Some(_lock) = cli::single_instance(&app)? else {
        return Err("S3m est déjà lancé sous ce compte.".into());
    };
    let dir = cli::only_identity(&app)?;
    let _own = cli::lock_identity(&dir)?;
    // Phrase ressaisie sans configuration : l'assistant suit.
    while setup::needs_assistant(&dir) {
        tokio::select! {
            r = cli::first_run(dir.clone()) => { r?; }
            _ = stop_signal() => return Ok(()),
        };
    }
    run(&setup::config_path(&dir), net, true).await
}

/// Demande d'arrêt : Ctrl+C, ou SIGTERM (`docker stop`, systemd).
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() {
    s3m_protocol::presence::enable();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Version (`deploiement.packaging#version`) : première ligne, ou seule
    // avec `--version`.
    println!("s3m-connector {}", s3m_connector::BUILD);
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return;
    }
    // Langue de la console (`deploiement.packaging#langue-console`) :
    // `--lang <fr|en|ko>`, anglais par défaut.
    match s3m_protocol::i18n::take_lang_arg(&mut args) {
        Ok(l) => s3m_protocol::i18n::set_ui_lang(l.unwrap_or_default()),
        Err(e) => {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("erreur : {e}")));
            std::process::exit(2);
        }
    }
    // Réseau (`network.reseaux`) : `--net <mainnet|testnet>`, mainnet par défaut.
    let net = match s3m_connector::daemon::take_network(&mut args) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("erreur : {e}")));
            std::process::exit(2);
        }
    };
    println!("{}", s3m_protocol::i18n::tr(&format!("Réseau : {net}")));
    let result: Result<(), Box<dyn std::error::Error>> = match args.as_slice() {
        [] => run_app(net).await,
        [cmd, dir] if cmd == "init" => init(Path::new(dir)),
        [config] => match config_arg(config) {
            Err(e) => Err(e.into()),
            Ok(path) => match s3m_connector::cli::identity_of(&s3m_connector::setup::app_dir(), &path) {
                // Une des identités du rangement de l'application.
                Some(dir) => match s3m_connector::cli::lock_identity(&dir) {
                    Ok(_own) => run(&path, net, true).await,
                    Err(e) => Err(e.into()),
                },
                None => run(&path, net, false).await,
            },
        },
        _ => Err("usage : s3m-connector [--net mainnet|testnet] [--lang fr|en|ko] | s3m-connector [--net mainnet|testnet] [--lang fr|en|ko] init <répertoire> | s3m-connector [--net mainnet|testnet] [--lang fr|en|ko] <config.json>".into()),
    };
    if let Err(e) = result {
        eprintln!("{}", s3m_protocol::i18n::tr(&format!("erreur : {e}")));
        std::process::exit(1);
    }
}
