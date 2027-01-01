//! `s3m-node` — exécutable du Nœud (`deploiement.packaging`).
//!
//! ```text
//! s3m-node init <répertoire>   crée la configuration
//! s3m-node init <répertoire> --identite
//!                              crée aussi une identité neuve (node.seed), sans
//!                              assistant : Nœuds d'essai créés par script
//! s3m-node essais-reconcilier <racine>
//!                              Nœuds d'essai arrêtés de <racine>\node* :
//!                              fragments introuvables chez leur détenteur
//!                              oubliés, listes noires vidées
//! s3m-node blacklist-clear <config.json>
//!                              vide la liste noire (Nœud arrêté)
//! s3m-node <config.json>       démarre le Nœud (premier lancement : identité
//!                              temporaire et assistant, deploiement.appairage-admin)
//! ```
//!
//! Option `--lang <fr|en|ko>`, à toute place
//! (`deploiement.packaging#langue-console`) : langue de la sortie console,
//! anglais par défaut ; les fichiers du journal restent en anglais.
//!
//! Option `--net <mainnet|testnet>`, à toute place (`network.reseaux`) :
//! réseau du processus, mainnet par défaut. Les données sont rangées dans
//! `<data_dir>/<réseau>/` et `<volume>/<réseau>/`.

use std::path::{Path, PathBuf};

use s3m_node::daemon::{start_with, Config, VolumeSpec, ASSETS};
use s3m_node::local_http::Switch;
use s3m_protocol::i18n::tr;

fn init(dir: &Path, identity: bool) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    if dir.join("node.json").exists() {
        return Err(format!("{} existe déjà", dir.join("node.json").display()).into());
    }
    let config = Config {
        seed_file: "node.seed".into(),
        identity_index: 0,
        data_dir: "data".into(),
        volumes: vec![VolumeSpec {
            volume_id: 1,
            mount_path: PathBuf::from("data/volume1"),
            max_capacity_bytes: 100 << 30,
            draining: false,
        }],
        listen: s3m_node::daemon::default_listen(),
        dht_listen: None,
        blocks_listen: None,
        bootstrap: vec![],
        trusted_bootstrap: true,
        api_port: 8765,
        dispersal: Default::default(),
        upkeep: Default::default(),
        public_ip: None,
        public_port: None,
        public_ip6: None,
        ipv6: true,
        partnering: Default::default(),
        partner_policy: Default::default(),
        attach: Default::default(),
        record_user_ips: true,
        history_days: 30,
        alerts: Default::default(),
        store_check: Default::default(),
        monitoring: Default::default(),
        disk_thresholds: Default::default(),
        journal_days: 90,
        // Configuration initiale (`deploiement.appairage-admin#temporaire`) :
        // pas d'UPnP (activé dès l'identité fixée par l'assistant), annonce
        // mDNS. `--identite` (essais) garde ces réglages.
        upnp: false,
        relay_server: true,
        relay_limits: Default::default(),
        relays: vec![],
        force_relay: false,
        mdns: true,
        remote_admin: true,
        admin_listen: s3m_node::daemon::default_admin_listen(),
        admin_totp_serial: 0,
        source: None,
    };
    std::fs::write(
        dir.join("node.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    if identity {
        // Identité neuve : la phrase reste dans node.seed (Nœud d'essai).
        let phrase = s3m_node::daemon::generate_mnemonic()?;
        s3m_protocol::vault::write_private(&dir.join("node.seed"), phrase.as_bytes())?;
        s3m_node::daemon::start_phrase_history(&s3m_node::daemon::Config { seed_file: dir.join("node.seed"), ..config.clone() }, &phrase, s3m_protocol::phrase_history::Kind::Created)?;
        std::fs::write(
            s3m_node::daemon::new_identity_marker(&dir.join("node.seed")),
            b"",
        )?;
        println!("{}", tr(&format!("Nouvelle identité écrite dans {}", dir.join("node.seed").display())));
    } else {
        println!("{}", tr("Au premier lancement, le Nœud propose une nouvelle identité ou la restauration d'une identité existante."));
    }
    println!("{}", tr(&format!("Configuration : {}", dir.join("node.json").display())));
    Ok(())
}

/// Fichier de configuration désigné en argument : un dossier vaut son
/// `node.json` ; dossier sans configuration : message qui indique `init`.
fn config_arg(arg: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(arg);
    if p.is_dir() {
        let f = p.join("node.json");
        if f.is_file() {
            return Ok(f);
        }
        return Err(format!(
            "{} est un dossier sans node.json : créez d'abord le Nœud avec « s3m-node{net} init {} »",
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

/// Configuration sous le réseau courant (dossiers `<réseau>/`).
fn load_config(path: &Path) -> Result<Config, s3m_node::daemon::DaemonError> {
    Ok(Config::load(path)?.for_network(s3m_protocol::network::current()))
}

/// Retire `--net <réseau>` (ou `--net=<réseau>`) des arguments et fixe le
/// réseau du processus ; mainnet sans option.
fn take_network(args: &mut Vec<String>) -> Result<(), String> {
    let mut net = s3m_protocol::network::Network::Mainnet;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = args[i].strip_prefix("--net=") {
            net = v.parse()?;
            args.remove(i);
        } else if args[i] == "--net" {
            let v = args.get(i + 1).ok_or("--net : réseau attendu (mainnet ou testnet)")?;
            net = v.parse()?;
            args.drain(i..i + 2);
        } else {
            i += 1;
        }
    }
    s3m_protocol::network::set_current(net);
    Ok(())
}

/// Variable posée sur le processus relancé par « Redémarrer le Nœud ».
const RESTARTED_ENV: &str = "S3M_NODE_RESTARTED";

async fn run(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut c = load_config(path)?;
    let switch = Switch::new();
    std::fs::create_dir_all(&c.data_dir)?;
    // Relancé : l'ancien processus libère ses ports en quittant.
    let restarted = std::env::var_os(RESTARTED_ENV).is_some();
    let mut tries = 0;
    let url = loop {
        match switch.serve(c.api_port, ASSETS, Some(&c.data_dir)).await {
            Ok(u) => break u,
            Err(_) if restarted && tries < 60 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    println!("{}", tr(&format!("Tableau de bord : {url}")));
    // Coffre local (`deploiement.packaging#coffre-local`) : phrase en
    // clair rangée dans le coffre du système ; sous phrase de passe, le
    // Nœud attend d'être déverrouillé (ici ou à distance).
    use s3m_protocol::vault::{self, Storage};
    if vault::storage(&c.seed_file) == Storage::Missing {
        or_stop(s3m_node::setup::run(&mut c, &switch)).await?;
    }
    if vault::auto_protect(&c.seed_file) == Storage::Passphrase {
        // Relancé par « Redémarrer » : phrase transmise par le parent.
        if restarted {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_ok() && !line.trim().is_empty() {
                vault::provide(&c.seed_file, &line);
            }
        }
        if vault::read(&c.seed_file).is_err() {
            or_stop(s3m_node::unlock::wait(&c, &switch)).await?;
        }
    }
    let shared = match or_stop(start_with(c, &switch)).await {
        Ok(s) => s,
        Err(e) => {
            // Le tableau de bord reste ouvert pour expliquer l'arrêt.
            eprintln!("{}", tr(&format!("erreur : {e}")));
            eprintln!("{}", tr(&format!("Tableau de bord : {url} (Ctrl+C pour quitter)")));
            stop_signal().await;
            return Err(e.into());
        }
    };
    println!("{}", tr(&format!("Nœud {} démarré.", shared.peer_id)));
    if let Some(a) = &shared.blocks_addr {
        println!("{}", tr(&format!("Échange de blocs : {a}")));
    }
    let restart = tokio::select! {
        _ = stop_signal() => false,
        _ = shared.restart.notified() => true,
    };
    if restart {
        // Laisse partir la réponse au dashboard.
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    }
    let _ = s3m_node::daemon::save(&shared);
    shared.monitor.lock().unwrap().flush(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|t| t.as_secs()).unwrap_or(0),
    );
    if let Ok(mut d) =
        tokio::time::timeout(std::time::Duration::from_secs(20), shared.dispersal.lock()).await
    {
        // Base en échec : copie de secours de l'état exact (`#copie-secours`).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.as_secs())
            .unwrap_or(0);
        s3m_node::daemon::persist_dispersal(&shared, &mut d, now, true);
    }
    if restart {
        relaunch(path)?;
        std::process::exit(0);
    }
    Ok(())
}

/// Attend `f`, ou quitte sur demande : tant que le Nœud ne tourne pas, il n'y a
/// rien à fermer. En conteneur (processus 1), le système n'arrête pas de
/// lui-même un programme qui n'écoute pas cette demande.
async fn or_stop<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::select! {
        r = f => r,
        _ = stop_signal() => std::process::exit(0),
    }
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

/// Relance l'exécutable avec la même configuration (sorties héritées) ;
/// `node.pid` à côté de la configuration (Nœuds d'essai) suit le nouveau
/// processus.
fn relaunch(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // Phrase sous phrase de passe : transmise au nouveau processus.
    let words = load_config(config).ok().and_then(|c| {
        (s3m_protocol::vault::storage(&c.seed_file) == s3m_protocol::vault::Storage::Passphrase)
            .then(|| s3m_protocol::vault::read(&c.seed_file).ok())
            .flatten()
    });
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::process::CommandExt;
        let stdin = match &words {
            Some(w) => {
                let (read, mut write) = std::os::unix::net::UnixStream::pair()?;
                writeln!(write, "{}", w.trim())?;
                std::process::Stdio::from(std::os::fd::OwnedFd::from(read))
            }
            None => std::process::Stdio::null(),
        };
        // Même PID : un conteneur ou systemd ne voit pas d'arrêt. Ne rend la
        // main qu'en cas d'échec.
        Err(std::process::Command::new(std::env::current_exe()?)
            .arg(config)
            .arg("--net")
            .arg(s3m_protocol::network::current().name())
            .env(RESTARTED_ENV, "1")
            .stdin(stdin)
            .exec()
            .into())
    }
    #[cfg(not(unix))]
    {
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg(config)
        .arg("--net")
        .arg(s3m_protocol::network::current().name())
        .arg("--lang")
        .arg(s3m_protocol::i18n::ui_lang().code())
        .env(RESTARTED_ENV, "1")
        .stdin(if words.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .spawn()?;
    if let (Some(w), Some(mut stdin)) = (words, child.stdin.take()) {
        use std::io::Write;
        let _ = writeln!(stdin, "{}", w.trim());
    }
    println!("{}", tr(&format!("Redémarrage : nouveau processus {}", child.id())));
    if let Some(pid) = config.parent().map(|d| d.join("node.pid")) {
        if pid.exists() {
            let _ = std::fs::write(pid, child.id().to_string());
        }
    }
    Ok(())
    }
}

/// Vide la liste noire d'un Nœud arrêté (un Nœud en marche réécrirait son
/// état par-dessus).
fn blacklist_clear(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let c = load_config(config)?;
    if !s3m_node::dispersal_db::exists(&c.data_dir) {
        println!("{}", tr("Liste noire vide (aucun état de dispersion)."));
        return Ok(());
    }
    let mut st = s3m_node::daemon::load_dispersal(&c)?;
    let n = st.clear_blacklist();
    s3m_node::daemon::save_dispersal(&c, &mut st)?;
    println!("{}", tr(&format!("{n} Nœud(s) retiré(s) de la liste noire.")));
    Ok(())
}

/// Remise en cohérence des Nœuds d'essai (tous arrêtés, même machine) :
/// chaque fragment que l'un croit chez un autre est vérifié dans le
/// stockage de ce dernier ; introuvable, il est oublié (la réparation le
/// replace). Les listes noires sont ensuite vidées.
fn reconcile(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use s3m_node::dispersal_engine::DispersalState;
    use std::collections::{HashMap, HashSet};
    struct Node {
        name: String,
        config: Config,
        id: String,
    }
    let mut nodes = Vec::new();
    for e in std::fs::read_dir(root)?.flatten() {
        let cfg = e.path().join("node.json");
        if !cfg.exists() {
            continue;
        }
        let config = load_config(&cfg)?;
        let Ok(phrase) = s3m_protocol::vault::read(&config.seed_file) else {
            continue;
        };
        let seed = s3m_node::daemon::node_seed_from_mnemonic(&phrase, config.identity_index)?;
        let id = hex::encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        nodes.push(Node {
            name: e.file_name().to_string_lossy().into_owned(),
            config,
            id,
        });
    }
    // Fragments réellement hébergés : détenteur → {(hash, propriétaire)}.
    let mut held: HashMap<String, HashSet<(String, String)>> = HashMap::new();
    for n in &nodes {
        let db = n.config.data_dir.join("store.sqlite");
        let mut set = HashSet::new();
        if db.exists() {
            let c = rusqlite::Connection::open_with_flags(
                &db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let mut q = c.prepare(
                "SELECT l.block_hash, c.owner_id FROM block_locations l \
                 JOIN containers c ON c.container_id = l.container_id WHERE c.owner_type = 1",
            )?;
            let rows = q.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for r in rows.flatten() {
                set.insert((hex::encode(r.0), hex::encode(r.1)));
            }
        }
        held.insert(n.id.clone(), set);
    }
    for n in &nodes {
        if !s3m_node::dispersal_db::exists(&n.config.data_dir) {
            continue;
        }
        let mut st: DispersalState = s3m_node::daemon::load_dispersal(&n.config)?;
        let mut forgotten = 0;
        let stripes = st
            .users
            .values_mut()
            .flat_map(|u| u.stripes.iter_mut().chain(u.index.iter_mut()))
            .chain(st.snapshot.stripe.iter_mut());
        for s in stripes {
            let before = s.parity.len();
            s.parity.retain(|(_, h, p)| match held.get(p) {
                // Détenteur hors des Nœuds d'essai : laissé tel quel.
                None => true,
                Some(set) => set.contains(&(h.clone(), n.id.clone())),
            });
            forgotten += before - s.parity.len();
        }
        let cleared = st.clear_blacklist();
        s3m_node::daemon::save_dispersal(&n.config, &mut st)?;
        println!("{}", tr(&format!(
            "{} : {forgotten} fragment(s) introuvable(s) oublié(s), {cleared} Nœud(s) retiré(s) de la liste noire",
            n.name
        )));
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    s3m_protocol::presence::enable();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Version (`deploiement.packaging#version`) : première ligne, ou seule
    // avec `--version`.
    println!("s3m-node {}", s3m_node::BUILD);
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return;
    }
    // Langue de la sortie console (`deploiement.packaging#langue-console`) :
    // anglais par défaut.
    match s3m_protocol::i18n::take_lang_arg(&mut args) {
        Ok(l) => s3m_protocol::i18n::set_ui_lang(l.unwrap_or_default()),
        Err(e) => {
            eprintln!("{}", tr(&format!("erreur : {e}")));
            std::process::exit(2);
        }
    }
    if let Err(e) = take_network(&mut args) {
        eprintln!("{}", tr(&format!("erreur : {e}")));
        std::process::exit(2);
    }
    println!("{}", tr(&format!("Réseau : {}", s3m_protocol::network::current())));
    let result: Result<(), Box<dyn std::error::Error>> = match args.as_slice() {
        [cmd, dir] if cmd == "init" => init(Path::new(dir), false),
        [cmd, dir, flag] if cmd == "init" && flag == "--identite" => init(Path::new(dir), true),
        [cmd, dir] if cmd == "geoip-update" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            match s3m_node::geo::update_with_fallback(Path::new(dir), now) {
                Ok(m) => {
                    println!("{}", tr(&format!("Géolocalisation : {m}")));
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
        [cmd, config] if cmd == "blacklist-clear" => match config_arg(config) {
            Ok(p) => blacklist_clear(&p),
            Err(e) => Err(e.into()),
        },
        [cmd, root] if cmd == "essais-reconcilier" => reconcile(Path::new(root)),
        [config] => match config_arg(config) {
            Ok(p) => run(&p).await,
            Err(e) => Err(e.into()),
        },
        _ => Err(
            "usage : s3m-node [--net mainnet|testnet] [--lang fr|en|ko] init <répertoire> [--identite] | geoip-update <répertoire de données> | blacklist-clear <config.json> | essais-reconcilier <racine> | <config.json>".into(),
        ),
    };
    if let Err(e) = result {
        eprintln!("{}", tr(&format!("erreur : {e}")));
        std::process::exit(1);
    }
}
