//! Assistant de premier lancement — id `deploiement.packaging` § Application
//! de la barre des tâches. Sans configuration dans `%APPDATA%\S3m` : phrase de
//! récupération créée et affichée (à recopier), Nœuds du réseau local
//! recherchés (`lan`), choix d'un Nœud ou saisie de son adresse, puis
//! écriture de `connector.json` ; le démarrage normal suit, avec rattachement
//! automatique. La phrase s'affiche en code de récupération (QR code) ; une
//! identité existante peut être reprise ; un Nœud « à configurer » se
//! configure par appairage (`deploiement.appairage-admin`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use s3m_protocol::phrase_backup::{self, Backup, Owner, SECTIONS_USER};
use s3m_protocol::phrase_history::{path_of, History, Kind};
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::daemon::{
    generate_mnemonic, random32, start_phrase_history, user_keys, Config, NodeLink, DEFAULT_Q_MAX_BYTES,
    DEFAULT_WATCH_INTERVAL_S,
};
use crate::lan::{node_id_of, scan, FoundNode, Origin};
use crate::local_http::{self, ActionFn, Asset, StatusFn};

/// Répertoire de l'application : `%APPDATA%\S3m\<réseau>` sous Windows,
/// `$XDG_DATA_HOME/S3m/<réseau>` (`~/.local/share`) sous Linux — identités,
/// configuration et journaux propres au réseau (`network.reseaux#stockage`,
/// `deploiement.packaging#ligne-de-commande`).
pub fn app_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
    } else if cfg!(target_os = "macos") {
        s3m_protocol::local_fs::home().join("Library").join("Application Support")
    } else {
        // Un chemin relatif est à ignorer (spécification XDG).
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| s3m_protocol::local_fs::home().join(".local").join("share"))
    };
    base.join("S3m")
        .join(s3m_protocol::network::current().name())
}

/// Fichier de configuration du Connecteur.
pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("connector.json")
}

/// « Changer de Nœud » : `connector.json` et `data` sont renommés
/// (suffixe horodaté) ; l'identité (`user.seed`, `attach.salt`) reste.
/// L'assistant s'ouvre au démarrage suivant.
pub fn set_aside_config(dir: &Path, stamp: u64) -> std::io::Result<()> {
    let cfg = config_path(dir);
    if cfg.exists() {
        std::fs::rename(&cfg, dir.join(format!("connector.{stamp}.json")))?;
    }
    let data = dir.join("data");
    if data.exists() {
        std::fs::rename(&data, dir.join(format!("data.{stamp}")))?;
    }
    Ok(())
}

/// Identité préparée avant le choix du Nœud.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub mnemonic: String,
    pub user_id: String,
    pub salt: String,
}

/// Phrase de récupération à ressaisir : pourquoi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhraseProblem {
    /// Illisible (coffre du système fermé ou vidé, fichier abîmé ou absent).
    Unreadable(String),
    /// Lisible, mais c'est celle d'une autre identité.
    Foreign,
}

/// La phrase de `(priv_user, pub_user)` est-elle celle d'une autre identité
/// que celle qui a servi dans `data_dir` ? La preuve d'identité gardée le
/// dit ; sans elle, rien ne permet d'en juger.
pub fn foreign_phrase(data_dir: &Path, priv_user: &[u8; 32], pub_user: &[u8; 32]) -> bool {
    let (Ok(tag), Ok(id)) = (
        std::fs::read_to_string(data_dir.join("vdf_proof.id")),
        s3m_protocol::entries::user_identity(priv_user, pub_user),
    ) else {
        return false;
    };
    let (tag, id) = (tag.trim(), hex::encode(id));
    // Même algorithme de clé, autre clé.
    tag.len() == id.len() && tag[..].starts_with(&id[..2]) && tag != id
}

/// Fichier de la phrase, indice d'identité et données de l'identité `dir`.
fn phrase_place(dir: &Path) -> (PathBuf, u32, PathBuf) {
    match Config::load(&config_path(dir)) {
        Ok(c) => (c.seed_file, c.identity_index, c.data_dir),
        Err(_) => (dir.join("user.seed"), 0, dir.join("data")),
    }
}

/// Identité déjà créée dont la phrase manque, ne se lit pas, ou n'est pas la
/// sienne (`deploiement.packaging#phrase-a-ressaisir`).
pub fn phrase_problem(dir: &Path) -> Option<PhraseProblem> {
    use s3m_protocol::vault::{read, storage, Storage};
    let (seed, index, data) = phrase_place(dir);
    // Rien encore : premier lancement.
    if storage(&seed) == Storage::Missing && !config_path(dir).exists() && !data.join("vdf_proof.id").exists() {
        return None;
    }
    let words = match read(&seed) {
        Ok(w) => w,
        Err(e) => return Some(PhraseProblem::Unreadable(e.to_string())),
    };
    match user_keys(&words, index) {
        Err(e) => Some(PhraseProblem::Unreadable(e.to_string())),
        Ok((private, public)) => foreign_phrase(&data, &private, &public).then_some(PhraseProblem::Foreign),
    }
}

/// L'assistant doit-il s'ouvrir ? Pas de configuration, ou phrase à ressaisir.
pub fn needs_assistant(dir: &Path) -> bool {
    !config_path(dir).exists() || phrase_problem(dir).is_some()
}

/// Remet la phrase ressaisie de l'identité `dir` ; celle d'une autre identité
/// est refusée.
pub fn reenter(dir: &Path, input: &str) -> Result<(), String> {
    let words = parse_user_recovery(input)?;
    let (seed, index, data) = phrase_place(dir);
    let (private, public) = user_keys(&words, index).map_err(|e| e.to_string())?;
    if foreign_phrase(&data, &private, &public) {
        return Err("Ces 24 mots sont ceux d'une autre identité : saisissez ceux de l'identité qui servait ici.".into());
    }
    s3m_protocol::vault::repair(&seed, &words).map_err(|e| e.to_string())?;
    // Ressaisie : elle est notée. L'historique d'avant est gardé.
    open_history(&seed, &data, (&words, index))?.add(Kind::Typed, unix_now()).map_err(|e| format!("historique de la phrase : {e}"))
}

/// Historique de la phrase `words` rangée dans `seed`
/// (`deploiement.packaging#historique-phrase`).
fn open_history(seed: &Path, data: &Path, (words, index): (&str, u32)) -> Result<History, String> {
    s3m_protocol::vault::private_dir(data).map_err(|e| e.to_string())?;
    let (private, _) = user_keys(words, index).map_err(|e| e.to_string())?;
    let device = crate::daemon::device_id(&crate::daemon::device_key(data).map_err(|e| e.to_string())?);
    Ok(History::open(&path_of(seed), &private, device, unix_now()))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// État affiché et message d'ouverture de l'assistant de `dir`.
pub fn assistant_texts(dir: &Path) -> (&'static str, &'static str) {
    match phrase_problem(dir) {
        Some(_) => (
            "Phrase de récupération à ressaisir",
            "La phrase de récupération de cette identité ne se lit pas : ressaisissez-la dans la page qui vient de s'ouvrir.",
        ),
        None => (
            "Configuration initiale à terminer",
            "Bienvenue ! Terminez la configuration dans la page qui vient de s'ouvrir.",
        ),
    }
}

/// Crée (ou relit) la phrase de récupération et le sel d'attachement. Une
/// phrase qui existe mais ne se lit pas n'est jamais remplacée d'office.
pub fn prepare(dir: &Path) -> Result<Prepared, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let seed = dir.join("user.seed");
    let mnemonic = if s3m_protocol::vault::storage(&seed) == s3m_protocol::vault::Storage::Missing {
        let m = generate_mnemonic().map_err(|e| e.to_string())?;
        s3m_protocol::vault::create(&seed, &m).map_err(|e| e.to_string())?;
        start_phrase_history(&seed, &dir.join("data"), (&m, 0), Kind::Created, unix_now())?;
        m
    } else {
        s3m_protocol::vault::read(&seed).map_err(|e| e.to_string())?.trim().to_string()
    };
    let salt_file = dir.join("attach.salt");
    let salt = match std::fs::read_to_string(&salt_file) {
        Ok(s) if s.trim().len() == 32 => s.trim().to_string(),
        _ => {
            let s = hex::encode(&random32().map_err(|e| e.to_string())?[..16]);
            std::fs::write(&salt_file, &s).map_err(|e| e.to_string())?;
            s
        }
    };
    let (_, pub_user) = user_keys(&mnemonic, 0).map_err(|e| e.to_string())?;
    Ok(Prepared {
        mnemonic,
        user_id: hex::encode(pub_user),
        salt,
    })
}

/// Saisie d'une identité existante : phrase de 12 à 24 mots (casse et
/// espaces indifférents).
pub fn parse_user_recovery(input: &str) -> Result<String, String> {
    let words = input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    bip39::Mnemonic::parse_normalized(&words)
        .map(|m| m.to_string())
        .map_err(|e| format!("phrase de récupération : {e}"))
}

/// Remplace l'identité préparée par une identité existante.
pub fn restore(dir: &Path, input: &str) -> Result<Prepared, String> {
    let mnemonic = parse_user_recovery(input)?;
    let seed = dir.join("user.seed");
    s3m_protocol::vault::create(&seed, &mnemonic).map_err(|e| e.to_string())?;
    start_phrase_history(&seed, &dir.join("data"), (&mnemonic, 0), Kind::Typed, unix_now())?;
    prepare(dir)
}

/// Première lettre de lecteur libre, de P: à Z:.
pub fn free_drive_letter() -> String {
    for c in 'P'..='Z' {
        if !Path::new(&format!("{c}:\\")).exists() {
            return format!("{c}:");
        }
    }
    "P:".into()
}

/// Accès aux fichiers choisi dans l'assistant
/// (`protocols.acces-applicatif#mode-dossier`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessChoice {
    /// `lecteur` ou `dossier` ; absent : automatique.
    pub access: Option<String>,
    /// Emplacement du dossier synchronisé.
    pub folder: Option<PathBuf>,
    /// Lettre (Windows) ou point de montage (Linux, macOS) du lecteur.
    pub mount: Option<String>,
}

/// Dossier synchronisé proposé pour l'identité rangée dans `dir`.
pub fn default_folder(dir: &Path) -> PathBuf {
    let name = crate::daemon::identity_number(&config_path(dir))
        .filter(|n| *n > 1)
        .map(|n| format!("S3m {n}"))
        .unwrap_or_else(|| "S3m".into());
    s3m_protocol::local_fs::home().join(name)
}

/// Lettre (Windows) ou dossier de montage proposé pour l'identité rangée
/// dans `dir`.
pub fn default_mount(dir: &Path) -> String {
    if cfg!(windows) {
        free_drive_letter()
    } else {
        default_folder(dir).display().to_string()
    }
}

/// Lecteur possible sur cette machine (WinFsp, ou FUSE sous Linux).
pub fn drive_possible() -> bool {
    #[cfg(all(target_os = "linux", feature = "mount"))]
    return crate::fuse_backend::available();
    #[cfg(not(all(target_os = "linux", feature = "mount")))]
    return cfg!(windows) && crate::daemon::winfsp_installed();
}

/// Accès proposé par défaut : dossier synchronisé sous Windows, même si
/// WinFsp est installé ; ailleurs, lecteur s'il est possible, sinon web.
pub fn default_access() -> &'static str {
    if cfg!(windows) {
        "dossier"
    } else if drive_possible() {
        "lecteur"
    } else {
        "web"
    }
}

/// Valide le choix saisi dans l'assistant.
pub fn parse_access(v: &Value) -> Result<AccessChoice, String> {
    let text = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };
    let access = text("accès").to_lowercase();
    match access.as_str() {
        "dossier" => {
            let f = PathBuf::from(text("dossier"));
            if !f.is_absolute() {
                return Err("dossier : chemin complet attendu (bouton « Parcourir… »)".into());
            }
            Ok(AccessChoice {
                access: Some(access),
                folder: Some(f),
                mount: None,
            })
        }
        "lecteur" => {
            if cfg!(windows) && !drive_possible() {
                return Err(
                    "Le pilote de lecteur n'est pas installé sur cet ordinateur : choisissez « Dossier »".into(),
                );
            }
            let mount = if cfg!(windows) {
                crate::daemon::parse_drive_letter(&text("lettre"))?
            } else {
                let p = text("point de montage");
                if !Path::new(&p).is_absolute() {
                    return Err("point de montage : chemin complet attendu".into());
                }
                p
            };
            Ok(AccessChoice {
                access: Some(access),
                folder: None,
                mount: Some(mount),
            })
        }
        // Accès web (`protocols.acces-applicatif#mode-web`) : ni lecteur ni
        // dossier, aucun pilote.
        "web" => Ok(AccessChoice {
            access: Some(access),
            folder: None,
            mount: None,
        }),
        _ => Err("accès attendu : « Dossier », « Périphérique » ou « Web »".into()),
    }
}

/// Écrit la configuration pour le Nœud `addr` (`…/p2p/<PeerId>`).
pub fn write_config(
    dir: &Path,
    prepared: &Prepared,
    addr: &str,
    choice: &AccessChoice,
) -> Result<PathBuf, String> {
    let m: Multiaddr = addr
        .trim()
        .parse()
        .map_err(|e| format!("adresse invalide : {e}"))?;
    let Some(Protocol::P2p(peer)) = m.iter().last() else {
        return Err("l'adresse doit se terminer par /p2p/<identifiant du Nœud>".into());
    };
    let node_id = node_id_of(&peer).ok_or("identifiant de Nœud invalide")?;
    let config = Config {
        seed_file: "user.seed".into(),
        identity_index: 0,
        data_dir: "data".into(),
        node: NodeLink {
            addr: m.to_string(),
            node_id: hex::encode(node_id),
            salt: prepared.salt.clone(),
        },
        api_port: 0,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: DEFAULT_WATCH_INTERVAL_S,
        mount_point: Some(choice.mount.clone().unwrap_or_else(|| default_mount(dir))),
        // Sans choix : dossier synchronisé (Windows), même avec WinFsp.
        access: choice
            .access
            .clone()
            .or_else(|| cfg!(windows).then(|| "dossier".to_string())),
        folder: choice.folder.clone(),
        // DHT et échange de blocs partagent la pile du Nœud.
        dht_bootstrap: vec![m.to_string()],
        auto_attach: true,
        emergency_write: true,
        n_secours: crate::emergency::DEFAULT_N_SECOURS,
        free_after_days: 0,
        always_free: false,
        free_dispersed_only: false,
        keep_offline: vec![],
        cache_dir: None,
        cache_max_bytes: crate::block_cache::DEFAULT_MAX_BYTES,
        audit: Default::default(),
        source: None,
    };
    let path = config_path(dir);
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&config).expect("sérialisable"),
    )
    .map_err(|e| e.to_string())?;
    Ok(path)
}

#[derive(Default)]
struct SetupState {
    found: Vec<FoundNode>,
    /// Recherches consécutives sans réponse d'un Nœud du réseau local.
    missed: std::collections::HashMap<[u8; 32], u8>,
    scanning: bool,
    /// Accès aux fichiers choisi, sinon automatique.
    access: AccessChoice,
    /// Nœud choisi dans la liste (adresse), mis en évidence.
    selected: Option<String>,
    /// Recherche du Nœud de rattachement dans l'annuaire : état affiché.
    lookup: Option<String>,
    done: Option<PathBuf>,
    notify: Option<oneshot::Sender<PathBuf>>,
    /// Dossier de l'application et identité préparée : découverte des Nœuds
    /// proposés (`network.decouverte-noeuds`).
    dir: PathBuf,
    prepared: Option<Arc<Mutex<Prepared>>>,
    /// Dernière découverte (annuaire), au plus toutes les 2 min.
    discovered_at: Option<std::time::Instant>,
}

/// Fichiers de la page : `index.html` charge `app.js` et `i18n.js` (traduction).
pub const ASSETS: &[Asset] = &[
    (
        "logo.png",
        "image/png",
        include_bytes!("../dashboard/logo.png"),
    ),
    (
        "index.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/index.html"),
    ),
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/app.js"),
    ),    (
        "i18n.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/i18n.js"),
    ),
    (
        "bip39.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/bip39.js"),
    ),
];

/// Période de la recherche continue pendant l'assistant.
const SETUP_RESCAN_S: u64 = 30;

/// Période de la découverte par l'annuaire pendant l'assistant.
const SETUP_DISCOVERY_S: u64 = 120;

/// Un Nœud du réseau local quitte la liste après autant de recherches
/// consécutives sans réponse : une annonce peut se perdre.
const LAN_MISSES: u8 = 2;

impl SetupState {
    /// Lignes mises à jour sur place, nouveaux Nœuds ajoutés à la fin : la
    /// liste ne se vide ni ne se réordonne pendant une recherche.
    fn update(&mut self, fresh: &[FoundNode]) {
        for n in fresh {
            match self.found.iter_mut().find(|f| f.node_id == n.node_id) {
                Some(f) => {
                    // Nœud choisi dont l'adresse a changé : il le reste.
                    if self.selected.as_deref() == Some(f.addr.as_str()) {
                        self.selected = Some(n.addr.clone());
                    }
                    *f = n.clone();
                }
                None => self.found.push(n.clone()),
            }
        }
    }

    /// Résultat d'une recherche locale. Les Nœuds proposés par l'annuaire
    /// restent jusqu'à la prochaine découverte.
    fn lan_result(&mut self, fresh: &[FoundNode]) {
        self.update(fresh);
        let missed = &mut self.missed;
        self.found.retain(|n| {
            if n.origin != Origin::Lan || fresh.iter().any(|f| f.node_id == n.node_id) {
                missed.remove(&n.node_id);
                return true;
            }
            let m = missed.entry(n.node_id).or_default();
            *m += 1;
            *m < LAN_MISSES
        });
        let found = &self.found;
        missed.retain(|id, _| found.iter().any(|n| n.node_id == *id));
    }

    /// Nœuds proposés par l'annuaire ; ceux du réseau local priment.
    fn directory_result(&mut self, proposed: Vec<FoundNode>) {
        let lan = |s: &Self, n: &FoundNode| s.found.iter().any(|f| f.origin == Origin::Lan && f.node_id == n.node_id);
        let fresh: Vec<FoundNode> = proposed.into_iter().filter(|n| n.origin != Origin::Lan && !lan(self, n)).collect();
        self.update(&fresh);
        self.found.retain(|n| n.origin == Origin::Lan || fresh.iter().any(|f| f.node_id == n.node_id));
    }
}

fn rescan(state: Arc<Mutex<SetupState>>) {
    if std::mem::replace(&mut state.lock().unwrap().scanning, true) {
        return;
    }
    tokio::spawn(async move {
        let result = scan(Duration::from_secs(4)).await;
        let found = {
            let mut s = state.lock().unwrap();
            // Recherche en échec : rien n'est appris, la liste reste.
            if let Ok(found) = &result {
                s.lan_result(found);
            }
            s.scanning = false;
            result.unwrap_or_default()
        };
        // Nœuds proposés (`network.decouverte-noeuds`) : même IP publique,
        // 20 plus proches de l'identité.
        let (dir, prepared, due) = {
            let s = state.lock().unwrap();
            let due = s
                .discovered_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(SETUP_DISCOVERY_S));
            (s.dir.clone(), s.prepared.clone(), due)
        };
        let Some(prepared) = prepared.filter(|_| due) else { return };
        state.lock().unwrap().discovered_at = Some(std::time::Instant::now());
        let mnemonic = prepared.lock().unwrap().mnemonic.clone();
        let Ok((_, pub_user)) = user_keys(&mnemonic, 0) else { return };
        let lan: Vec<String> = found
            .iter()
            .filter(|n| !n.to_configure)
            .map(|n| n.addr.clone())
            .collect();
        let dht = crate::find_node::client(crate::find_node::entry_points(&dir, &lan))
            .await
            .ok();
        // Annuaire injoignable : les Nœuds déjà proposés restent.
        if dht.is_none() {
            return;
        }
        let proposed = crate::discovery::discover(dht.as_ref(), &pub_user, &found).await;
        state.lock().unwrap().directory_result(proposed);
    });
}

/// Recherche du Nœud de rattachement (`network.bootstrap`) : entrée User de
/// l'annuaire (`wanted = None`), sinon le Nœud saisi ; il est choisi s'il est
/// trouvé, et le sel de l'attachement repris de l'entrée User.
fn lookup(
    state: Arc<Mutex<SetupState>>,
    prepared: Arc<Mutex<Prepared>>,
    dir: PathBuf,
    wanted: Option<crate::find_node::NodeRef>,
) {
    use crate::find_node::*;
    state.lock().unwrap().lookup = Some("recherche dans l'annuaire…".into());
    tokio::spawn(async move {
        // La recherche locale fournit les premiers points d'entrée.
        for _ in 0..20 {
            if !state.lock().unwrap().scanning {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let (lan, lan_ids): (Vec<String>, Vec<[u8; 32]>) = {
            let s = state.lock().unwrap();
            (
                // Un Nœud à configurer ne fait pas partie de l'annuaire.
                s.found.iter().filter(|n| !n.to_configure).map(|n| n.addr.clone()).collect(),
                s.found.iter().map(|n| n.node_id).collect(),
            )
        };
        let mnemonic = prepared.lock().unwrap().mnemonic.clone();
        let r: Result<Home, String> = async {
            let c = client(entry_points(&dir, &lan)).await?;
            match &wanted {
                None => {
                    let (priv_user, pub_user) =
                        user_keys(&mnemonic, 0).map_err(|e| e.to_string())?;
                    home_from_user_entry(&c, &priv_user, &pub_user).await
                }
                Some(r) => {
                    let id = match r {
                        NodeRef::Id(id) => *id,
                        NodeRef::Fingerprint(fp) => {
                            let mut ids = lan_ids.clone();
                            ids.extend(known_ids(&c).await);
                            match_fingerprint(fp, &ids).ok_or(
                                "aucun Nœud connu n'a cette empreinte : saisissez son identifiant complet (page Identité de son tableau de bord)",
                            )?
                        }
                    };
                    Ok(Home {
                        node_id: id,
                        addr: node_addr(&c, &id).await?,
                        salt: None,
                        node_keys: Vec::new(),
                        label: s3m_protocol::pseudo::fingerprint(&id[..]),
                    })
                }
            }
        }
        .await;
        let mut s = state.lock().unwrap();
        match r {
            Ok(h) => {
                // Clé du Nœud lue dans l'entrée User : ce qu'il gardait se
                // relit même s'il est éteint.
                if !h.node_keys.is_empty() {
                    let _ = crate::exchange::save_node_keys(&dir.join("data"), &h.node_id, &h.node_keys);
                }
                if let Some(salt) = h.salt.filter(|x| x.len() == 16) {
                    let salt = hex::encode(salt);
                    if std::fs::write(dir.join("attach.salt"), &salt).is_ok() {
                        prepared.lock().unwrap().salt = salt;
                    }
                }
                s.selected = Some(h.addr.to_string());
                s.lookup = Some(format!(
                    "✔ Votre Nœud {} a été trouvé ({}) et choisi : complétez puis « Démarrer sous cette identité ».",
                    h.label, h.addr
                ));
            }
            Err(e) => {
                s.lookup = Some(format!(
                    "{e}. Saisissez l'identité de votre Nœud ci-dessous, ou choisissez-le dans la liste."
                ));
            }
        }
    });
}

/// Port de l'assistant et du tableau de bord en ligne de commande.
pub const CLI_PORT: u16 = 8766;

/// Assistant servi à l'adresse du futur tableau de bord, qui en reprend le
/// port et le jeton : la page ouverte passe de l'un à l'autre
/// (`deploiement.packaging#ligne-de-commande`). Le serveur est à arrêter une
/// fois la configuration écrite.
pub async fn serve_setup_in_place(dir: PathBuf) -> Result<(String, oneshot::Receiver<PathBuf>, local_http::ServerStop), String> {
    let data = dir.join("data");
    s3m_protocol::vault::private_dir(&data).map_err(|e| e.to_string())?;
    // Adresse déjà donnée (assistant repris) : gardée.
    let port = if data.join("dashboard.json").exists() { 0 } else { CLI_PORT };
    let (st_fn, act_fn, rx) = setup_page(dir)?;
    let (url, server) = match local_http::serve_with_map(port, st_fn.clone(), act_fn.clone(), None, ASSETS, Some(&data)).await {
        Err(_) if port != 0 => local_http::serve_with_map(0, st_fn, act_fn, None, ASSETS, Some(&data)).await,
        r => r,
    }
    .map_err(|e| e.to_string())?;
    Ok((url, rx, server))
}

/// Sert l'assistant ; rend l'URL à ouvrir et le chemin de la configuration
/// écrite une fois le Nœud choisi.
pub async fn serve_setup(dir: PathBuf) -> Result<(String, oneshot::Receiver<PathBuf>), String> {
    let (st_fn, act_fn, rx) = setup_page(dir)?;
    let url = local_http::serve(0, st_fn, act_fn, ASSETS, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok((url, rx))
}

/// Page « Phrase de récupération à ressaisir » : terminée, l'identité est
/// relancée (tableau de bord si elle est configurée, sinon assistant).
fn phrase_page(dir: PathBuf, problem: PhraseProblem) -> (StatusFn, ActionFn, oneshot::Receiver<PathBuf>) {
    use s3m_protocol::vault::{storage, system_available, Storage};
    // Trousseau du bureau hors de portée (SSH, serveur) : ressaisie, la phrase
    // reste en clair.
    let note = if storage(&phrase_place(&dir).0) == Storage::System && !system_available() {
        "Cette phrase est dans le trousseau de votre bureau, qui ne s'ouvre pas ici. Lancez S3m dans votre session graphique, ou ressaisissez les 24 mots : ils seront alors gardés en clair dans un fichier que seul votre compte peut lire."
    } else {
        "Si le coffre de votre système est verrouillé, déverrouillez-le puis réessayez. Sans ces 24 mots, personne ne peut les retrouver à votre place."
    };
    let (tx, rx) = oneshot::channel();
    let notify = Arc::new(Mutex::new(Some(tx)));
    let problem = Arc::new(Mutex::new(Some(problem)));
    let st_fn: StatusFn = {
        let problem = problem.clone();
        Arc::new(move || {
            let (what, detail) = match &*problem.lock().unwrap() {
                None => {
                    return json!({ "_assistant": true, "titre": "S3m — phrase de récupération enregistrée",
                        "état": "Phrase de récupération enregistrée. S3m démarre : vous pouvez fermer cette page." })
                }
                Some(PhraseProblem::Unreadable(e)) => (
                    "La phrase de récupération de cette identité n'a pas pu être lue sur cet ordinateur : S3m ne peut pas la démarrer.",
                    json!(e),
                ),
                Some(PhraseProblem::Foreign) => (
                    "La phrase de récupération gardée sur cet ordinateur est celle d'une autre identité : S3m ne démarre pas celle-ci avec elle.",
                    Value::Null,
                ),
            };
            let mut why = json!({ "ce qui se passe": what, "vos fichiers": "Rien n'a été effacé, ni sur votre Nœud, ni sur cet ordinateur." });
            if !detail.is_null() {
                why["détail"] = detail;
            }
            json!({
                "_assistant": true,
                "titre": "S3m — phrase de récupération à ressaisir",
                "phrase de récupération à ressaisir": {
                    "_contenu": why,
                    "_formulaires": [
                        phrase_backup::typed("reenter", "Enregistrer cette phrase"),
                        { "nom": "retry", "libellé": "Réessayer sans la ressaisir", "style": "secondary", "champs": [] },
                    ],
                    "_note": note,
                },
                "actions": []
            })
        })
    };
    let act_fn: ActionFn = Arc::new(move |name, v| {
        s3m_protocol::vault::retry();
        match name {
            "reenter" => reenter(&dir, v.get("phrase de récupération").and_then(|x| x.as_str()).unwrap_or_default())?,
            "retry" => {}
            _ => return Err(format!("action inconnue : {name}")),
        }
        let now = phrase_problem(&dir);
        let solved = now.is_none();
        *problem.lock().unwrap() = now;
        if !solved {
            return Err("La phrase de récupération ne se lit toujours pas.".into());
        }
        if let Some(tx) = notify.lock().unwrap().take() {
            let _ = tx.send(config_path(&dir));
        }
        Ok(json!({ "ok": true, "message": "Phrase de récupération enregistrée : S3m démarre" }))
    });
    (st_fn, act_fn, rx)
}

/// État et actions de l'assistant.
fn setup_page(dir: PathBuf) -> Result<(StatusFn, ActionFn, oneshot::Receiver<PathBuf>), String> {
    if let Some(p) = phrase_problem(&dir) {
        return Ok(phrase_page(dir, p));
    }
    let first = prepare(&dir)?;
    let (seed, data) = (dir.join("user.seed"), dir.join("data"));
    let history = Arc::new(Mutex::new(open_history(&seed, &data, (&first.mnemonic, 0))?));
    let tries = Arc::new(Mutex::new(s3m_protocol::phrase_proof::State::default()));
    let prepared = Arc::new(Mutex::new(first));
    let (tx, rx) = oneshot::channel();
    let state = Arc::new(Mutex::new(SetupState {
        notify: Some(tx),
        dir: dir.clone(),
        prepared: Some(prepared.clone()),
        ..Default::default()
    }));
    rescan(state.clone());
    // Recherche continue des Nœuds du réseau local tant que l'assistant est
    // ouvert (`network.bootstrap#reseau-local`).
    {
        // Assistant refermé sans être terminé : la recherche s'arrête.
        let state = Arc::downgrade(&state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(SETUP_RESCAN_S)).await;
                let Some(state) = state.upgrade() else { return };
                if state.lock().unwrap().done.is_some() {
                    return;
                }
                if !state.lock().unwrap().scanning {
                    rescan(state.clone());
                }
            }
        });
    }
    let st_fn: StatusFn = {
        let (state, p, dir) = (state.clone(), prepared.clone(), dir.clone());
        let (history, tries) = (history.clone(), tries.clone());
        Arc::new(move || {
            let p = p.lock().unwrap().clone();
            let s = state.lock().unwrap();
            if let Some(path) = &s.done {
                return json!({ "_assistant": true, "titre": "S3m — configuration terminée",
                    "état": format!("Configuration enregistrée ({}). S3m démarre et ouvre le tableau de bord : vous pouvez fermer cette page.", path.display()) });
            }
            // Tous les Nœuds du réseau local ; ceux qui n'acceptent pas de
            // nouveaux utilisateurs portent un badge.
            let closed = s.found.iter().filter(|n| !n.to_configure && !n.accepting_users).count();
            let found: Vec<Value> = s
                .found
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    if n.to_configure {
                        return json!({
                            "numéro": i + 1,
                            "nœud": format!("{}…", &hex::encode(n.node_id)[..16]),
                            "adresse": n.addr,
                            "trouvé par": n.origin.label(),
                            "état": "à configurer (code d'appairage)",
                            "_actions": [{ "nom": "configure_node", "libellé": "Ouvrir son assistant",
                                           "champs": ["code d'appairage"],
                                           "valeurs": { "numéro ou adresse": n.addr } }],
                        });
                    }
                    let chosen = s.selected.as_deref() == Some(n.addr.as_str());
                    let mut row = json!({
                        "numéro": i + 1,
                        "nœud": s3m_protocol::pseudo::display(&[n.name.as_deref()], &n.node_id),
                        "adresse": n.addr,
                        "trouvé par": n.origin.label(),
                        "état": match (chosen, n.accepting_users) {
                            (true, true) => json!("✔ choisi"),
                            (true, false) => json!({ "_texte": "✔ choisi", "_badge": "Fermé au rattachement automatique" }),
                            (false, true) => json!("accepte de nouveaux utilisateurs"),
                            (false, false) => json!({ "_texte": "prêt", "_badge": "Fermé au rattachement automatique" }),
                        },
                        "_gras": chosen,
                    });
                    if !chosen {
                        // Par identifiant : la liste peut changer avant le clic.
                        row["_actions"] = json!([{ "nom": "choose", "libellé": "Choisir",
                                       "valeurs": { "node_id": hex::encode(n.node_id) } }]);
                    }
                    row
                })
                .collect();
            let mut v = json!({ "_assistant": true, "titre": "S3m — premier lancement" });
            // `deploiement.packaging#sauvegarde-phrase` : mots masqués.
            let node = s.selected.clone().unwrap_or_default();
            let identity = s3m_protocol::pseudo::fingerprint(&hex::decode(&p.user_id).unwrap_or_default());
            Backup { owner: Owner::User, history: &history, tries: &tries, phrase: &p.mnemonic }.show_in(
                &mut v,
                unix_now(),
                &|_| "cet appareil".into(),
                &[("identité", identity), ("nœud", node)],
            );
            if s3m_protocol::vault::storage(&dir.join("user.seed")) != s3m_protocol::vault::Storage::System {
                let keyring = !s3m_protocol::vault::automatic() && s3m_protocol::vault::system_available();
                v[SECTIONS_USER.0]["_contenu"]["rangement"] = json!(if keyring {
                    "Sur cet ordinateur, elle est gardée en clair dans un fichier que seul votre compte peut lire. Une fois S3m démarré, vous pourrez la ranger dans le trousseau de votre bureau (page « Mon compte »)."
                } else {
                    "Sur cet ordinateur, elle est gardée en clair dans un fichier que seul votre compte peut lire."
                });
            }
            let mut start = start_form(&s.access, &dir);
            if history.lock().unwrap().can_show() {
                start["confirmer"] = json!("Vous n'avez pas vérifié votre phrase de récupération. Sans elle, vos fichiers sont perdus si cet ordinateur tombe en panne. S3m vous le rappellera sur la page d'accueil. Démarrer sans la vérifier ?");
                start["oui"] = json!("Vérifier plus tard");
            }
            let rest = json!({
                "j'ai déjà une identité S3m": {
                    "_contenu": "Reprenez-la avec sa phrase de 24 mots au lieu d'en créer une nouvelle.",
                    "_formulaires": [phrase_backup::typed("restore", "Reprendre cette identité")],
                },
                "retrouver mon nœud": {
                    "_contenu": s.lookup.clone().unwrap_or_else(|| "Après « Reprendre cette identité », votre Nœud est cherché dans l'annuaire. Vous pouvez aussi saisir son identité.".into()),
                    "_formulaires": [
                        { "nom": "find_node", "libellé": "Rechercher ce Nœud", "champs": ["identité du nœud"],
                          "aide": { "identité du nœud": "Identifiant de votre Nœud (64 caractères, page Identité de son tableau de bord, ou son PeerId 12D3Koo…), ou son empreinte" } },
                    ],
                },
                "nœuds trouvés sur le réseau local": {
                    "_contenu": if !found.is_empty() { json!(found) } else if s.scanning { json!("recherche en cours…") } else { json!("aucun (le Nœud est-il allumé, sur le même réseau, annonce locale active ?)") },
                    "_note": format!("Votre Nœud garde vos fichiers et les protège en les répartissant chez ses partenaires. Choisissez de préférence un Nœud qui « accepte de nouveaux utilisateurs » : son opérateur a ouvert le rattachement automatique et il lui reste de la place, vous êtes rattaché tout de suite.{} Un Nœud « Fermé au rattachement automatique » peut quand même vous accueillir sur invitation : transmettez à son opérateur l'identifiant affiché plus bas. Un Nœud « à configurer » vient d'être installé : son propriétaire l'ouvre avec son code d'appairage.",
                        if closed > 0 { format!(" {closed} Nœud(s) trouvé(s) sont fermés au rattachement automatique.") } else { String::new() }),
                    "_formulaires": [
                        { "nom": "scan", "libellé": "Rechercher à nouveau", "style": "secondary", "champs": [] },
                    ],
                },
                "si le Nœud n'accepte pas le rattachement automatique, transmettez à son opérateur": {
                    "user_id": p.user_id,
                },
                "démarrer": {
                    "_contenu": { "nœud choisi": s.selected.clone().unwrap_or_else(|| "aucun : choisissez-en un dans la liste ou saisissez son adresse ci-dessous".into()) },
                    "_note": "Le premier rattachement demande un calcul d'une à deux minutes, plus sur un petit ordinateur. Laissez S3m ouvert pendant ce temps : l'arrêter le fait recommencer.",
                    "_formulaires": [start],
                },
                "actions": []
            });
            v.as_object_mut().expect("objet").extend(rest.as_object().cloned().unwrap_or_default());
            v
        })
    };
    let act_fn: ActionFn = {
        let (state, p, dir) = (state.clone(), prepared, dir.clone());
        Arc::new(move |name, v| {
            let addr = match name {
                n if phrase_backup::ACTIONS.contains(&n) || n == s3m_protocol::phrase_proof::OPEN_ACTION => {
                    let words = p.lock().unwrap().mnemonic.clone();
                    let b = Backup { owner: Owner::User, history: &history, tries: &tries, phrase: &words };
                    return match n == s3m_protocol::phrase_proof::OPEN_ACTION {
                        true => b.open(unix_now()),
                        false => b.act(n, &v, &unix_now, &s3m_protocol::presence::ask),
                    };
                }
                "restore" => {
                    let input = v
                        .get("phrase de récupération")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default();
                    let new = restore(&dir, input)?;
                    *history.lock().unwrap() = open_history(&seed, &data, (&new.mnemonic, 0))?;
                    *p.lock().unwrap() = new;
                    lookup(state.clone(), p.clone(), dir.clone(), None);
                    return Ok(
                        json!({ "ok": true, "message": "Identité reprise : recherche de votre Nœud dans l'annuaire…" }),
                    );
                }
                "find_node" => {
                    let input = v
                        .get("identité du nœud")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default();
                    let r = crate::find_node::parse_node_ref(input)?;
                    lookup(state.clone(), p.clone(), dir.clone(), Some(r));
                    return Ok(json!({ "ok": true, "message": "Recherche du Nœud…" }));
                }
                "configure_node" => {
                    let which = v
                        .get("numéro ou adresse")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let code = v
                        .get("code d'appairage")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let addr: Multiaddr = match which.parse::<usize>() {
                        Ok(n) => {
                            let node = state
                                .lock()
                                .unwrap()
                                .found
                                .get(n.wrapping_sub(1))
                                .cloned()
                                .ok_or("numéro hors de la liste")?;
                            if !node.to_configure {
                                return Err("ce Nœud est déjà configuré : « Se rattacher »".into());
                            }
                            node.addr.parse().map_err(|e| format!("{e}"))?
                        }
                        Err(_) => which.parse().map_err(|e| format!("adresse : {e}"))?,
                    };
                    return tokio::runtime::Handle::current().block_on(async move {
                        let client = crate::admin_client::AdminClient::start()?;
                        let session = client.pair(&addr, &code).await?;
                        let url = crate::remote::serve_remote(session).await?;
                        Ok(json!({ "ok": true, "message": "Nœud appairé : son assistant s'ouvre", "ouvrir": url }))
                    });
                }
                "fs_browse" => return s3m_protocol::local_fs::browse(&v),
                "fs_mkdir" => return s3m_protocol::local_fs::mkdir(&v),
                // Tout ce qui est saisi : adresse (sinon le Nœud choisi) et accès.
                "start" => {
                    let access = parse_access(&v)?;
                    if let Some(f) = &access.folder {
                        crate::daemon::check_folder_free(&config_path(&dir), f)?;
                    }
                    let typed = v
                        .get("adresse du nœud")
                        .and_then(|x| x.as_str())
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(str::to_string);
                    let mut s = state.lock().unwrap();
                    s.access = access;
                    typed
                        .or_else(|| s.selected.clone())
                        .ok_or("choisissez un Nœud dans la liste ou saisissez son adresse")?
                }
                "scan" => {
                    rescan(state.clone());
                    return Ok(
                        json!({ "ok": true, "message": "Recherche des Nœuds du réseau local…" }),
                    );
                }
                "choose" => {
                    let id = v.get("node_id").and_then(|x| x.as_str()).unwrap_or_default();
                    let mut s = state.lock().unwrap();
                    let f = s
                        .found
                        .iter()
                        .find(|n| hex::encode(n.node_id) == id)
                        .ok_or("ce Nœud n'est plus dans la liste : il ne répond plus")?;
                    if f.to_configure {
                        return Err(
                            "Nœud à configurer : configurez-le d'abord avec son code d'appairage"
                                .into(),
                        );
                    }
                    // Choisir ne fait que mettre le Nœud en évidence.
                    s.selected = Some(f.addr.clone());
                    return Ok(
                        json!({ "ok": true, "message": "Nœud choisi : complétez puis « Démarrer sous cette identité »" }),
                    );
                }
                _ => return Err(format!("action inconnue : {name}")),
            };
            let p = p.lock().unwrap().clone();
            let access = state.lock().unwrap().access.clone();
            match write_config(&dir, &p, &addr, &access) {
                Ok(path) => {
                    // Langue choisie dans l'assistant : celle du tableau de
                    // bord de l'identité (`deploiement.packaging#langue-tableau-de-bord`).
                    if let Some(l) = v
                        .get("langue choisie")
                        .and_then(|x| x.as_str())
                        .and_then(s3m_protocol::i18n::Lang::parse)
                    {
                        if let Ok(c) = crate::daemon::Config::load(&path) {
                            let _ = std::fs::create_dir_all(&c.data_dir);
                            let _ = std::fs::write(c.data_dir.join(crate::local_http::DASHBOARD_LANG_FILE), l.code());
                        }
                    }
                    let mut s = state.lock().unwrap();
                    s.done = Some(path.clone());
                    if let Some(tx) = s.notify.take() {
                        let _ = tx.send(path);
                    }
                    Ok(json!({ "ok": true, "message": "Configuration enregistrée : S3m démarre" }))
                }
                // L'erreur s'affiche dans un message éphémère.
                Err(e) => Err(e),
            }
        })
    };
    Ok((st_fn, act_fn, rx))
}

/// Formulaire « Accès aux fichiers » : Dossier (chemin et espace) ou
/// Périphérique (lettre libre sous Windows, point de montage ailleurs).
pub fn access_form(c: &AccessChoice, dir: &Path) -> Value {
    let mount_field = if cfg!(windows) {
        "lettre"
    } else {
        "point de montage"
    };
    let mut choices = Vec::new();
    // Mode dossier : Windows seulement (Cloud Files).
    if cfg!(windows) {
        choices.push(json!(["dossier", "Dossier synchronisé"]));
    }
    if drive_possible() {
        choices.push(json!([
            "lecteur",
            if cfg!(windows) {
                "Périphérique"
            } else {
                "Périphérique (point de montage)"
            }
        ]));
    }
    choices.push(json!(["web", "Web (tableau de bord seul)"]));
    let access = c.access.clone().unwrap_or_else(|| default_access().into());
    json!({ "nom": "set_access", "titre": "Accès aux fichiers", "libellé": "Appliquer",
        "champs": ["accès", "dossier", mount_field],
        "types": { "accès": "choix", "dossier": "chemin", mount_field: if cfg!(windows) { "lettre" } else { "chemin" } },
        "options": { "accès": choices, "lettre": s3m_protocol::local_fs::free_letters() },
        "visible_si": { "dossier": ["accès", "dossier"], mount_field: ["accès", "lecteur"] },
        "valeurs": { "accès": access,
                     // Jamais un chemin inexistant : vide tant qu'aucun dossier
                     // existant n'est choisi.
                     "dossier": c.folder.clone().or_else(|| Some(default_folder(dir)))
                         .filter(|f| f.is_dir()).map(|f| f.display().to_string()).unwrap_or_default(),
                     mount_field: c.mount.clone().unwrap_or_else(|| default_mount(dir)) },
        "aide": { "accès": if !cfg!(windows) && !drive_possible() {
                      if cfg!(feature = "mount") {
                          "Web : vos fichiers seulement dans le tableau de bord. Pour les avoir aussi dans un dossier, installez le paquet « fuse3 » de votre distribution, puis relancez le Connecteur."
                      } else {
                          "Web : vos fichiers seulement dans le tableau de bord. Le lecteur n'est pas disponible sur cet ordinateur."
                      }
                  } else if !cfg!(windows) {
                      "Périphérique : vos fichiers dans un dossier de votre ordinateur, comme sur un disque ; ils ne sont téléchargés qu'à l'ouverture. Web : pas de dossier, vos fichiers seulement dans le tableau de bord. Modifiable ensuite dans le tableau de bord."
                  } else if drive_possible() {
                      "Dossier synchronisé : vos fichiers dans un dossier de l'Explorateur, comme OneDrive ou Google Drive ; ils ne sont téléchargés qu'à l'ouverture, rien à installer. Périphérique : un lecteur à part dans l'Explorateur. Web : ni lecteur ni dossier, vos fichiers seulement dans le tableau de bord. Modifiable ensuite dans le tableau de bord."
                  } else {
                      "Le pilote de lecteur n'est pas installé : dossier synchronisé (fichiers dans un dossier de l'Explorateur, comme OneDrive ou Google Drive) ou Web (fichiers seulement dans le tableau de bord)."
                  },
                  "dossier": "Choisissez avec « Parcourir… » un dossier vide, ou créez-en un (par exemple « S3m » dans votre dossier personnel), sur un disque local (NTFS sous Windows)",
                  "lettre": "Lettre libre, par exemple P:",
                  "point de montage": "Dossier vide où le lecteur sera monté, créé s'il manque" } })
}

/// Formulaire final du premier lancement : adresse saisie (facultative si
/// un Nœud est choisi dans la liste) et accès aux fichiers, pris en compte
/// d'un seul clic.
pub fn start_form(c: &AccessChoice, dir: &Path) -> Value {
    let mut f = access_form(c, dir);
    f["nom"] = json!("start");
    f["titre"] = json!("Démarrer");
    f["libellé"] = json!("Démarrer sous cette identité");
    let mut champs = vec![json!("adresse du nœud")];
    champs.extend(f["champs"].as_array().cloned().unwrap_or_default());
    f["champs"] = json!(champs);
    f["aide"]["adresse du nœud"] = json!("Vide : le Nœud choisi dans la liste. Pour un Nœud joignable mais absent de la liste (autre réseau, annonce locale désactivée) : son adresse /ip4/…/tcp/…/p2p/…, dans son tableau de bord. S3m lui demande le rattachement automatiquement ; s'il le refuse, transmettez d'abord à son opérateur votre identifiant et votre sel (section ci-dessus).");
    f
}

/// Accès retenu, avec seulement l'emplacement qui correspond au type
/// d'accès et à la plateforme (pas de lettre hors de Windows).
pub fn access_summary(c: &AccessChoice, dir: &Path) -> Value {
    let drive = if cfg!(windows) {
        "périphérique (lettre de lecteur)"
    } else {
        "périphérique (point de montage)"
    };
    match (c.access.as_deref(), &c.folder, &c.mount) {
        (Some("web"), _, _) => json!({ "accès choisi": "web (tableau de bord seul)" }),
        (Some("dossier"), Some(f), _) => {
            json!({ "accès choisi": "dossier synchronisé", "dossier": f.display().to_string() })
        }
        (Some(_), _, Some(m)) if cfg!(windows) => json!({ "accès choisi": drive, "lettre": m }),
        (Some(_), _, Some(m)) => json!({ "accès choisi": drive, "point de montage": m }),
        _ if !cfg!(windows) => json!({ "accès choisi": "à choisir ci-dessous" }),
        _ => {
            json!({ "accès choisi": "par défaut : dossier synchronisé", "dossier": default_folder(dir).display().to_string() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u8, addr: &str, origin: Origin) -> FoundNode {
        FoundNode { node_id: [id; 32], addr: addr.into(), accepting_partners: true, accepting_users: true, name: None, to_configure: false, origin }
    }
    fn ids(s: &SetupState) -> Vec<u8> {
        s.found.iter().map(|n| n.node_id[0]).collect()
    }

    #[test]
    fn a_new_search_updates_the_rows_in_place() {
        let mut s = SetupState::default();
        s.lan_result(&[node(1, "a", Origin::Lan), node(2, "b", Origin::Lan)]);
        s.directory_result(vec![node(3, "c", Origin::Near), node(1, "z", Origin::Near)]);
        assert_eq!((ids(&s), s.found[0].addr.as_str()), (vec![1, 2, 3], "a"), "le réseau local prime");
        s.selected = Some("b".into());
        // Autre ordre, adresse changée, un nouveau, un silencieux.
        s.lan_result(&[node(4, "d", Origin::Lan), node(2, "b2", Origin::Lan)]);
        assert_eq!(ids(&s), vec![1, 2, 3, 4], "ordre gardé, une annonce perdue tolérée");
        assert_eq!(s.selected.as_deref(), Some("b2"), "Nœud choisi suivi");
        s.lan_result(&[node(2, "b2", Origin::Lan), node(4, "d", Origin::Lan)]);
        assert_eq!(ids(&s), vec![2, 3, 4], "retiré après deux recherches sans réponse");
        s.directory_result(vec![node(5, "e", Origin::SameIp)]);
        assert_eq!(ids(&s), vec![2, 4, 5]);
    }
}
