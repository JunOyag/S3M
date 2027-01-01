//! Mode dossier Windows (`protocols.acces-applicatif#mode-dossier`) : vrai
//! dossier synchronisé Cloud Files dans un répertoire temporaire, sur un
//! Nœud simulé en mémoire.
#![cfg(all(windows, feature = "folder"))]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    /// Nœud injoignable.
    down: std::sync::atomic::AtomicBool,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        self.blocks.lock().unwrap().get(h).cloned()
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.blocks.lock().unwrap().insert(*h, frame);
        Ok(())
    }
    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        let mut r = self.root.lock().unwrap();
        if *r != *base {
            return Ok(Some(*r));
        }
        *r = *new;
        Ok(None)
    }
}

fn shell(cmd: &[&str], paths: &[&Path]) -> String {
    let out = std::process::Command::new("cmd")
        .arg("/C")
        .args(cmd)
        .args(paths)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Un dossier synchronisé à la fois : Windows répond parfois trop tard, ou
/// refuse, quand plusieurs s'enregistrent et se remplissent ensemble.
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "délai dépassé : {what}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn folder_shows_placeholders_hydrates_and_records_local_changes() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let node = Arc::new(MemNode::default());
    let mut d = Drive::open(node, [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    d.create("/docs", true).unwrap();
    d.create("/docs/a.txt", false).unwrap();
    d.write("/docs/a.txt", 0, b"bonjour").unwrap();
    d.create("/b.bin", false).unwrap();
    d.write("/b.bin", 0, &big).unwrap();
    // Trousseau des anciennes clés : jamais montré.
    d.create("/.s3m", true).unwrap();
    d.create("/.s3m/cles-anciennes.json", false).unwrap();
    let drive = Arc::new(Mutex::new(d));
    let writes = Arc::new(Mutex::new(Vec::<String>::new()));
    let w = writes.clone();
    let stop = s3m_connector::cloud_folder::start(
        &root,
        drive.clone(),
        Arc::new(move |p, _| w.lock().unwrap().push(p.to_string())),
    )
    .unwrap();

    // Fantômes fournis à l'ouverture, contenu à la lecture.
    let mut names: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["b.bin", "docs"]);
    assert_eq!(
        std::fs::metadata(root.join("b.bin")).unwrap().len(),
        big.len() as u64
    );
    assert_eq!(std::fs::read(root.join("b.bin")).unwrap(), big);
    // Windows ne sollicite pas le fournisseur pour ses propres opérations
    // (ouverture d'un dossier, renommage, suppression) : elles passent par
    // un autre processus, comme l'Explorateur.
    let out = shell(&["dir", "/B"], &[&root.join("docs")]);
    assert_eq!(out.trim(), "a.txt");
    assert_eq!(
        std::fs::read(root.join("docs").join("a.txt")).unwrap(),
        b"bonjour"
    );

    // Fichier créé localement : enregistré après le temps de calme.
    std::fs::write(root.join("nouveau.txt"), b"salut").unwrap();
    let stored = |p: &str| drive.lock().unwrap().stat(p).ok().flatten().is_some();
    wait("enregistrement de nouveau.txt", || stored("/nouveau.txt"));
    assert_eq!(
        drive.lock().unwrap().read("/nouveau.txt", 0, 100).unwrap(),
        b"salut"
    );

    // Fichier existant modifié localement.
    std::fs::write(root.join("docs").join("a.txt"), b"bonsoir !").unwrap();
    wait("modification de a.txt", || {
        drive.lock().unwrap().read("/docs/a.txt", 0, 100).unwrap() == b"bonsoir !"
    });

    // Dossier du même nom créé puis supprimé localement : trousseau intact.
    shell(&["mkdir"], &[&root.join(".s3m")]);
    std::thread::sleep(Duration::from_secs(2));
    shell(&["rmdir", "/S", "/Q"], &[&root.join(".s3m")]);
    std::thread::sleep(Duration::from_secs(2));
    assert!(stored("/.s3m/cles-anciennes.json"));

    // Renommage et suppression.
    shell(
        &["ren"],
        &[&root.join("nouveau.txt"), Path::new("renomme.txt")],
    );
    wait("renommage", || {
        stored("/renomme.txt") && !stored("/nouveau.txt")
    });
    shell(&["del", "/Q"], &[&root.join("b.bin")]);
    wait("suppression", || !stored("/b.bin"));
    assert!(!writes.lock().unwrap().is_empty());

    // Changement distant (nouvelle racine) : fantôme créé dans un dossier ouvert.
    {
        let mut d = drive.lock().unwrap();
        d.create("/docs/distant.txt", false).unwrap();
        d.write("/docs/distant.txt", 0, b"d'ailleurs").unwrap();
        d.sync().unwrap();
    }
    wait("fantôme distant", || {
        root.join("docs").join("distant.txt").exists()
    });
    assert_eq!(
        std::fs::read(root.join("docs").join("distant.txt")).unwrap(),
        b"d'ailleurs"
    );

    // Libération d'espace : fichiers téléchargés et à jour vidés du disque,
    // toujours là, relus à l'ouverture ; rien de récent avec un délai.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let recall = |p: &Path| {
        use std::os::windows::fs::MetadataExt;
        std::fs::metadata(p).unwrap().file_attributes() & 0x0040_0000 != 0
    };
    let distant = root.join("docs").join("distant.txt");
    assert!(!recall(&distant), "téléchargé par la lecture");
    // Dates du fichier = celles de son auteur : le téléchargement récent
    // compte (relevé du dossier synchronisé).
    let recent: std::collections::HashMap<String, u64> = [
        ("/docs/distant.txt".to_string(), now),
        ("/docs/a.txt".to_string(), now),
        ("/renomme.txt".to_string(), now),
    ]
    .into();
    let none =
        s3m_connector::cloud_folder::free_space(&root, &root, Some(86_400), now, &recent, &[]);
    assert!(!recall(&distant), "téléchargé récemment : gardé ({none:?})");
    // Gardé sur cet appareil : jamais libéré (liste ou épinglage Windows).
    let kept = root.join("renomme.txt");
    let _ = std::fs::read(&kept).unwrap();
    s3m_connector::cloud_folder::set_keep(&kept, true).unwrap();
    // Pas encore dispersé (« Libérer l'espace uniquement après dispersion
    // totale ») : gardé et compté.
    let waiting = s3m_connector::cloud_folder::free_space_if(
        &root,
        &root,
        None,
        now,
        &recent,
        &[],
        &|p| p != "/docs/distant.txt",
    );
    assert!(!recall(&distant), "pas encore dispersé : gardé ({waiting:?})");
    assert!(waiting.kept >= 1, "{waiting:?}");
    let _ = std::fs::read(root.join("docs").join("a.txt")).unwrap();
    let freed = s3m_connector::cloud_folder::free_space(
        &root,
        &root,
        None,
        now,
        &recent,
        &["/docs/a.txt".to_string()],
    );
    assert!(freed.files >= 1 && freed.bytes >= 10, "{freed:?}");
    assert!(recall(&distant), "contenu retiré du disque");
    assert!(!recall(&kept), "épinglé : gardé");
    assert!(
        !recall(&root.join("docs").join("a.txt")),
        "dans la liste : gardé"
    );
    assert_eq!(std::fs::read(&distant).unwrap(), b"d'ailleurs");
    // Garder un fichier libéré le retélécharge.
    let freed = s3m_connector::cloud_folder::free_space(&root, &root, None, now, &recent, &[]);
    assert!(recall(&root.join("docs").join("a.txt")), "{freed:?}");
    s3m_connector::cloud_folder::set_keep(&root.join("docs"), true).unwrap();
    assert!(
        !recall(&root.join("docs").join("a.txt")),
        "dossier gardé : retéléchargé"
    );
    s3m_connector::cloud_folder::set_keep(&root.join("docs"), false).unwrap();
    s3m_connector::cloud_folder::set_keep(&kept, false).unwrap();

    // Arrêt sans quitter le processus : fils terminés, dossier déconnecté,
    // lecteur relâché.
    assert!(Arc::strong_count(&drive) > 1);
    stop();
    assert_eq!(
        Arc::strong_count(&drive),
        1,
        "lecteur relâché par le dossier"
    );

    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!Path::new(&root).join("b.bin").exists());
}

/// Suppression faite hors du dossier synchronisé (Explorateur de S3m, autre
/// appareil) : le dossier part aussi du disque, en entier, sans redémarrage ;
/// suppression locale annulée : tout y revient.
#[test]
fn a_folder_deleted_elsewhere_leaves_the_disk_and_comes_back_when_undone() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-del-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    for p in ["/p", "/p/data", "/p/src", "/p/node_modules", "/p/node_modules/undici-types"] {
        d.create(p, true).unwrap();
        for i in 0..6 {
            let f = format!("{p}/{i}.txt");
            d.create(&f, false).unwrap();
            d.write(&f, 0, f.as_bytes()).unwrap();
        }
    }
    d.create("/reste.txt", false).unwrap();
    d.sync().unwrap();
    let drive = Arc::new(Mutex::new(d));
    let stop = s3m_connector::cloud_folder::start(&root, drive.clone(), Arc::new(|_, _| {})).unwrap();
    let p = root.join("p");
    let list = || shell(&["dir", "/B", "/S"], &[&p]);
    let count = || list().lines().count();
    // Dossiers ouverts un à un, comme l'Explorateur Windows.
    for s in ["", "data", "src", "node_modules", "node_modules\\undici-types"] {
        shell(&["dir", "/B"], &[&p.join(s)]);
    }
    assert_eq!(count(), 34);
    let _ = std::fs::read(p.join("0.txt")).unwrap();
    // Pas encore envoyée : déjà retirée du disque.
    drive.lock().unwrap().remove_tree("/p").unwrap();
    wait("retrait du dossier", || !p.exists());
    // Annulée : de retour, contenu lisible.
    drive.lock().unwrap().revert_existing().unwrap();
    wait("retour du dossier", || p.exists());
    for s in ["", "data", "src", "node_modules", "node_modules\\undici-types"] {
        shell(&["dir", "/B"], &[&p.join(s)]);
    }
    assert_eq!(count(), 34);
    assert_eq!(std::fs::read(p.join("src").join("3.txt")).unwrap(), b"/p/src/3.txt");
    // Supprimée depuis Windows puis annulée.
    shell(&["rd", "/S", "/Q"], &[&p]);
    wait("suppression enregistrée", || drive.lock().unwrap().stat("/p").unwrap().is_none());
    assert!(!p.exists());
    drive.lock().unwrap().revert_existing().unwrap();
    wait("retour après suppression locale", || p.exists());
    // Sorti du dossier d'un bloc (la corbeille fait de même) : Windows relit
    // les fichiers encore en fantômes, puis le lecteur suit.
    for s in ["", "data", "src", "node_modules", "node_modules\\undici-types"] {
        shell(&["dir", "/B"], &[&p.join(s)]);
    }
    let out = base.join("dehors");
    shell(&["move"], &[&p, &out]);
    assert!(!p.exists(), "déplacement refusé");
    assert_eq!(std::fs::read(out.join("src").join("3.txt")).unwrap(), b"/p/src/3.txt");
    wait("sortie enregistrée", || drive.lock().unwrap().stat("/p").unwrap().is_none());
    // Remis en place (restauré de la corbeille) : contenu enregistré aussi.
    shell(&["move"], &[&out, &p]);
    wait("retour enregistré", || {
        drive.lock().unwrap().read("/p/node_modules/undici-types/5.txt", 0, 99).is_ok_and(|b| b == b"/p/node_modules/undici-types/5.txt")
    });
    // Envoyée.
    {
        let mut d = drive.lock().unwrap();
        d.remove_tree("/p").unwrap();
        d.sync().unwrap();
    }
    wait("retrait après envoi", || !p.exists());
    assert!(root.join("reste.txt").exists());
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// Autre programme de [`a_file_deleted_while_held_open_does_not_come_back`] :
/// supprime le fichier donné à l'ancienne manière (retiré du disque à la
/// dernière fermeture). Sans fichier donné, ne fait rien.
#[test]
fn another_program_deletes_a_file() {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO};
    let Some(file) = std::env::var_os("S3M_TEST_DELETE") else {
        return;
    };
    // DELETE | FILE_READ_ATTRIBUTES.
    let f = std::fs::OpenOptions::new().access_mode(0x1_0080).share_mode(7).open(file).unwrap();
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(f.as_raw_handle()),
            FileDispositionInfo,
            &info as *const _ as *const _,
            std::mem::size_of_val(&info) as u32,
        )
    }
    .unwrap();
}

/// `protocols.acces-applicatif#mode-dossier` : fichier supprimé pendant qu'un
/// autre programme (antivirus, indexation) le tient ouvert. Windows ne le
/// retire qu'à la fermeture et répond « accès refusé » d'ici là : la
/// suppression est enregistrée ensuite, le fichier ne revient pas.
#[test]
fn a_file_deleted_while_held_open_does_not_come_back() {
    use std::os::windows::fs::OpenOptionsExt;
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    d.create("/a.txt", false).unwrap();
    d.write("/a.txt", 0, b"bonjour").unwrap();
    d.sync().unwrap();
    let drive = Arc::new(Mutex::new(d));
    let stop = s3m_connector::cloud_folder::start(&root, drive.clone(), Arc::new(|_, _| {})).unwrap();
    let file = root.join("a.txt");
    // Attributs seulement, tout partage permis : la suppression est acceptée.
    let look = || std::fs::OpenOptions::new().access_mode(0x80).share_mode(7).open(&file);
    let held = look().unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "another_program_deletes_a_file"])
        .env("S3M_TEST_DELETE", &file)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    let e = look().expect_err("suppression en cours");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    std::thread::sleep(Duration::from_secs(1));
    drop(held);
    assert!(!file.exists());
    wait("suppression enregistrée", || drive.lock().unwrap().stat("/a.txt").unwrap().is_none());
    std::thread::sleep(Duration::from_secs(3));
    assert!(!file.exists(), "fichier revenu");
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// `protocols.acces-applicatif#mode-dossier` : dossier supprimé depuis Windows
/// pendant que S3m met à jour les dossiers ouverts (un autre appareil envoie
/// des fichiers). Rien n'est recréé en cours de route : Windows finit la
/// suppression, et elle est enregistrée.
#[test]
fn a_folder_deleted_during_a_refresh_is_not_recreated() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    const TURNS: usize = 3;
    for t in 0..TURNS {
        d.create(&format!("/p{t}"), true).unwrap();
        for s in 0..8 {
            d.create(&format!("/p{t}/{s}"), true).unwrap();
            for i in 0..12 {
                d.create(&format!("/p{t}/{s}/{i}.txt"), false).unwrap();
            }
        }
    }
    d.create("/autre", true).unwrap();
    d.sync().unwrap();
    let drive = Arc::new(Mutex::new(d));
    let stop = s3m_connector::cloud_folder::start(&root, drive.clone(), Arc::new(|_, _| {})).unwrap();
    shell(&["dir", "/B", "/S"], &[&root]);
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0.. {
                if over.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let mut d = drive.lock().unwrap();
                d.create(&format!("/autre/{i}.txt"), false).unwrap();
                d.sync().unwrap();
                drop(d);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let mut wrong = Vec::new();
        for t in 0..TURNS {
            let p = root.join(format!("p{t}"));
            let out = std::process::Command::new("cmd").args(["/C", "rd", "/S", "/Q"]).arg(&p).output().unwrap();
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            let t0 = Instant::now();
            let gone = || !p.exists() && drive.lock().unwrap().stat(&format!("/p{t}")).unwrap().is_none();
            while !gone() && t0.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if !said.is_empty() || !gone() {
                wrong.push((t, said, p.exists()));
            }
        }
        over.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(wrong.is_empty(), "{wrong:?}");
    });
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// Dossier synchronisé dont le Nœud ne répond plus, sans aucun bloc gardé sur
/// l'appareil ; `change` est fait pendant la panne, puis le Nœud revient et
/// `recorded` est attendu.
fn while_the_node_is_down(name: &str, change: impl Fn(&Path), recorded: impl Fn(&mut Drive) -> bool, after: impl Fn(&Path)) {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let node = Arc::new(MemNode::default());
    let mut d = Drive::open(node.clone(), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    d.create("/docs", true).unwrap();
    for f in ["/docs/a.txt", "/docs/b.txt"] {
        d.create(f, false).unwrap();
        d.write(f, 0, &[7; 200_000]).unwrap();
    }
    d.sync().unwrap();
    let drive = Arc::new(Mutex::new(d));
    let stop = s3m_connector::cloud_folder::start(&root, drive.clone(), Arc::new(|_, _| {})).unwrap();
    let docs = root.join("docs");
    shell(&["dir", "/B"], &[&docs]);
    assert_eq!(std::fs::read(docs.join("a.txt")).unwrap(), [7; 200_000]);
    std::thread::sleep(Duration::from_secs(3));
    node.down.store(true, std::sync::atomic::Ordering::SeqCst);
    for e in std::fs::read_dir(base.join("ws").join("cache")).unwrap().flatten() {
        let _ = std::fs::remove_file(e.path());
    }
    drive.lock().unwrap().clear_cache();
    assert!(drive.lock().unwrap().stat("/docs/a.txt").is_err(), "le Nœud est nécessaire");
    change(&docs);
    std::thread::sleep(Duration::from_secs(4));
    node.down.store(false, std::sync::atomic::Ordering::SeqCst);
    wait("changement enregistré au retour du Nœud", || recorded(&mut drive.lock().unwrap()));
    // Mise à jour des dossiers ouverts : rien ne revient, rien n'est perdu.
    drive.lock().unwrap().create("/autre.txt", false).unwrap();
    drive.lock().unwrap().sync().unwrap();
    wait("mise à jour", || root.join("autre.txt").exists());
    std::thread::sleep(Duration::from_secs(1));
    after(&docs);
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// `protocols.acces-applicatif#mode-dossier` : supprimé pendant une panne du
/// Nœud, enregistré à son retour.
#[test]
fn a_file_deleted_while_the_node_is_down_is_recorded_later() {
    while_the_node_is_down(
        "panne-sup",
        |docs| {
            shell(&["del", "/Q"], &[&docs.join("b.txt")]);
            assert!(!docs.join("b.txt").exists());
        },
        |d| matches!(d.stat("/docs/b.txt"), Ok(None)),
        |docs| assert!(!docs.join("b.txt").exists(), "fichier revenu"),
    );
}

/// `protocols.acces-applicatif#mode-dossier` : modifié pendant une panne du
/// Nœud, alors que l'ancien contenu n'est plus sur l'appareil.
#[test]
fn a_file_changed_while_the_node_is_down_is_recorded_later() {
    while_the_node_is_down(
        "panne-mod",
        |docs| std::fs::write(docs.join("a.txt"), b"nouveau texte").unwrap(),
        |d| d.read("/docs/a.txt", 0, 99).is_ok_and(|b| b == b"nouveau texte"),
        |docs| assert_eq!(std::fs::read(docs.join("a.txt")).unwrap(), b"nouveau texte"),
    );
}

/// `protocols.acces-applicatif#mode-dossier` : dossier créé pendant une panne
/// du Nœud ; ni oublié, ni pris pour un dossier supprimé ailleurs.
#[test]
fn a_folder_created_while_the_node_is_down_is_kept_and_recorded() {
    while_the_node_is_down(
        "panne-dos",
        |docs| {
            std::fs::create_dir(docs.join("neuf")).unwrap();
            std::fs::write(docs.join("neuf").join("n.txt"), b"neuf").unwrap();
        },
        |d| d.read("/docs/neuf/n.txt", 0, 99).is_ok_and(|b| b == b"neuf"),
        |docs| assert_eq!(std::fs::read(docs.join("neuf").join("n.txt")).unwrap(), b"neuf"),
    );
}

/// Dossier synchronisé arrêté puis relancé, comme S3m fermé puis rouvert.
struct Reopened {
    base: std::path::PathBuf,
    root: std::path::PathBuf,
    node: Arc<MemNode>,
    drive: Arc<Mutex<Drive>>,
    stop: Option<s3m_connector::cloud_folder::Stopper>,
}

impl Reopened {
    fn new(name: &str, files: &[&str]) -> Self {
        let base = std::env::temp_dir().join(format!("p2p-cloud-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let node = Arc::new(MemNode::default());
        let mut d = Drive::open(node.clone(), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
        for f in files {
            for (i, _) in f.match_indices('/').skip(1) {
                let _ = d.create(&f[..i], true);
            }
            d.create(f, false).unwrap();
            d.write(f, 0, f.as_bytes()).unwrap();
        }
        d.sync().unwrap();
        let mut s = Self { root: base.join("S3m"), base, node, drive: Arc::new(Mutex::new(d)), stop: None };
        s.open();
        shell(&["dir", "/B", "/S"], &[&s.root]);
        s
    }
    fn open(&mut self) {
        let options = s3m_connector::cloud_folder::FolderOptions {
            state_file: Some(self.base.join("ws").join("telechargements.json")),
            ..Default::default()
        };
        let hook = Arc::new(|_: &str, _| {});
        self.stop = Some(s3m_connector::cloud_folder::start_with(&self.root, self.drive.clone(), hook, options).unwrap());
    }
    fn close(&mut self) {
        self.stop.take().unwrap()();
    }
    fn at(&self, p: &str) -> std::path::PathBuf {
        self.root.join(p.trim_start_matches('/').replace('/', "\\"))
    }
    /// Contenu dans l'espace ; `None` : absent.
    fn stored(&self, p: &str) -> Option<Vec<u8>> {
        let mut d = self.drive.lock().unwrap();
        d.stat(p).unwrap()?;
        Some(d.read(p, 0, 99).unwrap())
    }
    fn other_device(&self, change: impl Fn(&mut Drive)) {
        let mut d = self.drive.lock().unwrap();
        change(&mut d);
        d.sync().unwrap();
    }
    fn settle(&self) {
        std::thread::sleep(Duration::from_secs(5));
    }
    fn end(mut self) {
        self.close();
        let _ = s3m_connector::cloud_folder::unregister(&self.root);
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// `protocols.acces-applicatif#mode-dossier` : modifié, supprimé, renommé ou
/// créé pendant que S3m est fermé, enregistré à sa réouverture ; ce qu'un
/// autre appareil a ajouté entre-temps n'est pas pris pour une suppression.
#[test]
fn changes_made_while_closed_are_recorded_when_reopened() {
    let _alone = alone();
    let mut s = Reopened::new(
        "ferme",
        &["/mod.txt", "/sup.txt", "/ren.txt", "/reste.txt", "/d/x.txt", "/d/e/y.txt", "/vieux/a.txt", "/vieux/b.txt"],
    );
    let _ = std::fs::read(s.at("/mod.txt")).unwrap();
    let _ = std::fs::read(s.at("/vieux/b.txt")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    s.close();
    std::fs::write(s.at("/mod.txt"), b"change").unwrap();
    std::fs::remove_file(s.at("/sup.txt")).unwrap();
    std::fs::remove_dir_all(s.at("/d")).unwrap();
    std::fs::rename(s.at("/ren.txt"), s.at("/vieux/renomme.txt")).unwrap();
    std::fs::rename(s.at("/vieux"), s.at("/recent")).unwrap();
    std::fs::write(s.at("/recent/b.txt"), b"change aussi").unwrap();
    std::fs::write(s.at("/recent/cree.txt"), b"cree").unwrap();
    s.other_device(|d| {
        d.create("/ailleurs.txt", false).unwrap();
        d.write("/ailleurs.txt", 0, b"ailleurs").unwrap();
    });
    s.open();
    let check = |s: &Reopened| {
        let have = |p: &str, c: &str| assert_eq!(s.stored(p).as_deref(), Some(c.as_bytes()), "{p}");
        have("/mod.txt", "change");
        have("/recent/a.txt", "/vieux/a.txt");
        have("/recent/b.txt", "change aussi");
        have("/recent/cree.txt", "cree");
        have("/recent/renomme.txt", "/ren.txt");
        have("/reste.txt", "/reste.txt");
        have("/ailleurs.txt", "ailleurs");
        for p in ["/sup.txt", "/ren.txt"] {
            assert_eq!(s.stored(p), None, "{p}");
            assert!(!s.at(p).exists(), "{p} revenu");
        }
        for p in ["/d", "/vieux"] {
            assert!(s.drive.lock().unwrap().stat(p).unwrap().is_none(), "{p}");
            assert!(!s.at(p).exists(), "{p} revenu");
        }
        assert_eq!(std::fs::read(s.at("/recent/renomme.txt")).unwrap(), b"/ren.txt");
        assert!(s.at("/ailleurs.txt").exists());
        assert_eq!(s.drive.lock().unwrap().list("/").unwrap().len(), 4);
        assert_eq!(s.drive.lock().unwrap().list("/recent").unwrap().len(), 4);
    };
    s.settle();
    check(&s);
    // Rouvert sans rien changer : rien ne bouge.
    s.close();
    let before = s.drive.lock().unwrap().revision();
    s.open();
    s.settle();
    assert_eq!(s.drive.lock().unwrap().revision(), before);
    check(&s);
    s.end();
}

/// Changé des deux côtés pendant la fermeture
/// (`protocols.write-queue#resolution-de-conflit`) : rien n'est perdu.
#[test]
fn changes_made_on_both_sides_while_closed_are_both_kept() {
    let _alone = alone();
    let mut s = Reopened::new("deux", &["/a.txt", "/b.txt", "/d/x.txt", "/d/y.txt"]);
    let _ = std::fs::read(s.at("/a.txt")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    s.close();
    std::fs::write(s.at("/a.txt"), b"ici").unwrap();
    std::fs::remove_file(s.at("/b.txt")).unwrap();
    std::fs::remove_dir_all(s.at("/d")).unwrap();
    s.other_device(|d| {
        for p in ["/a.txt", "/b.txt"] {
            d.write(p, 0, b"modifie ailleurs").unwrap();
        }
        d.create("/d/ajoute.txt", false).unwrap();
        d.write("/d/ajoute.txt", 0, b"ajoute").unwrap();
    });
    s.open();
    s.settle();
    let names: Vec<String> = s.drive.lock().unwrap().list("/").unwrap().into_iter().map(|(n, _)| n).collect();
    let copy = names.iter().find(|n| n.starts_with("a (conflit ")).unwrap_or_else(|| panic!("{names:?}"));
    assert_eq!(s.stored("/a.txt").unwrap(), b"ici", "le plus récent garde le nom");
    assert_eq!(s.stored(&format!("/{copy}")).unwrap(), b"modifie ailleurs");
    assert_eq!(s.stored("/b.txt").unwrap(), b"modifie ailleurs", "changé ailleurs : gardé");
    assert!(s.at("/b.txt").exists());
    assert_eq!(s.stored("/d/ajoute.txt").unwrap(), b"ajoute");
    assert_eq!((s.stored("/d/x.txt"), s.stored("/d/y.txt")), (None, None));
    s.end();
}

/// Dossier effacé en entier, ou retiré par S3m, pendant la fermeture : ce
/// n'est pas une suppression des fichiers, ils y reviennent.
#[test]
fn a_folder_lost_while_closed_does_not_empty_the_space() {
    let _alone = alone();
    let mut s = Reopened::new("perdu", &["/a.txt", "/d/x.txt"]);
    let whole = |s: &Reopened| {
        s.settle();
        assert_eq!(s.stored("/a.txt").unwrap(), b"/a.txt");
        assert_eq!(s.stored("/d/x.txt").unwrap(), b"/d/x.txt");
        shell(&["dir", "/B", "/S"], &[&s.root]);
        assert!(s.at("/a.txt").exists() && s.at("/d/x.txt").exists());
    };
    s.close();
    std::fs::remove_dir_all(&s.root).unwrap();
    s.open();
    whole(&s);
    s.close();
    assert!(s3m_connector::cloud_folder::retire(&s.root).unwrap());
    std::fs::create_dir_all(&s.root).unwrap();
    s.open();
    whole(&s);
    s.end();
}

/// Nœud injoignable à la réouverture : les changements attendent, même si S3m
/// est refermé avant son retour.
#[test]
fn changes_made_while_closed_wait_for_the_node() {
    let _alone = alone();
    let mut s = Reopened::new("ferme-panne", &["/d/a.txt", "/d/b.txt", "/d/c.txt"]);
    let _ = std::fs::read(s.at("/d/a.txt")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    s.close();
    std::fs::write(s.at("/d/a.txt"), b"change").unwrap();
    std::fs::remove_file(s.at("/d/b.txt")).unwrap();
    std::fs::rename(s.at("/d/c.txt"), s.at("/d/c2.txt")).unwrap();
    s.node.down.store(true, std::sync::atomic::Ordering::SeqCst);
    for e in std::fs::read_dir(s.base.join("ws").join("cache")).unwrap().flatten() {
        let _ = std::fs::remove_file(e.path());
    }
    s.drive.lock().unwrap().clear_cache();
    s.open();
    s.settle();
    assert!(s.drive.lock().unwrap().stat("/d/a.txt").is_err(), "le Nœud est nécessaire");
    s.close();
    s.node.down.store(false, std::sync::atomic::Ordering::SeqCst);
    s.open();
    s.settle();
    assert_eq!(s.stored("/d/a.txt").unwrap(), b"change");
    assert_eq!(s.stored("/d/b.txt"), None);
    assert_eq!(s.stored("/d/c.txt"), None);
    assert_eq!(s.stored("/d/c2.txt").unwrap(), b"/d/c.txt");
    assert!(!s.at("/d/b.txt").exists() && !s.at("/d/c.txt").exists() && s.at("/d/c2.txt").exists());
    s.end();
}

/// Dossier déjà connecté par une autre identité : le refus de Windows
/// (0x8007017A) est expliqué, pas recopié.
#[test]
fn a_folder_already_connected_is_explained() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-busy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("S3m");
    let open = |ws: &str| {
        let d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join(ws), Arc::new(|| 1_000)).unwrap();
        s3m_connector::cloud_folder::start(&root, Arc::new(Mutex::new(d)), Arc::new(|_, _| {}))
    };
    let stop = open("un").unwrap();
    let e = open("deux").err().expect("second accès refusé");
    assert!(e.starts_with("ce dossier est déjà utilisé par une autre identité"), "{e}");
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// Partage reçu dont les noms visent d'autres dossiers : « Photos » dès le
/// départ, « Voyage » après une mise à jour de son propriétaire.
#[derive(Default)]
struct HostileShare(std::sync::atomic::AtomicBool);

impl SharedTree for HostileShare {
    fn stat(&self, _: &str) -> Result<Option<Meta>, DriveError> {
        Ok(Some(Meta { is_dir: false, size: 3, created_at: 1_000, modified_at: 1_000 }))
    }
    fn list(&self, rel: &str) -> Result<Vec<(String, Meta)>, DriveError> {
        let m = |is_dir| Meta { is_dir, size: 3, created_at: 1_000, modified_at: 1_000 };
        if rel == "/" {
            return Ok(vec![("Photos".into(), m(true)), ("Voyage".into(), m(true))]);
        }
        let mut out = vec![("photo.txt".to_string(), m(false))];
        if rel == "/Photos" || self.0.load(std::sync::atomic::Ordering::SeqCst) {
            for n in ["..\\..\\sorti-1.txt", "../../sorti-2.txt", "../sorti-3.txt", "b.txt:flux", ".."] {
                out.push((n.into(), m(n == "..")));
            }
            out.push(("suite.txt".into(), m(false)));
        }
        Ok(out)
    }
    fn read(&self, _: &str, _: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        Ok(b"abc"[..len.min(3)].to_vec())
    }
    fn version(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst).into()
    }
}

/// `protocols.acces-applicatif#mode-dossier` : rien n'est écrit hors du
/// dossier d'un partage reçu, le reste du partage s'affiche.
#[test]
fn a_received_share_cannot_write_outside_its_folder() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-hostile-{}", std::process::id()));
    let root = base.join("un").join("S3m");
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    let share = Arc::new(HostileShare::default());
    d.shared = Some(share.clone());
    let stop = s3m_connector::cloud_folder::start(&root, Arc::new(Mutex::new(d)), Arc::new(|_, _| {})).unwrap();
    let escaped = || {
        let mut out = Vec::new();
        let mut todo = vec![base.clone()];
        while let Some(dir) = todo.pop() {
            for p in std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()) {
                if p.to_string_lossy().contains("sorti-") {
                    out.push(p.clone());
                }
                if p.is_dir() && !p.ends_with("Photos") {
                    todo.push(p);
                }
            }
        }
        out
    };
    // Ouverts par un autre processus, comme l'Explorateur.
    let voyage = root.join(".shared").join("Voyage");
    shell(&["dir", "/B"], &[&root.join(".shared")]);
    assert_eq!(shell(&["dir", "/B"], &[&voyage]).trim(), "photo.txt");
    share.0.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = Instant::now();
    while !voyage.join("suite.txt").exists() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(escaped(), Vec::<std::path::PathBuf>::new(), "écrits hors de leur dossier");
    assert!(voyage.join("suite.txt").exists());
    assert_eq!(std::fs::read(voyage.join("photo.txt")).unwrap(), b"abc");
    let seen = shell(&["dir", "/B"], &[&root.join(".shared").join("Photos")]);
    assert_eq!(seen.split_whitespace().collect::<Vec<_>>(), ["photo.txt", "suite.txt"]);
    assert!(escaped().is_empty());
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}

/// Noms dont les minuscules n'ont pas la même longueur (« İ », signe kelvin) :
/// fichiers et dossiers s'ouvrent comme les autres.
#[test]
fn names_that_change_length_in_lowercase_open_normally() {
    let _alone = alone();
    let base = std::env::temp_dir().join(format!("p2p-cloud-noms-{}", std::process::id()));
    let root = base.join("S3m");
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], base.join("ws"), Arc::new(|| 1_000)).unwrap();
    d.create("/\u{130}\u{130}", true).unwrap();
    let names = ["/\u{130}mza.txt", "/\u{130}\u{130}/a.txt", "/\u{212A}\u{212A}.txt", "/\u{212A}.txt"];
    for n in names {
        d.create(n, false).unwrap();
        d.write(n, 0, n.as_bytes()).unwrap();
    }
    let stop = s3m_connector::cloud_folder::start(&root, Arc::new(Mutex::new(d)), Arc::new(|_, _| {})).unwrap();
    shell(&["dir", "/B"], &[&root]);
    shell(&["dir", "/B"], &[&root.join("\u{130}\u{130}")]);
    for n in names {
        assert_eq!(std::fs::read(root.join(&n[1..])).unwrap_or_default(), n.as_bytes(), "{n}");
    }
    stop();
    let _ = s3m_connector::cloud_folder::unregister(&root);
    let _ = std::fs::remove_dir_all(&base);
}
