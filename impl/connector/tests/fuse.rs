//! Lecteur FUSE réellement monté (`protocols.acces-applicatif#lecteur-fuse`)
//! sur un Nœud simulé en mémoire. Demande `/dev/fuse` et `fusermount3` ; sans
//! eux, échec, sauf si `S3M_SANS_FUSE` est défini.
#![cfg(all(target_os = "linux", feature = "mount"))]

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;
use s3m_connector::fuse_backend::{available, mount, DriveFs, Mounted};

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    down: AtomicBool,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        if self.down.load(SeqCst) {
            return None;
        }
        self.blocks.lock().unwrap().get(h).cloned()
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.blocks.lock().unwrap().insert(*h, frame);
        Ok(())
    }
    fn commit(&self, _: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        *self.root.lock().unwrap() = *new;
        Ok(None)
    }
}

struct Received;
impl SharedTree for Received {
    fn stat(&self, rel: &str) -> Result<Option<Meta>, DriveError> {
        Ok(match rel {
            "/" => Some(Meta { is_dir: true, size: 0, created_at: 0, modified_at: 0 }),
            "/recu.txt" => Some(Meta { is_dir: false, size: 4, created_at: 5, modified_at: 5 }),
            _ => None,
        })
    }
    fn list(&self, _: &str) -> Result<Vec<(String, Meta)>, DriveError> {
        Ok(vec![("recu.txt".into(), self.stat("/recu.txt")?.unwrap())])
    }
    fn read(&self, _: &str, offset: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        Ok(b"recu".iter().skip(offset as usize).take(len).copied().collect())
    }
}

type Written = Arc<Mutex<Vec<(String, u64)>>>;

struct T {
    base: PathBuf,
    at: PathBuf,
    node: Arc<MemNode>,
    drive: Arc<Mutex<Drive>>,
    written: Written,
    mounted: Option<Mounted>,
}

impl Drop for T {
    fn drop(&mut self) {
        if let Some(m) = self.mounted.take() {
            m.unmount();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn skip() -> bool {
    if available() {
        return false;
    }
    assert!(std::env::var_os("S3M_SANS_FUSE").is_some(), "FUSE absent : /dev/fuse et fusermount3 (paquet fuse3) attendus");
    true
}

fn context(node: &Arc<MemNode>, drive: &Arc<Mutex<Drive>>, written: &Written) -> DriveFs {
    let (n, w) = (node.clone(), written.clone());
    DriveFs {
        drive: drive.clone(),
        on_write: Arc::new(move |p, s| w.lock().unwrap().push((p.to_string(), s))),
        on_name: Arc::new(|_, _| ()),
        space: Arc::new(|| Some((1 << 30, 1 << 28))),
        offline: Arc::new(move || n.down.load(SeqCst)),
    }
}

fn setup(name: &str) -> T {
    let base = std::env::temp_dir().join(format!("s3m-fuse-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let node = Arc::new(MemNode::default());
    let clock = || std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut d = Drive::open(node.clone(), [9; 32], base.join("ws"), Arc::new(clock)).unwrap();
    d.shared = Some(Arc::new(Received));
    let drive = Arc::new(Mutex::new(d));
    let written = Written::default();
    // Dossier créé au montage, avec un espace dans son nom.
    let at = base.join("mon S3m");
    let mounted = mount(context(&node, &drive, &written), &at).unwrap();
    T { base, at, node, drive, written, mounted: Some(mounted) }
}

fn code<T: std::fmt::Debug>(r: std::io::Result<T>) -> i32 {
    r.unwrap_err().raw_os_error().unwrap()
}

fn sh(dir: &Path, script: &str) -> String {
    let o = Command::new("sh").args(["-ec", script]).current_dir(dir).output().unwrap();
    assert!(o.status.success(), "{script}\n{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn files_are_written_synced_and_read_back_like_on_a_disk() {
    if skip() {
        return;
    }
    let t = setup("base");
    let big: Vec<u8> = (0..700_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    std::fs::create_dir_all(t.at.join("docs/été")).unwrap();
    let f = t.at.join("docs/été/gros.bin");
    std::fs::write(&f, &big).unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), big);
    // Écriture au milieu, ajout, troncature.
    let h = std::fs::OpenOptions::new().read(true).write(true).open(&f).unwrap();
    h.write_all_at(b"MILIEU", 300_000).unwrap();
    h.sync_all().unwrap();
    std::fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(b"FIN").unwrap();
    let mut want = big.clone();
    want[300_000..300_006].copy_from_slice(b"MILIEU");
    want.extend(b"FIN");
    assert_eq!(std::fs::read(&f).unwrap(), want);
    h.set_len(10).unwrap();
    want.truncate(10);
    assert_eq!((std::fs::metadata(&f).unwrap().len(), std::fs::read(&f).unwrap()), (10, want.clone()));
    drop(h);
    assert!(t.written.lock().unwrap().iter().any(|(p, s)| p == "/docs/été/gros.bin" && *s == 10));

    // Tout part au Nœud ; relu sans cache local.
    t.drive.lock().unwrap().sync().unwrap();
    t.drive.lock().unwrap().clear_cache();
    assert_eq!(std::fs::read(&f).unwrap(), want);
    let m = std::fs::metadata(&f).unwrap();
    // SAFETY : sans argument.
    assert_eq!(m.uid(), unsafe { libc::getuid() });
    assert_eq!((m.mode() & 0o7777, m.blocks()), (0o644, 1), "taille réelle annoncée, pas de fichier à trous");
    assert_eq!(std::fs::metadata(t.at.join("docs")).unwrap().mode() & 0o7777, 0o755);
    // Espace : quota du Nœud.
    let df = sh(&t.at, "df -B1 --output=size,avail,fstype . | tail -1");
    let df: Vec<&str> = df.split_whitespace().collect();
    assert_eq!(df, [(1u64 << 30).to_string().as_str(), ((1u64 << 30) - (1 << 28)).to_string().as_str(), "fuse.s3m"]);
}

#[test]
fn usual_tools_work_and_keep_the_exec_bit_and_dates() {
    if skip() {
        return;
    }
    let t = setup("outils");
    let src = t.base.join("src");
    std::fs::create_dir_all(src.join("sous/vide")).unwrap();
    std::fs::write(src.join("run.sh"), "#!/bin/sh\necho bonjour\n").unwrap();
    std::fs::set_permissions(src.join("run.sh"), PermissionsExt::from_mode(0o750)).unwrap();
    for i in 0..60 {
        std::fs::write(src.join(format!("sous/f{i:03}")), vec![i as u8; i * 100]).unwrap();
    }
    sh(&src, "touch -d @1000000000 run.sh sous/f001");
    sh(&t.at, "cp -a ../src copie && tar -C ../src -cf - . | (mkdir tar && tar -C tar -xf -)");
    for d in ["copie", "tar"] {
        sh(&t.at, &format!("diff -r ../src {d}"));
        let m = std::fs::metadata(t.at.join(d).join("run.sh")).unwrap();
        assert_eq!((m.mode() & 0o777, m.mtime()), (0o755, 1_000_000_000), "{d}");
    }
    assert_eq!(sh(&t.at, "./copie/run.sh"), "bonjour\n");
    sh(&t.at, "chmod -x copie/run.sh; chmod 600 copie/sous/f001; chown $(id -u):$(id -g) copie/run.sh");
    assert_eq!(std::fs::metadata(t.at.join("copie/run.sh")).unwrap().mode() & 0o777, 0o644);
    assert_eq!(std::fs::metadata(t.at.join("copie/sous/f001")).unwrap().mode() & 0o777, 0o644);
    // Après synchronisation : attributs relus chez le Nœud.
    t.drive.lock().unwrap().sync().unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(sh(&t.at, "./tar/run.sh && stat -c %Y tar/run.sh"), "bonjour\n1000000000\n");
    assert_eq!(sh(&t.at, "ls copie/sous | wc -l; find . -type f -not -path './.shared/*' | wc -l"), "61\n122\n");
    sh(&t.at, "rm -r copie tar");
    assert_eq!(sh(&t.at, "ls -A"), ".shared\n");
}

#[test]
fn renames_follow_open_files_and_refuse_what_posix_refuses() {
    if skip() {
        return;
    }
    let t = setup("deplacer");
    let p = |s: &str| t.at.join(s);
    std::fs::create_dir_all(p("a/b")).unwrap();
    std::fs::write(p("a/b/f"), "un").unwrap();
    let mut h = std::fs::OpenOptions::new().read(true).write(true).open(p("a/b/f")).unwrap();
    std::fs::rename(p("a"), p("z")).unwrap();
    // Le fichier ouvert suit son dossier.
    h.write_all(b"deux").unwrap();
    assert_eq!(std::fs::read_to_string(p("z/b/f")).unwrap(), "deux");
    assert_eq!(code(std::fs::read(p("a/b/f"))), libc::ENOENT);
    std::fs::write(p("g"), "g").unwrap();
    assert_eq!(code(std::fs::rename(p("g"), p("z"))), libc::EISDIR);
    assert_eq!(code(std::fs::rename(p("z"), p("g"))), libc::ENOTDIR);
    std::fs::create_dir(p("vide")).unwrap();
    assert_eq!(code(std::fs::rename(p("vide"), p("z"))), libc::ENOTEMPTY);
    assert_eq!(code(std::fs::remove_dir(p("z"))), libc::ENOTEMPTY);
    assert_eq!(code(std::fs::remove_file(p("z"))), libc::EISDIR);
    std::fs::rename(p("z"), p("vide")).unwrap();
    assert_eq!(std::fs::read_to_string(p("vide/b/f")).unwrap(), "deux");
    // `mv -n` (code de retour variable selon coreutils) ; noms qui ne diffèrent
    // que par la casse.
    std::fs::write(p("G"), "majuscule").unwrap();
    sh(&t.at, "mv -n g G || true");
    assert_eq!((std::fs::read_to_string(p("g")).unwrap(), std::fs::read_to_string(p("G")).unwrap()), ("g".into(), "majuscule".into()));
    // Noms et types refusés.
    assert_eq!(code(std::fs::write(p("a\\b"), "")), libc::EINVAL);
    std::fs::write(p("a:b ?"), "accepté").unwrap();
    assert_eq!(code(std::os::unix::fs::symlink("g", p("lien"))), libc::EPERM);
    assert_eq!(code(std::fs::hard_link(p("g"), p("lien"))), libc::EPERM);
    let fifo = Command::new("mkfifo").arg(p("tube")).stderr(std::process::Stdio::null()).status().unwrap();
    assert!(!fifo.success() && !p("tube").exists());
    let excl = std::fs::OpenOptions::new().write(true).create_new(true).open(p("g"));
    assert_eq!(code(excl), libc::EEXIST);
}

#[test]
fn a_deleted_or_replaced_file_stays_usable_while_open() {
    if skip() {
        return;
    }
    let t = setup("ouvert");
    let p = |s: &str| t.at.join(s);
    for f in ["supprimé", "remplacé"] {
        std::fs::write(p(f), "ancien").unwrap();
    }
    t.drive.lock().unwrap().sync().unwrap();
    let open = |f: &str| std::fs::OpenOptions::new().read(true).write(true).open(p(f)).unwrap();
    let (mut a, mut b) = (open("supprimé"), open("remplacé"));
    std::fs::remove_file(p("supprimé")).unwrap();
    std::fs::write(p("nouveau"), "nouveau").unwrap();
    std::fs::rename(p("nouveau"), p("remplacé")).unwrap();
    // Un autre fichier du même nom ne se mélange pas à l'ancien.
    std::fs::write(p("supprimé"), "autre").unwrap();
    t.drive.lock().unwrap().sync().unwrap();
    for h in [&mut a, &mut b] {
        let mut s = String::new();
        h.read_to_string(&mut s).unwrap();
        assert_eq!(s, "ancien");
        h.write_all(b"+suite").unwrap();
        h.seek(SeekFrom::Start(0)).unwrap();
        s.clear();
        h.read_to_string(&mut s).unwrap();
        assert_eq!(s, "ancien+suite");
        let m = h.metadata().unwrap();
        assert_eq!((m.len(), m.nlink()), (12, 0));
    }
    drop((a, b));
    assert_eq!(std::fs::read_to_string(p("supprimé")).unwrap(), "autre");
    assert_eq!(std::fs::read_to_string(p("remplacé")).unwrap(), "nouveau");
    assert_eq!(t.drive.lock().unwrap().pending(), 0, "contenu détaché jamais synchronisé");
}

#[test]
fn received_shares_are_read_only_and_an_unreachable_node_answers_at_once() {
    if skip() {
        return;
    }
    let t = setup("partages");
    let p = |s: &str| t.at.join(s);
    assert_eq!(std::fs::read_to_string(p(".shared/recu.txt")).unwrap(), "recu");
    let write = std::fs::OpenOptions::new().write(true).open(p(".shared/recu.txt"));
    assert_eq!(code(write), libc::EROFS);
    assert_eq!(code(std::fs::write(p(".shared/x"), "")), libc::EROFS);
    assert_eq!(code(std::fs::remove_file(p(".shared/recu.txt"))), libc::EROFS);
    assert_eq!(code(std::fs::remove_dir(p(".shared"))), libc::EROFS);
    assert_eq!(code(std::fs::set_permissions(p(".shared/recu.txt"), PermissionsExt::from_mode(0o755))), libc::EROFS);

    for f in ["la", "loin"] {
        std::fs::write(p(f), vec![7u8; 100_000]).unwrap();
    }
    {
        let mut d = t.drive.lock().unwrap();
        d.sync().unwrap();
        d.clear_cache();
    }
    assert_eq!(std::fs::read(p("la")).unwrap().len(), 100_000);
    std::fs::metadata(p("loin")).unwrap();
    t.node.down.store(true, SeqCst);
    let start = Instant::now();
    assert_eq!(code(std::fs::read(p("loin"))), libc::EIO);
    assert!(start.elapsed() < Duration::from_secs(2));
    // Sans cache du noyau : la copie de l'appareil suffit.
    let mut o = std::fs::OpenOptions::new();
    let mut la = Vec::new();
    o.read(true).custom_flags(libc::O_NOFOLLOW).open(p("la")).unwrap().read_to_end(&mut la).unwrap();
    assert_eq!(la.len(), 100_000);
    std::fs::write(p("hors ligne"), "x").unwrap();
    assert_eq!(std::fs::read_to_string(p("hors ligne")).unwrap(), "x");
}

#[test]
fn mounting_never_hides_files_and_unmounting_always_frees_the_folder() {
    if skip() {
        return;
    }
    let mut t = setup("monter");
    // Occupé par un montage en place, non vide, pas un dossier, relatif.
    let again = |at: &Path| mount(context(&t.node, &t.drive, &t.written), at).err().unwrap();
    assert!(again(&t.at).contains("déjà monté"));
    let full = t.base.join("plein");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("important"), "x").unwrap();
    assert!(again(&full).contains("n'est pas vide"));
    assert!(again(&full.join("important")).contains("n'est pas un dossier"));
    assert!(again(Path::new("S3m")).contains("n'est pas un chemin complet"));
    assert_eq!(std::fs::read_to_string(full.join("important")).unwrap(), "x");

    // Encore utilisé par un programme : démonté quand même, puis remonté.
    std::fs::write(t.at.join("f"), "contenu").unwrap();
    let busy = std::fs::File::open(t.at.join("f")).unwrap();
    let start = Instant::now();
    t.mounted.take().unwrap().unmount();
    assert!(start.elapsed() < Duration::from_secs(15), "{:?}", start.elapsed());
    assert_eq!(std::fs::read_dir(&t.at).unwrap().count(), 0, "dossier libre");
    drop(busy);
    t.mounted = Some(mount(context(&t.node, &t.drive, &t.written), &t.at).unwrap());
    assert_eq!(std::fs::read_to_string(t.at.join("f")).unwrap(), "contenu");
}

/// Connecteur tué : son montage reste, inutilisable ; le démarrage suivant
/// le retire. Rejoué dans un autre processus (ce même programme de test).
#[test]
fn a_mount_left_by_a_crash_is_replaced() {
    if skip() {
        return;
    }
    if let Some(at) = std::env::var_os("S3M_ESSAI_TUE") {
        let base = PathBuf::from(std::env::var_os("S3M_ESSAI_BASE").unwrap());
        let node = Arc::new(MemNode::default());
        let d = Drive::open(node.clone(), [9; 32], base.join("ws-tue"), Arc::new(|| 1000)).unwrap();
        let _m = mount(context(&node, &Arc::new(Mutex::new(d)), &Written::default()), Path::new(&at)).unwrap();
        std::fs::write(base.join("pret"), "").unwrap();
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let mut t = setup("tue");
    t.mounted.take().unwrap().unmount();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_mount_left_by_a_crash_is_replaced"])
        .env("S3M_ESSAI_TUE", &t.at)
        .env("S3M_ESSAI_BASE", &t.base)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if t.base.join("pret").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(code(std::fs::metadata(&t.at)), libc::ENOTCONN, "montage laissé en place");
    t.mounted = Some(mount(context(&t.node, &t.drive, &t.written), &t.at).unwrap());
    std::fs::write(t.at.join("f"), "x").unwrap();
    assert_eq!(std::fs::read_to_string(t.at.join("f")).unwrap(), "x");
}
