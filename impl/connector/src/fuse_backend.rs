//! Backend FUSE du lecteur monté — id `protocols.acces-applicatif`
//! (Linux, feature `mount`). Réf. spec :
//! docs/04-protocols/acces-applicatif.md#lecteur-fuse.
//!
//! Traduit les appels du noyau en opérations du moteur
//! [`crate::drive::Drive`]. Le noyau désigne les fichiers par numéro : la
//! table [`Nodes`] garde le chemin de chacun, suivi lors des déplacements.
//! Un fichier supprimé ou remplacé pendant qu'il est ouvert garde son
//! contenu ([`Detached`]) jusqu'à sa fermeture.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    BackgroundSession, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, LockOwner,
    Mode, MountOption, OpenAccMode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, SecurityContext, SetAttr, TimeOrNow,
    WriteFlags,
};

use crate::drive::{Detached, Drive, DriveError, Meta};
use crate::mount_errors;

/// Signalement d'une modification : `(chemin, taille)`.
pub type WriteHook = Arc<dyn Fn(&str, u64) + Send + Sync>;

/// Durée pendant laquelle le noyau garde noms et attributs : une
/// modification faite ailleurs (autre appareil, tableau de bord) apparaît
/// au plus tard après ce délai.
const TTL: Duration = Duration::from_secs(1);
/// Numéro rendu par `readdir` pour un élément pas encore demandé (valeur
/// convenue avec le noyau : « inconnu »).
const UNKNOWN_INO: u64 = 0xFFFF_FFFF;
const BLOCK: u64 = 4096;
const NAME_MAX: usize = 255;
/// Type affiché par `mount` : `fuse.s3m`.
const SUBTYPE: &str = "s3m";

fn errno(e: DriveError) -> Errno {
    match e {
        DriveError::NotFound => Errno::ENOENT,
        // « .shared » : nom déjà pris à la racine.
        DriveError::Exists | DriveError::Reserved => Errno::EEXIST,
        DriveError::NotADirectory => Errno::ENOTDIR,
        DriveError::IsADirectory => Errno::EISDIR,
        DriveError::NotEmpty => Errno::ENOTEMPTY,
        DriveError::ReadOnly => Errno::EROFS,
        // Disque local plein (`ENOSPC`), entre autres.
        DriveError::Io(e) => Errno::from(e),
        _ => Errno::EIO,
    }
}

/// Fichier ou répertoire connu du noyau.
struct Node {
    /// `None` : supprimé ou remplacé.
    path: Option<String>,
    is_dir: bool,
    /// Références du noyau (`lookup` moins `forget`).
    lookups: u64,
    /// Ouvertures en cours.
    open: u32,
    /// Contenu gardé pour les programmes qui l'ont ouvert.
    detached: Option<(Detached, Meta, bool)>,
}

struct Nodes {
    next: u64,
    by_ino: HashMap<u64, Node>,
    by_path: HashMap<String, u64>,
}

impl Nodes {
    fn new() -> Self {
        let root = Node { path: Some("/".into()), is_dir: true, lookups: 1, open: 0, detached: None };
        Nodes { next: 2, by_ino: [(1, root)].into(), by_path: [("/".to_string(), 1)].into() }
    }

    /// Numéro de `path`, une référence de plus. Un élément d'un autre type
    /// au même endroit est un autre élément : numéro neuf.
    fn refer(&mut self, path: &str, is_dir: bool) -> u64 {
        if let Some(&i) = self.by_path.get(path) {
            if let Some(n) = self.by_ino.get_mut(&i).filter(|n| n.is_dir == is_dir) {
                n.lookups += 1;
                return i;
            }
            self.unlink(path);
        }
        let i = self.next;
        // `UNKNOWN_INO` n'est jamais attribué.
        self.next += if i + 1 == UNKNOWN_INO { 2 } else { 1 };
        self.by_path.insert(path.to_string(), i);
        self.by_ino.insert(i, Node { path: Some(path.to_string()), is_dir, lookups: 1, open: 0, detached: None });
        i
    }

    fn path(&self, ino: u64) -> Option<String> {
        self.by_ino.get(&ino)?.path.clone()
    }

    /// `path` n'existe plus : son numéro ne désigne plus de chemin.
    fn unlink(&mut self, path: &str) -> Option<u64> {
        let i = self.by_path.remove(path)?;
        if let Some(n) = self.by_ino.get_mut(&i) {
            n.path = None;
        }
        self.drop_unused(i);
        Some(i)
    }

    /// `from` et tout ce qu'il contient sont maintenant sous `to`.
    fn rename(&mut self, from: &str, to: &str) {
        let below = format!("{from}/");
        let moved: Vec<(String, u64)> = self
            .by_path
            .iter()
            .filter(|(p, _)| *p == from || p.starts_with(&below))
            .map(|(p, i)| (p.clone(), *i))
            .collect();
        for (p, _) in &moved {
            self.by_path.remove(p);
        }
        for (p, i) in moved {
            let new = format!("{to}{}", &p[from.len()..]);
            if let Some(n) = self.by_ino.get_mut(&i) {
                n.path = Some(new.clone());
            }
            self.by_path.insert(new, i);
        }
    }

    fn forget(&mut self, ino: u64, n: u64) {
        if let Some(x) = self.by_ino.get_mut(&ino) {
            x.lookups = x.lookups.saturating_sub(n);
        }
        self.drop_unused(ino);
    }

    fn close(&mut self, ino: u64) {
        if let Some(x) = self.by_ino.get_mut(&ino) {
            x.open = x.open.saturating_sub(1);
            if x.open == 0 {
                x.detached = None;
            }
        }
        self.drop_unused(ino);
    }

    fn drop_unused(&mut self, ino: u64) {
        if ino == 1 || self.by_ino.get(&ino).is_none_or(|x| x.lookups > 0 || x.open > 0) {
            return;
        }
        if let Some(p) = self.by_ino.remove(&ino).and_then(|x| x.path) {
            if self.by_path.get(&p) == Some(&ino) {
                self.by_path.remove(&p);
            }
        }
    }
}

/// Contexte FUSE : le moteur et le signalement des modifications.
pub struct DriveFs {
    pub drive: Arc<Mutex<Drive>>,
    /// Appelé avec `(chemin, taille)` à chaque modification (écriture
    /// différée).
    pub on_write: WriteHook,
    /// Nom créé, ou élément déplacé `(ancien, nouveau)` : noms que Windows
    /// ne pourra pas afficher.
    pub on_name: Arc<dyn Fn(Option<&str>, &str) + Send + Sync>,
    /// `(quota, occupé)` communiqué par le Nœud, s'il est connu.
    pub space: Arc<dyn Fn() -> Option<(u64, u64)> + Send + Sync>,
    /// Nœud injoignable : les fichiers absents de l'appareil sont refusés
    /// aussitôt (le gestionnaire de fichiers ne reste pas bloqué).
    pub offline: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// Répertoire ouvert : contenu relevé au début de sa lecture.
type Listing = Vec<(String, bool)>;

struct Fs {
    c: DriveFs,
    nodes: Mutex<Nodes>,
    dirs: Mutex<(u64, HashMap<u64, Listing>)>,
    uid: u32,
    gid: u32,
    mounted_at: SystemTime,
}

/// Nom d'un élément à créer.
fn new_name(name: &OsStr) -> Result<&str, Errno> {
    let n = name.to_str().ok_or(Errno::EILSEQ)?;
    if n.len() > NAME_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    // Séparateur de chemin pour les autres appareils.
    if n.contains('\\') {
        return Err(Errno::EINVAL);
    }
    Ok(n)
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

fn shared(path: &str) -> bool {
    path == crate::drive::SHARED_DIR || path.starts_with(&format!("{}/", crate::drive::SHARED_DIR))
}

fn executable(mode: u16) -> bool {
    mode & 0o100 != 0
}

impl Fs {
    fn new(c: DriveFs) -> Self {
        // SAFETY : appels sans argument ni échec possible.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        Fs {
            c,
            nodes: Mutex::new(Nodes::new()),
            dirs: Mutex::new((1, HashMap::new())),
            uid,
            gid,
            mounted_at: SystemTime::now(),
        }
    }

    // Ordre des verrous : `nodes` puis `drive`.
    fn nodes(&self) -> MutexGuard<'_, Nodes> {
        self.nodes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn drive(&self) -> MutexGuard<'_, Drive> {
        self.c.drive.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self, ino: INodeNo) -> Result<String, Errno> {
        self.nodes().path(ino.0).ok_or(Errno::ENOENT)
    }

    fn time(&self, s: u64) -> SystemTime {
        // Dates inconnues (racine, `.shared`) : celle du montage.
        if s == 0 {
            self.mounted_at
        } else {
            UNIX_EPOCH + Duration::from_secs(s)
        }
    }

    fn attr(&self, ino: u64, m: &Meta, exec: bool, linked: bool) -> FileAttr {
        let modified = self.time(m.modified_at);
        FileAttr {
            ino: INodeNo(ino),
            size: m.size,
            // Taille annoncée en entier : `cp` et `tar` prendraient un
            // fichier pas encore téléchargé pour un fichier à trous.
            blocks: m.size.div_ceil(512),
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: self.time(m.created_at),
            kind: if m.is_dir { FileType::Directory } else { FileType::RegularFile },
            perm: if m.is_dir || exec { 0o755 } else { 0o644 },
            nlink: u32::from(linked),
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: BLOCK as u32,
            flags: 0,
        }
    }

    fn stat(&self, path: &str) -> Result<(Meta, bool), Errno> {
        let mut d = self.drive();
        let m = d.stat(path).map_err(errno)?.ok_or(Errno::ENOENT)?;
        let exec = !m.is_dir && d.executable(path).map_err(errno)?;
        Ok((m, exec))
    }

    /// Attributs de `path`, une référence de plus.
    fn entry(&self, path: &str) -> Result<FileAttr, Errno> {
        let (m, exec) = self.stat(path)?;
        let ino = self.nodes().refer(path, m.is_dir);
        Ok(self.attr(ino, &m, exec, true))
    }

    fn attr_of(&self, ino: u64) -> Result<FileAttr, Errno> {
        let path = {
            let nodes = self.nodes();
            let n = nodes.by_ino.get(&ino).ok_or(Errno::ENOENT)?;
            if let Some((d, m, exec)) = &n.detached {
                let size = self.drive().detached_size(d).map_err(errno)?;
                return Ok(self.attr(ino, &Meta { size, ..*m }, *exec, false));
            }
            n.path.clone().ok_or(Errno::ENOENT)?
        };
        let (m, exec) = self.stat(&path)?;
        Ok(self.attr(ino, &m, exec, true))
    }

    /// Contenu illisible sans le Nœud, injoignable : refus immédiat.
    fn reachable(&self, d: &mut Drive, path: &str) -> Result<(), Errno> {
        if (self.c.offline)() && !d.is_local(path) {
            return Err(Errno::EIO);
        }
        Ok(())
    }

    fn child(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
        let dir = self.path(parent)?;
        // Un tel nom n'existe pas ici.
        let n = name.to_str().filter(|n| !n.contains('\\')).ok_or(Errno::ENOENT)?;
        // Trousseau des anciennes clés : absent pour les applications.
        Some(join(&dir, n)).filter(|p| !crate::keychain::hidden(p)).ok_or(Errno::ENOENT)
    }

    fn make(&self, parent: INodeNo, name: &OsStr, is_dir: bool, exec: bool) -> Result<FileAttr, Errno> {
        let path = join(&self.path(parent)?, new_name(name)?);
        if crate::keychain::hidden(&path) {
            return Err(Errno::EACCES);
        }
        {
            let mut d = self.drive();
            d.create(&path, is_dir).map_err(errno)?;
            if exec && !is_dir {
                d.set_attributes(&path, Some(true), None).map_err(errno)?;
            }
        }
        (self.c.on_name)(None, &path);
        (self.c.on_write)(&path, 0);
        self.entry(&path)
    }

    /// Avant la suppression ou le remplacement de `path` : contenu gardé
    /// s'il est ouvert.
    fn keep_open(&self, path: &str) -> Result<Option<(u64, (Detached, Meta, bool))>, Errno> {
        let nodes = self.nodes();
        let Some(&ino) = nodes.by_path.get(path) else { return Ok(None) };
        if nodes.by_ino.get(&ino).is_none_or(|n| n.is_dir || n.open == 0) {
            return Ok(None);
        }
        let mut d = self.drive();
        let Some(m) = d.stat(path).map_err(errno)?.filter(|m| !m.is_dir) else { return Ok(None) };
        let exec = d.executable(path).map_err(errno)?;
        Ok(Some((ino, (d.detach(path).map_err(errno)?, m, exec))))
    }

    fn gone(&self, path: &str, kept: Option<(u64, (Detached, Meta, bool))>) {
        let mut nodes = self.nodes();
        if let Some((ino, d)) = kept {
            if let Some(n) = nodes.by_ino.get_mut(&ino) {
                n.detached = Some(d);
            }
        }
        nodes.unlink(path);
    }

    fn delete(&self, parent: INodeNo, name: &OsStr, dir: bool) -> Result<(), Errno> {
        let path = self.child(parent, name)?;
        if shared(&path) {
            return Err(Errno::EROFS);
        }
        let (m, _) = self.stat(&path)?;
        match (dir, m.is_dir) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            _ => {}
        }
        let kept = self.keep_open(&path)?;
        self.drive().remove(&path).map_err(errno)?;
        self.gone(&path, kept);
        (self.c.on_write)(&path, 0);
        Ok(())
    }

    fn mv(&self, from: String, to: String, replace: bool) -> Result<(), Errno> {
        if crate::keychain::hidden(&to) {
            return Err(Errno::EACCES);
        }
        if shared(&from) || to.starts_with(&format!("{}/", crate::drive::SHARED_DIR)) {
            return Err(Errno::EROFS);
        }
        if from == to {
            return Ok(());
        }
        let (src, _) = self.stat(&from)?;
        let target = self.drive().stat(&to).map_err(errno)?;
        match target {
            Some(_) if !replace => return Err(Errno::EEXIST),
            Some(t) if t.is_dir && !src.is_dir => return Err(Errno::EISDIR),
            Some(t) if !t.is_dir && src.is_dir => return Err(Errno::ENOTDIR),
            _ => {}
        }
        let kept = if target.is_some() { self.keep_open(&to)? } else { None };
        self.drive().rename(&from, &to, replace).map_err(errno)?;
        if target.is_some() {
            self.gone(&to, kept);
        }
        self.nodes().rename(&from, &to);
        (self.c.on_name)(Some(&from), &to);
        (self.c.on_write)(&to, 0);
        Ok(())
    }

    fn set(&self, ino: u64, ch: &SetAttr) -> Result<FileAttr, Errno> {
        let exec = ch.mode.map(|m| executable(m.bits()));
        let modified = ch.mtime.map(|t| {
            let t = match t {
                TimeOrNow::SpecificTime(t) => t,
                TimeOrNow::Now => SystemTime::now(),
            };
            t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
        });
        {
            let mut nodes = self.nodes();
            if let Some((d, m, x)) = nodes.by_ino.get_mut(&ino).and_then(|n| n.detached.as_mut()) {
                if let Some(s) = ch.size {
                    self.drive().detached_set_size(d, s).map_err(errno)?;
                }
                *x = exec.unwrap_or(*x);
                m.modified_at = modified.unwrap_or(m.modified_at);
                drop(nodes);
                return self.attr_of(ino);
            }
        }
        let path = self.path(INodeNo(ino))?;
        if shared(&path) {
            return Err(Errno::EROFS);
        }
        let mut changed = false;
        {
            let mut d = self.drive();
            if let Some(s) = ch.size {
                self.reachable(&mut d, &path)?;
                d.set_size(&path, s).map_err(errno)?;
                changed = true;
            }
            if exec.is_some() || modified.is_some() {
                changed |= d.set_attributes(&path, exec, modified).map_err(errno)?;
            }
        }
        let a = self.attr_of(ino)?;
        if changed {
            (self.c.on_write)(&path, a.size);
        }
        Ok(a)
    }

    fn read_at(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let nodes = self.nodes();
        let n = nodes.by_ino.get(&ino).ok_or(Errno::ENOENT)?;
        if let Some((c, ..)) = &n.detached {
            let mut d = self.drive();
            return d.detached_read(c, offset, len).map_err(errno);
        }
        let path = n.path.clone().ok_or(Errno::ENOENT)?;
        drop(nodes);
        let mut d = self.drive();
        let size = d.stat(&path).map_err(errno)?.ok_or(Errno::ENOENT)?.size;
        if offset >= size {
            return Ok(Vec::new());
        }
        self.reachable(&mut d, &path)?;
        d.read(&path, offset, len).map_err(errno)
    }

    fn write_at(&self, ino: u64, offset: u64, data: &[u8]) -> Result<(), Errno> {
        let mut nodes = self.nodes();
        let n = nodes.by_ino.get_mut(&ino).ok_or(Errno::ENOENT)?;
        if let Some((c, m, _)) = &mut n.detached {
            self.drive().detached_write(c, offset, data).map_err(errno)?;
            m.modified_at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            return Ok(());
        }
        let path = n.path.clone().ok_or(Errno::ENOENT)?;
        drop(nodes);
        let size = {
            let mut d = self.drive();
            self.reachable(&mut d, &path)?;
            d.write(&path, offset, data).map_err(errno)?
        };
        (self.c.on_write)(&path, size);
        Ok(())
    }

    fn list(&self, ino: INodeNo) -> Result<Listing, Errno> {
        let path = self.path(ino)?;
        let mut v: Listing = vec![(".".into(), true), ("..".into(), true)];
        v.extend(crate::keychain::shown(&path, self.drive().list(&path).map_err(errno)?).into_iter().map(|(n, m)| (n, m.is_dir)));
        Ok(v)
    }

    fn opened(&self, ino: u64) {
        if let Some(n) = self.nodes().by_ino.get_mut(&ino) {
            n.open += 1;
        }
    }
}

/// Répond par `$ok`, ou par l'erreur.
macro_rules! answer {
    ($reply:ident, $r:expr, $v:ident => $ok:expr) => {
        match $r {
            Ok($v) => $ok,
            Err(e) => $reply.error(e),
        }
    };
}

impl Filesystem for Fs {
    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let r = self.child(parent, name).and_then(|p| self.entry(&p));
        answer!(reply, r, a => reply.entry(&TTL, &a, Generation(0)))
    }

    fn forget(&self, _: &Request, ino: INodeNo, nlookup: u64) {
        self.nodes().forget(ino.0, nlookup);
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        answer!(reply, self.attr_of(ino.0), a => reply.attr(&TTL, &a))
    }

    fn setattr(&self, _: &Request, ino: INodeNo, ch: SetAttr, _: Option<FileHandle>, _: bool, reply: ReplyAttr) {
        answer!(reply, self.set(ino.0, &ch), a => reply.attr(&TTL, &a))
    }

    fn mknod(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: Mode,
        _: Mode,
        _: u32,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        if kind != FileType::RegularFile {
            return reply.error(Errno::EPERM);
        }
        let r = self.make(parent, name, false, executable(mode.bits()));
        answer!(reply, r, a => reply.entry(&TTL, &a, Generation(0)))
    }

    fn mkdir(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        _: Mode,
        _: Mode,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        answer!(reply, self.make(parent, name, true, false), a => reply.entry(&TTL, &a, Generation(0)))
    }

    fn symlink(
        &self,
        _: &Request,
        _: INodeNo,
        _: &OsStr,
        _: &Path,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EPERM)
    }

    fn link(&self, _: &Request, _: INodeNo, _: INodeNo, _: &OsStr, reply: ReplyEntry) {
        reply.error(Errno::EPERM)
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        answer!(reply, self.delete(parent, name, false), _ok => reply.ok())
    }

    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        answer!(reply, self.delete(parent, name, true), _ok => reply.ok())
    }

    fn rename(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        // Échange et « whiteout » : pas d'équivalent dans l'espace.
        if !(flags - RenameFlags::RENAME_NOREPLACE).is_empty() {
            return reply.error(Errno::EINVAL);
        }
        let replace = !flags.contains(RenameFlags::RENAME_NOREPLACE);
        let r = self.child(parent, name).and_then(|from| {
            let to = join(&self.path(newparent)?, new_name(newname)?);
            self.mv(from, to, replace)
        });
        answer!(reply, r, _ok => reply.ok())
    }

    fn open(&self, _: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        let r = self.path(ino).and_then(|p| {
            if shared(&p) && flags.acc_mode() != OpenAccMode::O_RDONLY {
                return Err(Errno::EROFS);
            }
            self.stat(&p)
        });
        answer!(reply, r, _ok => {
            self.opened(ino.0);
            reply.opened(FileHandle(0), FopenFlags::empty())
        })
    }

    fn create(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        _: Mode,
        _: OpenFlags,
        _: bool,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        answer!(reply, self.make(parent, name, false, executable(mode.bits())), a => {
            self.opened(a.ino.0);
            reply.created(&TTL, &a, Generation(0), FileHandle(0), FopenFlags::empty())
        })
    }

    fn read(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        answer!(reply, self.read_at(ino.0, offset, size as usize), d => reply.data(&d))
    }

    fn write(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        answer!(reply, self.write_at(ino.0, offset, data), _ok => reply.written(data.len() as u32))
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok()
    }

    fn release(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        self.nodes().close(ino.0);
        reply.ok()
    }

    /// Copie locale durable, sans synchroniser
    /// (`protocols.ecriture-differee`).
    fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        let r = match self.nodes().path(ino.0) {
            Some(p) => self.drive().flush_local(&p).map_err(errno),
            // Supprimé : plus rien à garder.
            None => Ok(()),
        };
        answer!(reply, r, _ok => reply.ok())
    }

    fn fsyncdir(&self, _: &Request, _: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        reply.ok()
    }

    fn opendir(&self, _: &Request, ino: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        answer!(reply, self.list(ino), l => {
            let mut dirs = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
            let fh = dirs.0;
            dirs.0 += 1;
            dirs.1.insert(fh, l);
            reply.opened(FileHandle(fh), FopenFlags::empty())
        })
    }

    fn readdir(&self, _: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        let path = match self.path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let dirs = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(l) = dirs.1.get(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        let nodes = self.nodes();
        for (i, (name, is_dir)) in l.iter().enumerate().skip(offset as usize) {
            let known = match name.as_str() {
                "." => Some(ino.0),
                ".." => None,
                n => nodes.by_path.get(&join(&path, n)).copied(),
            };
            let kind = if *is_dir { FileType::Directory } else { FileType::RegularFile };
            if reply.add(INodeNo(known.unwrap_or(UNKNOWN_INO)), i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok()
    }

    fn releasedir(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, reply: ReplyEmpty) {
        self.dirs.lock().unwrap_or_else(|e| e.into_inner()).1.remove(&fh.0);
        reply.ok()
    }

    fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
        // Taille du lecteur = quota de l'Utilisateur, inconnue tant que le
        // Nœud ne l'a pas communiquée.
        let (total, used) = (self.c.space)().unwrap_or((1 << 40, 0));
        let free = total.saturating_sub(used) / BLOCK;
        reply.statfs(total / BLOCK, free, free, 0, 0, BLOCK as u32, NAME_MAX as u32, BLOCK as u32)
    }
}

/// `fusermount3` du système (paquet `fuse3`), et non une version livrée.
fn fusermount() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/bin", "/bin", "/usr/local/bin"].map(Into::into))
        .map(|d| d.join("fusermount3"))
        .find(|f| f.is_file())
}

/// Montage possible sur cet ordinateur ?
pub fn available() -> bool {
    Path::new("/dev/fuse").exists() && fusermount().is_some()
}

/// Démonte `point` ; `lazy` : même occupé, retiré tout de suite du dossier.
fn unmount_point(point: &Path, lazy: bool) -> bool {
    let Some(f) = fusermount() else { return false };
    let mut c = std::process::Command::new(f);
    c.arg("-u");
    if lazy {
        c.arg("-z");
    }
    c.arg("--").arg(point).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null());
    c.stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Montage S3m déjà en place sur `point` ? (`/proc/self/mountinfo`)
fn mounted_here(point: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") else { return false };
    let want = point.to_string_lossy();
    text.lines().any(|l| {
        let Some((left, right)) = l.split_once(" - ") else { return false };
        // Espaces et barres inverses y sont codés en octal.
        let at = left.split(' ').nth(4).unwrap_or("").replace("\\040", " ").replace("\\134", "\\");
        at == want && right.starts_with(&format!("fuse.{SUBTYPE} "))
    })
}

/// Dossier de montage prêt : créé s'il manque, vide, montage laissé par un
/// arrêt brutal démonté.
fn prepare(point: &Path) -> Result<(), String> {
    let shown = point.display().to_string();
    if !point.is_absolute() {
        return Err(mount_errors::fuse_relative(&shown));
    }
    match std::fs::metadata(point) {
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {
            if !unmount_point(point, false) && !unmount_point(point, true) {
                return Err(mount_errors::fuse_stale(&shown));
            }
        }
        Ok(m) if !m.is_dir() => return Err(mount_errors::fuse_not_a_folder(&shown)),
        _ => {}
    }
    if mounted_here(point) {
        return Err(mount_errors::fuse_taken(&shown));
    }
    let failed = |e: std::io::Error| mount_errors::fuse_failed(e.raw_os_error().unwrap_or(0), &shown);
    std::fs::create_dir_all(point).map_err(failed)?;
    if std::fs::read_dir(point).map_err(failed)?.next().is_some() {
        return Err(mount_errors::fuse_not_empty(&shown));
    }
    Ok(())
}

/// Lecteur monté ; à démonter par [`Mounted::unmount`].
pub struct Mounted {
    session: BackgroundSession,
    point: std::path::PathBuf,
}

impl Mounted {
    /// Démonte. Un dossier encore utilisé par un programme est retiré
    /// quand même ; ce programme obtient des erreurs.
    pub fn unmount(self) {
        // `umount_and_join` seul attendrait 5 s un programme encore présent.
        if !unmount_point(&self.point, false) {
            unmount_point(&self.point, true);
        }
        let _ = self.session.umount_and_join();
    }
}

/// Monte le lecteur dans le dossier `point`, pour ce compte seulement.
pub fn mount(fs: DriveFs, point: &Path) -> Result<Mounted, String> {
    if !available() {
        return Err(mount_errors::FUSE_MISSING.into());
    }
    prepare(point)?;
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        MountOption::FSName("S3m".into()),
        MountOption::Subtype(SUBTYPE.into()),
        MountOption::NoSuid,
        MountOption::NoDev,
    ];
    let session = fuser::spawn_mount(Fs::new(fs), point, &config)
        .map_err(|e| mount_errors::fuse_failed(e.raw_os_error().unwrap_or(0), &point.display().to_string()))?;
    Ok(Mounted { session, point: point.to_path_buf() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_follow_renames_and_are_dropped_once_unused() {
        let mut n = Nodes::new();
        let (d, f, g) = (n.refer("/a", true), n.refer("/a/f", false), n.refer("/ab", false));
        assert_eq!(n.refer("/a/f", false), f, "même élément, même numéro");
        n.rename("/a", "/z");
        assert_eq!((n.path(d), n.path(f)), (Some("/z".into()), Some("/z/f".into())));
        assert_eq!(n.path(g).as_deref(), Some("/ab"), "nom voisin intact");
        // Recréé avec un autre type : autre numéro.
        assert_ne!(n.refer("/ab", true), g);
        // Supprimé pendant qu'il est ouvert : connu jusqu'à la fermeture.
        n.by_ino.get_mut(&f).unwrap().open = 1;
        n.unlink("/z/f");
        n.forget(f, 2);
        assert!(n.by_ino.contains_key(&f) && n.path(f).is_none());
        n.close(f);
        assert!(!n.by_ino.contains_key(&f));
        n.forget(d, 1);
        assert!(!n.by_path.contains_key("/z"));
        n.forget(1, 99);
        assert_eq!(n.path(1).as_deref(), Some("/"), "la racine reste");
    }

    #[test]
    fn names_that_other_devices_cannot_store_are_refused() {
        assert!(new_name(OsStr::new("a:b?.txt")).is_ok());
        assert!(new_name(OsStr::new("a\\b")).is_err());
        assert!(new_name(OsStr::new(&"é".repeat(128))).is_err());
    }
}
