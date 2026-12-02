//! Cache local des blocs bruts (`deploiement.packaging#cache-local`) : rien
//! de lisible sur le disque, lecture par plage, taille bornée, blocs gardés
//! et de répertoire protégés, chemin modifiable, ancien cache effacé.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use s3m_connector::block_cache::{BlockCache, Kind};
use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;
use s3m_core::symmetric_suite::hash_sha256;

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    gets: AtomicUsize,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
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

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-bcache-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn own_files(d: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    std::fs::read_dir(d)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().len() == 64)
        .map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap()))
        .collect()
}

fn block(n: u8, len: usize) -> (BlockHash, Vec<u8>) {
    let b = vec![n; len];
    (hash_sha256(&b), b)
}

#[test]
fn reads_keep_only_raw_encrypted_blocks_and_decrypt_just_the_range() {
    let node = Arc::new(MemNode::default());
    let ws = dir("range");
    let mut d = Drive::open(node.clone(), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    let per = s3m_protocol::layout::FILE_BLOCK_DATA_BYTES;
    let data: Vec<u8> = b"SECRET-MARQUEUR-".iter().copied().cycle().take(3 * per + 1000).collect();
    d.create("/f.bin", false).unwrap();
    d.write("/f.bin", 0, &data).unwrap();
    d.sync().unwrap();
    assert!(!d.is_local("/f.bin"), "envoyé : rien en cache tant qu'il n'est pas lu");

    let off = per as u64 + 10;
    assert_eq!(d.read("/f.bin", off, 100).unwrap(), &data[off as usize..off as usize + 100]);
    // Lu à cheval sur deux blocs, puis la fin : plus rien demandé au Nœud.
    let before = node.gets.load(Ordering::SeqCst);
    let off2 = 2 * per as u64 - 5;
    assert_eq!(d.read("/f.bin", off2, 10).unwrap(), &data[off2 as usize..off2 as usize + 10]);
    assert_eq!(d.read("/f.bin", 3 * per as u64 + 990, 100).unwrap(), &data[3 * per + 990..]);
    assert_eq!(node.gets.load(Ordering::SeqCst), before, "blocs relus dans le cache");
    assert!(d.is_local("/f.bin"));

    // Sur le disque : des blocs nommés par leur hash, chiffrés.
    let files = own_files(&ws.join("cache"));
    assert!(files.len() >= 4);
    for (name, b) in &files {
        assert_eq!(*name, hex::encode(hash_sha256(b)));
        assert!(!b.windows(16).any(|w| w == b"SECRET-MARQUEUR-"), "rien de lisible");
    }

    // « Libérer l'espace » : blocs du fichier retirés, relus au Nœud ensuite.
    assert!(d.free_local("/f.bin") > 0);
    assert!(!d.is_local("/f.bin"));
    assert_eq!(d.read("/f.bin", 0, 16).unwrap(), b"SECRET-MARQUEUR-");
    assert!(node.gets.load(Ordering::SeqCst) > before);
}

#[test]
fn the_cache_is_bounded_and_never_evicts_kept_or_directory_blocks() {
    let p = dir("bound");
    // 450 o : quatre blocs de 100 o tiennent ; au-delà, retour à 405 o.
    let c = BlockCache::open(&p, 450).unwrap();
    let b: Vec<(BlockHash, Vec<u8>)> = (1..=6).map(|n| block(n, 100)).collect();
    c.put(&b[0].0, &b[0].1, Kind::Dir);
    c.put(&b[1].0, &b[1].1, Kind::Content);
    c.set_pinned(HashSet::from([b[1].0]));
    c.put(&b[2].0, &b[2].1, Kind::Content);
    c.put(&b[3].0, &b[3].1, Kind::Content);
    assert!(c.get(&b[2].0).is_some(), "lu récemment");
    c.put(&b[4].0, &b[4].1, Kind::Content);
    let s = c.stats();
    assert!(s.total_bytes <= 450, "{s:?}");
    assert!(c.contains(&b[0].0) && c.contains(&b[1].0), "répertoire et bloc gardé restent");
    assert!(c.contains(&b[2].0) && c.contains(&b[4].0));
    assert!(!c.contains(&b[3].0), "le moins récemment lu part d'abord");
    // Taille réduite : appliquée aussitôt ; blocs protégés au-delà signalés.
    c.set_max(150);
    let s = c.stats();
    assert!(c.contains(&b[0].0) && c.contains(&b[1].0));
    assert_eq!(s.protected_bytes, 200);
    assert!(s.over());
    // Vider : blocs de contenu non gardés retirés.
    c.set_max(1000);
    c.put(&b[5].0, &b[5].1, Kind::Content);
    let n = c.stats().blocks as u64;
    assert_eq!(c.clear(), 100 * (n - 2));
    assert_eq!(c.stats().blocks, 2);
    // Blocs de répertoire hors de l'arborescence courante élagués.
    assert_eq!(c.prune_dirs(&HashSet::new()), 100);
    assert!(!c.contains(&b[0].0) && c.contains(&b[1].0));
    // Index gardé : rouvert, le même contenu.
    drop(c);
    let c = BlockCache::open(&p, 1000).unwrap();
    assert!(c.contains(&b[1].0));
    // Fichier abîmé : retiré à la lecture.
    std::fs::write(p.join(hex::encode(b[1].0)), b"abime").unwrap();
    assert!(c.get(&b[1].0).is_none() && !c.contains(&b[1].0));
}

#[test]
fn a_new_cache_path_takes_the_protected_blocks_and_leaves_other_files_alone() {
    let from = dir("move-from");
    let to = dir("move-to");
    let c = BlockCache::open(&from, 10_000).unwrap();
    std::fs::write(from.join("notes.txt"), b"a moi").unwrap();
    let (d0, k1, x2) = (block(1, 50), block(2, 50), block(3, 50));
    c.put(&d0.0, &d0.1, Kind::Dir);
    c.put(&k1.0, &k1.1, Kind::Content);
    c.put(&x2.0, &x2.1, Kind::Content);
    c.set_pinned(HashSet::from([k1.0]));
    c.relocate(&to).unwrap();
    assert_eq!(c.stats().dir, to);
    assert!(c.contains(&d0.0) && c.contains(&k1.0) && !c.contains(&x2.0));
    assert_eq!(own_files(&to).len(), 2);
    assert!(own_files(&from).is_empty(), "rien de S3m ne reste à l'ancien emplacement");
    assert!(from.join("notes.txt").exists(), "fichier étranger jamais touché");
    assert_eq!(c.get(&k1.0).unwrap(), k1.1);
}

#[test]
fn the_old_decrypted_cache_is_wiped_and_directory_blocks_are_taken_over() {
    let node = Arc::new(MemNode::default());
    let ws = dir("legacy");
    std::fs::create_dir_all(ws.join("cache")).unwrap();
    std::fs::create_dir_all(ws.join("dirs")).unwrap();
    // Ancien format : fichier déchiffré nommé par le hash de son premier bloc.
    std::fs::write(ws.join("cache").join("ab".repeat(32)), b"contenu en clair").unwrap();
    std::fs::write(ws.join("cache").join("autre.txt"), b"pas a S3m").unwrap();
    let (h, b) = block(7, 64);
    std::fs::write(ws.join("dirs").join(hex::encode(h)), &b).unwrap();
    let d = Drive::open(node, [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    assert!(!ws.join("cache").join("ab".repeat(32)).exists(), "clair effacé");
    assert!(ws.join("cache").join("autre.txt").exists());
    assert!(!ws.join("dirs").exists());
    assert!(d.block_cache().contains(&h), "bloc de répertoire repris");
    // Rouvert : le cache au nouveau format n'est plus effacé.
    drop(d);
    let d = Drive::open(Arc::new(MemNode::default()), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    assert!(d.block_cache().contains(&h));
}
