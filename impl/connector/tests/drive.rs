//! Moteur du lecteur monté (`protocols.acces-applicatif`,
//! `protocols.ecriture-differee`) sur un Nœud simulé en mémoire.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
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

fn workspace(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-drive-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn drive(node: &Arc<MemNode>, ws: &std::path::Path) -> Drive {
    Drive::open(node.clone(), [9; 32], ws.to_path_buf(), Arc::new(|| 1000)).unwrap()
}

fn names(d: &mut Drive, p: &str) -> Vec<String> {
    d.list(p).unwrap().into_iter().map(|(n, _)| n).collect()
}

#[test]
fn files_and_directories_survive_sync_and_are_read_back_from_the_node() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("basic");
    let mut d = drive(&node, &ws);
    assert!(names(&mut d, "/").is_empty());
    d.create("/docs", true).unwrap();
    d.create("/docs/a.txt", false).unwrap();
    d.write("/docs/a.txt", 0, b"bonjour").unwrap();
    d.write("/docs/a.txt", 3, b"SOIR").unwrap();
    assert_eq!(d.read("/docs/a.txt", 0, 100).unwrap(), b"bonSOIR");
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    d.create("/big.bin", false).unwrap();
    d.write("/big.bin", 0, &big).unwrap();
    assert_eq!(d.sync().unwrap(), 3);
    assert_eq!(d.pending(), 0);
    assert_eq!(*node.root.lock().unwrap(), d.root_hash());

    // Relecture par un lecteur rouvert, cache local vidé : tout vient du Nœud.
    drop(d);
    std::fs::remove_dir_all(ws.join("cache")).unwrap();
    let mut d = drive(&node, &ws);
    assert_eq!(names(&mut d, "/"), vec!["big.bin", "docs"]);
    assert_eq!(d.read("/docs/a.txt", 0, 100).unwrap(), b"bonSOIR");
    assert_eq!(
        d.read("/big.bin", 65_000, 1000).unwrap(),
        big[65_000..66_000]
    );
    let m = d.stat("/big.bin").unwrap().unwrap();
    assert_eq!((m.is_dir, m.size), (false, 200_000));
    assert!(d.stat("/docs").unwrap().unwrap().is_dir);
}

#[test]
fn rename_delete_and_nested_edits_are_copy_on_write() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("cow");
    let mut d = drive(&node, &ws);
    d.create("/a", true).unwrap();
    d.create("/a/b", true).unwrap();
    d.create("/a/b/f", false).unwrap();
    d.write("/a/b/f", 0, b"v1").unwrap();
    d.create("/x", false).unwrap();
    d.sync().unwrap();

    // Déplacement d'un répertoire distant non vide, puis modification dedans.
    // Destination sous un dossier inexistant ou un fichier : refus, rien ne bouge.
    assert!(matches!(d.rename("/x", "/nulle/part/x", false), Err(DriveError::NotFound)));
    assert!(matches!(d.rename("/a", "/x/a", false), Err(DriveError::NotADirectory)));
    assert!(d.stat("/x").unwrap().is_some() && d.stat("/a").unwrap().is_some());
    d.rename("/a", "/z", false).unwrap();
    assert!(d.stat("/a").unwrap().is_none());
    assert_eq!(d.read("/z/b/f", 0, 10).unwrap(), b"v1");
    d.write("/z/b/f", 2, b"+").unwrap();
    assert!(matches!(d.remove("/z/b"), Err(DriveError::NotEmpty)));
    d.remove("/x").unwrap();
    assert!(matches!(d.create("/z", true), Err(DriveError::Exists)));
    d.sync().unwrap();

    std::fs::remove_dir_all(ws.join("cache")).unwrap();
    let mut d = drive(&node, &ws);
    assert_eq!(names(&mut d, "/"), vec!["z"]);
    assert_eq!(d.read("/z/b/f", 0, 10).unwrap(), b"v1+");
    d.set_size("/z/b/f", 1).unwrap();
    d.rename("/z/b/f", "/z/g", false).unwrap();
    assert_eq!(names(&mut d, "/z"), vec!["b", "g"]);
    d.sync().unwrap();
    assert_eq!(d.read("/z/g", 0, 10).unwrap(), b"v");
    assert!(names(&mut d, "/z/b").is_empty());
}

#[test]
fn concurrent_root_change_is_a_conflict_and_keeps_local_changes() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("conflict");
    let mut d = drive(&node, &ws);
    d.create("/f", false).unwrap();
    d.write("/f", 0, b"0123456789").unwrap();
    assert_eq!(d.pending_bytes(), 10, "taille des modifications en attente");
    *node.root.lock().unwrap() = [0xEE; 32];
    assert!(matches!(d.sync(), Err(DriveError::Conflict)));
    assert_eq!(d.conflict, Some([0xEE; 32]));
    assert_eq!(d.pending(), 1);
    // Journal persistant : les modifications survivent à un redémarrage.
    drop(d);
    let mut d = drive(&node, &ws);
    assert_eq!(d.pending(), 1);
    assert_eq!(names(&mut d, "/"), vec!["f"]);
}

/// Nœud simulé qu'on peut rendre injoignable.
#[derive(Default)]
struct FlakyNode {
    inner: MemNode,
    offline: std::sync::atomic::AtomicBool,
}

impl FlakyNode {
    fn down(&self) -> bool {
        self.offline.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn set_down(&self, v: bool) {
        self.offline.store(v, std::sync::atomic::Ordering::SeqCst);
    }
}

impl BlockIo for FlakyNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        if self.down() {
            return None;
        }
        self.inner.get(h)
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        if self.down() {
            return Err("injoignable".into());
        }
        self.inner.put(h, frame)
    }
    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        if self.down() {
            return Err("injoignable".into());
        }
        self.inner.commit(base, new)
    }
}

/// `protocols.espace-secours` : arborescence construite hors ligne
/// (répertoires relus dans le cache local), validée telle quelle au retour
/// du Nœud ; un autre lecteur adopte la racine réconciliée.
#[test]
fn emergency_tree_is_built_offline_and_committed_unchanged_on_return() {
    let node = Arc::new(FlakyNode::default());
    let ws = workspace("emergency");
    let mut d = Drive::open(node.clone(), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    d.create("/docs", true).unwrap();
    d.create("/docs/a.txt", false).unwrap();
    d.write("/docs/a.txt", 0, b"avant").unwrap();
    d.sync().unwrap();
    let base = d.root_hash();
    // Parcours en ligne : les blocs de répertoire sont gardés en cache.
    assert_eq!(names(&mut d, "/docs"), vec!["a.txt"]);

    node.set_down(true);
    assert!(d.emergency_build().unwrap().is_none(), "rien en attente");
    d.create("/docs/b.txt", false).unwrap();
    d.write("/docs/b.txt", 0, b"pendant la panne").unwrap();
    assert!(d.sync().is_err());
    let b = d
        .emergency_build()
        .unwrap()
        .expect("arborescence construite hors ligne");
    assert_eq!(b.base, base);
    assert!(!b.blocks.is_empty());
    assert!(!d.emergency_current());
    d.emergency_confirm(&b).unwrap();
    assert!(d.emergency_current());
    assert!(d.emergency_build().unwrap().is_none(), "déjà déposé");

    // Retour du Nœud : la racine déposée est validée telle quelle.
    node.set_down(false);
    assert_eq!(d.sync().unwrap(), 1);
    assert_eq!(d.root_hash(), b.root.fs_root_hash);
    assert_eq!(*node.inner.root.lock().unwrap(), b.root.fs_root_hash);
    assert!(!d.emergency_current());

    // Autre lecteur, resté sur l'ancienne racine : adopte la racine réconciliée.
    let ws2 = workspace("emergency-other");
    let mut other = Drive::open(node.clone(), [9; 32], ws2, Arc::new(|| 1000)).unwrap();
    other
        .adopt_root(s3m_connector::access::Root {
            fs_root_hash: base,
            encryption_salt: [0; 16],
            key_version: 1,
        })
        .unwrap();
    assert!(
        !other.advance_root(&[7; 32], b.root.clone()).unwrap(),
        "autre base"
    );
    assert!(other.advance_root(&base, b.root.clone()).unwrap());
    assert_eq!(names(&mut other, "/docs"), vec!["a.txt", "b.txt"]);
    assert_eq!(
        other.read("/docs/b.txt", 0, 100).unwrap(),
        b"pendant la panne"
    );
}

/// Une modification après le dépôt l'invalide : la synchronisation
/// reconstruit normalement ; une racine déjà validée ailleurs n'est pas un
/// conflit.
#[test]
fn a_later_change_supersedes_the_emergency_tree() {
    let node = Arc::new(FlakyNode::default());
    let ws = workspace("emergency-later");
    let mut d = Drive::open(node.clone(), [9; 32], ws, Arc::new(|| 1000)).unwrap();
    d.create("/a.txt", false).unwrap();
    d.sync().unwrap();
    let _ = names(&mut d, "/");
    d.read("/a.txt", 0, 1).unwrap(); // contenu en cache local
    node.set_down(true);
    d.write("/a.txt", 0, b"1").unwrap();
    let b = d.emergency_build().unwrap().unwrap();
    d.emergency_confirm(&b).unwrap();
    d.write("/a.txt", 0, b"2").unwrap();
    assert!(!d.emergency_current());
    node.set_down(false);
    d.sync().unwrap();
    assert_ne!(d.root_hash(), b.root.fs_root_hash);
    assert_eq!(d.read("/a.txt", 0, 10).unwrap(), b"2");
}

/// Modifié pendant l'envoi du dépôt : le dépôt ne couvre pas cette
/// modification, elle n'est ni validée ni perdue au retour du Nœud.
#[test]
fn a_change_made_during_the_emergency_deposit_is_not_lost() {
    let node = Arc::new(FlakyNode::default());
    let mut d = Drive::open(node.clone(), [9; 32], workspace("emergency-during"), Arc::new(|| 1000)).unwrap();
    d.create("/a.txt", false).unwrap();
    d.sync().unwrap();
    node.set_down(true);
    d.write("/a.txt", 0, b"1").unwrap();
    let b = d.emergency_build().unwrap().unwrap();
    d.write("/a.txt", 0, b"2").unwrap();
    d.emergency_confirm(&b).unwrap();
    assert!(!d.emergency_current(), "dépôt antérieur à la modification");
    assert_eq!(d.seal_deposited("/a.txt"), None, "contenu pas déposé : gardé");
    assert!(d.emergency_build().unwrap().is_some(), "dépôt suivant");
    node.set_down(false);
    d.sync().unwrap();
    assert_eq!(d.read("/a.txt", 0, 10).unwrap(), b"2");
}

/// `protocols.espace-secours#liberation` : fichier en attente, déposé chez
/// les Nœuds de secours, puis libéré. Plus rien de lisible sur l'appareil ;
/// il s'ouvre sans réseau, suit les modifications des autres fichiers, les
/// redémarrages et les dépôts suivants, et arrive entier chez le Nœud.
#[test]
fn a_deposited_file_is_freed_and_only_its_encrypted_blocks_stay() {
    let node = Arc::new(FlakyNode::default());
    let ws = workspace("emergency-sealed");
    let open = || Drive::open(node.clone(), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    let clear = |needle: &[u8]| {
        std::fs::read_dir(ws.join("files"))
            .unwrap()
            .flatten()
            .any(|f| std::fs::read(f.path()).unwrap().windows(needle.len()).any(|w| w == needle))
    };
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let mut d = open();
    d.create("/docs", true).unwrap();
    d.sync().unwrap();
    node.set_down(true);
    d.create("/docs/a.bin", false).unwrap();
    d.write("/docs/a.bin", 0, &big).unwrap();
    d.create("/b.txt", false).unwrap();
    d.write("/b.txt", 0, b"autre").unwrap();
    assert_eq!(d.seal_deposited("/docs/a.bin"), None, "pas déposé : reste lisible");
    let b = d.emergency_build().unwrap().unwrap();
    d.emergency_confirm(&b).unwrap();
    let before = d.stat("/docs/a.bin").unwrap();
    assert_eq!(d.seal_deposited("/docs/a.bin"), Some(200_000));
    assert_eq!(d.seal_deposited("/docs/a.bin"), Some(0), "déjà fait");
    assert!(!clear(&big[..64]), "plus de copie en clair");
    assert!(d.emergency_current(), "le dépôt reste valable");
    assert_eq!((d.pending(), d.pending_readable()), (2, 1));
    assert_eq!(d.stat("/docs/a.bin").unwrap(), before);
    assert!(d.is_local("/docs/a.bin"));
    // Nœud éteint, S3m redémarré : toujours lisible.
    drop(d);
    let mut d = open();
    assert_eq!(d.read("/docs/a.bin", 65_000, 1000).unwrap(), big[65_000..66_000]);
    // Autre fichier modifié puis nouveau dépôt : les blocs du fichier
    // libéré y sont repris et restent ici.
    d.write("/b.txt", 0, b"AUTRE").unwrap();
    assert!(!d.emergency_current());
    let b2 = d.emergency_build().unwrap().unwrap();
    d.emergency_confirm(&b2).unwrap();
    d.free_local("/docs/a.bin");
    assert_eq!(d.read("/docs/a.bin", 0, big.len()).unwrap(), big);
    // Déplacé, puis envoyé par une synchronisation normale (dépôt périmé).
    d.rename("/docs/a.bin", "/a2.bin", false).unwrap();
    d.free_local("/a2.bin");
    assert!(!d.emergency_current());
    node.set_down(false);
    d.sync().unwrap();
    assert_eq!((d.pending(), d.emergency_current()), (0, false));
    assert!(!ws.join("emergency").exists(), "zone d'urgence vidée après l'envoi");
    // Lu par un autre appareil : tous les blocs sont chez le Nœud.
    let mut other = Drive::open(node.clone(), [9; 32], workspace("emergency-sealed-2"), Arc::new(|| 1000)).unwrap();
    other.adopt_root(d.root()).unwrap();
    assert_eq!(other.read("/a2.bin", 0, big.len()).unwrap(), big);
    assert_eq!(other.read("/b.txt", 0, 10).unwrap(), b"AUTRE");
}

/// Un fichier libéré puis modifié redevient une copie de travail ; bloc
/// abîmé dans la zone d'urgence : jamais de libération.
#[test]
fn a_freed_file_can_be_edited_and_a_damaged_deposit_frees_nothing() {
    let node = Arc::new(FlakyNode::default());
    let ws = workspace("emergency-edit");
    let mut d = Drive::open(node.clone(), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    node.set_down(true);
    d.create("/a.txt", false).unwrap();
    d.write("/a.txt", 0, b"bonjour").unwrap();
    let b = d.emergency_build().unwrap().unwrap();
    d.emergency_confirm(&b).unwrap();
    d.seal_deposited("/a.txt").unwrap();
    d.write("/a.txt", 3, b"SOIR").unwrap();
    assert_eq!(d.read("/a.txt", 0, 100).unwrap(), b"bonSOIR");
    assert_eq!(d.pending_readable(), 1);
    let b = d.emergency_build().unwrap().unwrap();
    d.emergency_confirm(&b).unwrap();
    for f in std::fs::read_dir(ws.join("emergency")).unwrap().flatten() {
        std::fs::write(f.path(), b"x").unwrap();
    }
    assert_eq!(d.seal_deposited("/a.txt"), None);
    assert_eq!(d.read("/a.txt", 0, 100).unwrap(), b"bonSOIR");
}

/// Dossier supprimé d'un bloc, contenu compris.
#[test]
fn a_whole_folder_is_removed_at_once_and_counts_as_a_new_revision() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("tree");
    let mut d = drive(&node, &ws);
    for p in ["/f", "/f/g"] {
        d.create(p, true).unwrap();
    }
    for p in ["/f/a", "/f/g/b", "/c"] {
        d.create(p, false).unwrap();
    }
    d.sync().unwrap();
    d.create("/f/g/neuf", false).unwrap();
    assert!(matches!(d.remove("/f"), Err(DriveError::NotEmpty)));
    let before = d.revision();
    d.remove_tree("/f").unwrap();
    // Sinon une suppression faite pendant un dépôt de secours serait perdue.
    assert!(d.revision() > before);
    assert_eq!(d.pending(), 1);
    assert_eq!(names(&mut d, "/"), vec!["c"]);
    d.sync().unwrap();
    let mut d = drive(&node, &ws);
    assert_eq!(names(&mut d, "/"), vec!["c"]);
}

/// `protocols.historique-versions#decision` : modifications, suppressions
/// et déplacements annulés ; ce qui est nouveau reste, même rangé dans un
/// dossier renommé entre-temps.
#[test]
fn pending_changes_are_reverted_and_new_files_are_kept() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("revert");
    let mut d = drive(&node, &ws);
    for p in ["/f", "/g"] {
        d.create(p, true).unwrap();
    }
    for p in ["/f/a", "/f/b", "/g/c"] {
        d.create(p, false).unwrap();
        d.write(p, 0, p.as_bytes()).unwrap();
    }
    d.sync().unwrap();
    let root = d.root_hash();
    d.write("/f/a", 0, b"XX").unwrap();
    d.remove("/f/b").unwrap();
    d.rename("/g", "/h", false).unwrap();
    d.create("/h/neuf", false).unwrap();
    d.write("/h/neuf", 0, b"neuf").unwrap();
    d.create("/seul", false).unwrap();
    assert_eq!(d.revert_existing().unwrap(), 3);
    assert_eq!(names(&mut d, "/"), vec!["f", "g", "h", "seul"]);
    assert_eq!(names(&mut d, "/f"), vec!["a", "b"]);
    assert_eq!(names(&mut d, "/g"), vec!["c"]);
    assert_eq!(names(&mut d, "/h"), vec!["neuf"]);
    assert_eq!(d.read("/f/a", 0, 10).unwrap(), b"/f/a");
    assert_eq!(d.read("/h/neuf", 0, 10).unwrap(), b"neuf");
    d.sync().unwrap();
    assert_ne!(d.root_hash(), root);
    let mut d = drive(&node, &ws);
    assert_eq!(names(&mut d, "/h"), vec!["neuf"]);
    assert_eq!(d.read("/f/b", 0, 10).unwrap(), b"/f/b");
}

/// Appareil au repos (`protocols.write-queue#appareil-au-repos`) : adopte
/// la racine écrite par un autre appareil, jamais par-dessus des
/// modifications en attente ni si sa racine a changé entre-temps.
#[test]
fn idle_device_follows_the_root_written_by_another_device() {
    let node = Arc::new(MemNode::default());
    let open = |ws: &str| Drive::open(node.clone(), [9; 32], workspace(ws), Arc::new(|| 1_000)).unwrap();
    let mut a = open("follow-a");
    a.create("/un.txt", false).unwrap();
    a.write("/un.txt", 0, b"1").unwrap();
    a.sync().unwrap();
    let mut b = open("follow-b");
    assert!(b.adopt_root(a.root()).unwrap());
    let base = b.root_hash();
    a.create("/deux.txt", false).unwrap();
    a.write("/deux.txt", 0, b"2").unwrap();
    a.sync().unwrap();
    // Racine locale changée entre la lecture et l'adoption : refusé.
    assert!(!b.follow_root([7; 32], a.root()).unwrap());
    // Déjà à jour : rien à faire.
    assert!(!b.follow_root(base, b.root()).unwrap());
    assert!(b.follow_root(base, a.root()).unwrap());
    assert_eq!(b.root_hash(), a.root_hash());
    assert_eq!(b.read("/deux.txt", 0, 10).unwrap(), b"2");
    // Modification en attente : la synchronisation résoudra le conflit.
    let base = b.root_hash();
    a.write("/un.txt", 0, b"3").unwrap();
    a.sync().unwrap();
    b.create("/local.txt", false).unwrap();
    assert!(!b.follow_root(base, a.root()).unwrap());
    assert_eq!(b.root_hash(), base);
}

/// Résolution d'un conflit (`protocols.write-queue#resolution-de-conflit`) :
/// la racine d'un autre appareil devient la base, les modifications locales
/// sont rejouées ; modifié des deux côtés, le plus récent gagne et l'autre
/// est gardé à côté.
#[test]
fn conflict_is_resolved_by_replaying_local_changes_on_the_new_root() {
    let node = Arc::new(MemNode::default());
    let open = |ws: &str, t: u64| {
        Drive::open(node.clone(), [9; 32], workspace(ws), Arc::new(move || t)).unwrap()
    };
    // Appareil A : état de départ partagé.
    let mut a = open("rebase-a", 1_000);
    for (p, c) in [
        ("/commun.txt", "départ"),
        ("/a.txt", "a"),
        ("/supprime.txt", "x"),
    ] {
        a.create(p, false).unwrap();
        a.write(p, 0, c.as_bytes()).unwrap();
    }
    a.sync().unwrap();
    // Appareil B, à jour, modifie plus tard (3 000) qu'A (2 000).
    let mut b = open("rebase-b", 3_000);
    assert!(b.adopt_root(a.root()).unwrap());
    b.set_size("/commun.txt", 0).unwrap();
    b.write("/commun.txt", 0, b"version B").unwrap();
    b.create("/b.txt", false).unwrap();
    b.write("/b.txt", 0, b"b").unwrap();
    b.remove("/supprime.txt").unwrap();
    // A écrit d'abord.
    let mut a2 = open("rebase-a2", 2_000);
    assert!(a2.adopt_root(a.root()).unwrap());
    a2.set_size("/commun.txt", 0).unwrap();
    a2.write("/commun.txt", 0, b"version A").unwrap();
    a2.create("/a2.txt", false).unwrap();
    a2.sync().unwrap();
    assert!(matches!(b.sync(), Err(DriveError::Conflict)));
    // 2026-11-23 13:10:43 UTC.
    let copies = b.rebase(a2.root(), 1_795_439_443).unwrap();
    assert_eq!(
        copies,
        vec!["/commun (conflit 2026-11-23 13h10).txt".to_string()]
    );
    b.sync().unwrap();
    // Un troisième appareil voit la fusion.
    let mut c = open("rebase-c", 4_000);
    assert!(c.adopt_root(b.root()).unwrap());
    let mut n = names(&mut c, "/");
    n.sort();
    assert_eq!(
        n,
        vec![
            "a.txt",
            "a2.txt",
            "b.txt",
            "commun (conflit 2026-11-23 13h10).txt",
            "commun.txt"
        ]
    );
    assert_eq!(
        c.read("/commun.txt", 0, 100).unwrap(),
        b"version B",
        "le plus récent gagne"
    );
    assert_eq!(
        c.read("/commun (conflit 2026-11-23 13h10).txt", 0, 100)
            .unwrap(),
        b"version A",
        "l'autre est gardé à côté"
    );

    // Nouvel espace local vide (changement de Nœud) avec un fichier : rejoué
    // sur la racine existante, sans copie.
    let mut fresh = open("rebase-fresh", 5_000);
    fresh.create("/logo.png", false).unwrap();
    fresh.write("/logo.png", 0, b"png").unwrap();
    assert!(matches!(fresh.sync(), Err(DriveError::Conflict)));
    assert!(fresh.rebase(b.root(), 5_000).unwrap().is_empty());
    fresh.sync().unwrap();
    assert!(names(&mut fresh, "/").contains(&"logo.png".to_string()));
    assert!(names(&mut fresh, "/").contains(&"b.txt".to_string()));
}

/// Libération des anciens blocs (`protocols.echange-blocs` § Libération) :
/// tout ce qui est annoncé libérable peut disparaître du Nœud sans que la
/// version courante cesse d'être lisible ; un élément déplacé garde ses
/// blocs.
#[test]
fn released_blocks_are_never_needed_by_the_new_root() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("release");
    let mut d = drive(&node, &ws);
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    for (p, c) in [
        ("/garde.txt", b"garde".to_vec()),
        ("/modifie.txt", big.clone()),
        ("/supprime.txt", b"x".to_vec()),
        ("/deplace.txt", big.clone()),
    ] {
        d.create(p, false).unwrap();
        d.write(p, 0, &c).unwrap();
    }
    d.create("/dossier", true).unwrap();
    d.create("/dossier/a.txt", false).unwrap();
    d.write("/dossier/a.txt", 0, b"a").unwrap();
    d.sync().unwrap();
    assert!(
        d.pending_release(usize::MAX).is_empty(),
        "première version : rien à libérer"
    );
    let blocks_v1 = node.blocks.lock().unwrap().len();

    // Seconde version : modifié, supprimé, déplacé, dossier supprimé.
    d.write("/modifie.txt", 0, b"NOUVEAU").unwrap();
    d.remove("/supprime.txt").unwrap();
    d.rename("/deplace.txt", "/ailleurs.txt", false).unwrap();
    d.remove("/dossier/a.txt").unwrap();
    d.remove("/dossier").unwrap();
    d.sync().unwrap();
    let released = d.pending_release(usize::MAX);
    assert!(!released.is_empty());
    assert!(released.len() < blocks_v1);

    // Le Nœud efface tout ce qui est libéré : la version courante reste
    // entière pour un autre appareil.
    {
        let mut b = node.blocks.lock().unwrap();
        for h in &released {
            b.remove(h);
        }
    }
    let mut other = drive(&node, &workspace("release-lecteur"));
    assert!(other.adopt_root(d.root()).unwrap());
    let mut n = names(&mut other, "/");
    n.sort();
    assert_eq!(n, vec!["ailleurs.txt", "garde.txt", "modifie.txt"]);
    assert_eq!(other.read("/garde.txt", 0, 100).unwrap(), b"garde");
    assert_eq!(
        other.read("/ailleurs.txt", 0, big.len()).unwrap(),
        big,
        "déplacé : blocs gardés"
    );
    let m = other.read("/modifie.txt", 0, big.len()).unwrap();
    assert_eq!(&m[..7], b"NOUVEAU");
    assert_eq!(&m[7..], &big[7..]);

    // Accusé du Nœud : liste vidée.
    d.confirm_release(&released).unwrap();
    assert!(d.pending_release(usize::MAX).is_empty());
}

/// Envoi d'avance hors du verrou de l'espace (`deploiement.packaging#explorateur`) :
/// la synchronisation reprend les blocs déjà envoyés sans les renvoyer ; un
/// contenu remplacé entre-temps est libéré ; deux fichiers identiques ne
/// partagent jamais de blocs.
#[test]
fn presealed_content_is_reused_and_superseded_content_released() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("preseal");
    let mut d = drive(&node, &ws);
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
    for p in ["/a.bin", "/b.bin", "/jumeau.bin"] {
        d.create(p, false).unwrap();
        d.write(p, 0, &big).unwrap();
    }
    d.create("/remplace.bin", false).unwrap();
    d.write("/remplace.bin", 0, b"ancien").unwrap();
    let mut jobs = 0;
    while let Some(j) = d.preseal_next().unwrap() {
        j.upload(&*d.io()).unwrap();
        d.preseal_done(j);
        jobs += 1;
    }
    // Contenu identique : chiffré une seule fois d'avance.
    assert_eq!(jobs, 2);
    let presealed: std::collections::HashSet<BlockHash> = node.blocks.lock().unwrap().keys().copied().collect();

    // Remplacé avant la synchronisation : son envoi d'avance ne sert plus.
    d.write("/remplace.bin", 0, b"nouveau").unwrap();
    d.sync().unwrap();
    let after: std::collections::HashSet<BlockHash> = node.blocks.lock().unwrap().keys().copied().collect();
    let sent_again = after.difference(&presealed).count();
    // Nouveaux blocs : un des deux fichiers identiques, le remplaçant et le
    // répertoire racine — pas le second gros fichier.
    let per_file = big.len().div_ceil(65_000);
    assert!(sent_again < 2 * per_file + 3, "{sent_again} blocs renvoyés");
    let released = d.pending_release(usize::MAX);
    assert!(!released.is_empty(), "ancien contenu envoyé d'avance libéré");
    let mut other = drive(&node, &workspace("preseal-lecteur"));
    assert!(other.adopt_root(d.root()).unwrap());
    for h in &released {
        node.blocks.lock().unwrap().remove(h);
    }
    for p in ["/a.bin", "/b.bin", "/jumeau.bin"] {
        assert_eq!(other.read(p, 0, big.len()).unwrap(), big, "{p}");
    }
    assert_eq!(other.read("/remplace.bin", 0, 100).unwrap(), b"nouveau");
}

/// Bascule vide (`protocols.migration-noeud#rien-de-recuperable`) : seuls les
/// fichiers entiers sur l'appareil sont repris, sans rien demander au Nœud ;
/// ils forment une nouvelle racine, jamais vide, chez le nouveau Nœud.
#[test]
fn only_files_whole_on_the_device_are_salvaged_and_form_the_new_root() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("salvage");
    let mut d = drive(&node, &ws);
    d.create("/docs", true).unwrap();
    d.create("/docs/a.txt", false).unwrap();
    d.write("/docs/a.txt", 0, b"lu sur l'appareil").unwrap();
    let big: Vec<u8> = (0..150_000u32).map(|i| (i % 249) as u8).collect();
    d.create("/big.bin", false).unwrap();
    d.write("/big.bin", 0, &big).unwrap();
    d.create("/arch", true).unwrap();
    d.create("/arch/old.txt", false).unwrap();
    d.write("/arch/old.txt", 0, b"jamais relu").unwrap();
    d.sync().unwrap();
    // Appareil rouvert, cache vidé : seuls « / », « /docs » et a.txt relus.
    drop(d);
    std::fs::remove_dir_all(ws.join("cache")).unwrap();
    let mut d = drive(&node, &ws);
    assert_eq!(names(&mut d, "/"), vec!["arch", "big.bin", "docs"]);
    assert_eq!(d.read("/docs/a.txt", 0, 100).unwrap(), b"lu sur l'appareil");
    // Modification en attente : entière sur l'appareil.
    d.create("/docs/new.txt", false).unwrap();
    d.write("/docs/new.txt", 0, b"pas encore envoye").unwrap();

    // Le Nœud détient tout, mais il n'est pas interrogé.
    let s = d.salvage(None).unwrap();
    let mut files = s.files.clone();
    files.sort();
    assert_eq!(files, vec!["/docs/a.txt", "/docs/new.txt"]);
    assert_eq!(s.lost, vec!["/arch/", "/big.bin"]);
    assert_eq!(s.dirs, vec!["/arch", "/docs"]);

    let dest = workspace("salvage-copy");
    assert_eq!(d.salvage(Some(&dest)).unwrap(), s);
    let fresh = Arc::new(MemNode::default());
    let ws2 = workspace("salvage-new");
    let mut d2 = drive(&fresh, &ws2);
    assert_eq!(d2.import_salvage(&dest).unwrap(), 2);
    assert_eq!(d2.read("/docs/a.txt", 0, 100).unwrap(), b"lu sur l'appareil");
    assert_eq!(d2.read("/docs/new.txt", 0, 100).unwrap(), b"pas encore envoye");
    assert!(d2.stat("/big.bin").unwrap().is_none());
    assert!(d2.stat("/.s3m").unwrap().unwrap().is_dir, "racine jamais vide");
    d2.sync().unwrap();
    assert_eq!(*fresh.root.lock().unwrap(), d2.root_hash());
    // Index relu deux fois (démarrage interrompu) : rien en double.
    assert_eq!(d2.import_salvage(&dest).unwrap(), 2);
    assert_eq!(names(&mut d2, "/docs"), vec!["a.txt", "new.txt"]);
    for w in [ws, dest, ws2] {
        let _ = std::fs::remove_dir_all(w);
    }
}

/// Droit d'exécution et date (`protocols.acces-applicatif#lecteur-fuse`) :
/// changés sans récupérer le contenu, gardés par une modification, un
/// déplacement, un remplacement et une synchronisation.
#[test]
fn the_exec_bit_and_the_date_survive_edits_moves_and_syncs() {
    let node = Arc::new(FlakyNode::default());
    let ws = workspace("exec");
    let open = || Drive::open(node.clone(), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    let mut d = open();
    d.create("/run.sh", false).unwrap();
    d.write("/run.sh", 0, b"#!/bin/sh").unwrap();
    d.create("/note", false).unwrap();
    d.create("/bin", true).unwrap();
    assert!(!d.executable("/run.sh").unwrap());
    d.sync().unwrap();
    drop(d);
    std::fs::remove_dir_all(ws.join("cache")).unwrap();
    let mut d = open();
    assert!(d.stat("/run.sh").unwrap().is_some());

    // Le Nœud s'arrête : les attributs changent sans le contenu.
    node.set_down(true);
    assert!(d.set_attributes("/run.sh", Some(true), Some(42)).unwrap());
    assert!(!d.set_attributes("/run.sh", Some(true), Some(42)).unwrap(), "rien de neuf");
    assert!(!d.set_attributes("/bin", Some(false), Some(7)).unwrap(), "répertoire : sans effet");
    assert!(matches!(d.set_attributes("/absent", Some(true), None), Err(DriveError::NotFound)));
    assert!(matches!(d.set_attributes("/.shared/x", Some(true), None), Err(DriveError::ReadOnly)));
    node.set_down(false);
    d.sync().unwrap();
    assert!(d.executable("/run.sh").unwrap());
    assert_eq!(d.stat("/run.sh").unwrap().unwrap().modified_at, 42);
    assert_eq!(d.read("/run.sh", 0, 100).unwrap(), b"#!/bin/sh");
    let (used, released) = (d.file_blocks("/run.sh").unwrap(), d.pending_release(100));
    assert!(!used.is_empty() && used.iter().all(|h| !released.contains(h)), "contenu toujours utilisé : jamais libéré");

    // Modifié puis déplacé : toujours exécutable, y compris après relecture
    // du journal.
    d.write("/run.sh", 9, b"\n").unwrap();
    d.rename("/run.sh", "/bin/run", false).unwrap();
    drop(d);
    let mut d = open();
    assert!(d.executable("/bin/run").unwrap());
    d.sync().unwrap();
    assert!(d.executable("/bin/run").unwrap());

    // Enregistrement par remplacement : Windows ne connaît pas ce droit, il
    // est gardé ; Linux prend celui du nouveau fichier.
    for (keeping, expected) in [(true, true), (false, false)] {
        d.create("/tmp1", false).unwrap();
        d.write("/tmp1", 0, b"v2").unwrap();
        if keeping {
            d.rename_keeping("/tmp1", "/bin/run", true).unwrap();
        } else {
            d.rename("/tmp1", "/bin/run", true).unwrap();
        }
        d.sync().unwrap();
        assert_eq!(d.executable("/bin/run").unwrap(), expected);
        assert_eq!(d.read("/bin/run", 0, 9).unwrap(), b"v2");
    }
}

/// Droit changé ici pendant qu'un autre appareil modifie ou supprime le
/// fichier : son contenu l'emporte, avec le droit choisi ici.
#[test]
fn an_exec_bit_set_here_joins_the_content_written_elsewhere() {
    let node = Arc::new(MemNode::default());
    let (wa, wb) = (workspace("exec-a"), workspace("exec-b"));
    let mut a = drive(&node, &wa);
    for f in ["/f", "/g"] {
        a.create(f, false).unwrap();
        a.write(f, 0, b"v1").unwrap();
    }
    a.sync().unwrap();
    let mut b = drive(&node, &wb);
    b.adopt_root(a.root()).unwrap();
    b.write("/f", 0, b"v2").unwrap();
    b.remove("/g").unwrap();
    b.sync().unwrap();
    a.set_attributes("/f", Some(true), None).unwrap();
    a.set_attributes("/g", Some(true), None).unwrap();
    assert!(matches!(a.sync(), Err(DriveError::Conflict)));
    assert!(a.rebase(b.root(), 1000).unwrap().is_empty(), "aucune copie de conflit");
    a.sync().unwrap();
    assert_eq!(names(&mut a, "/"), vec!["f"]);
    assert_eq!(a.read("/f", 0, 9).unwrap(), b"v2");
    assert!(a.executable("/f").unwrap());
}

/// Fichier supprimé pendant qu'il est ouvert : lisible et modifiable par le
/// programme, jamais synchronisé.
#[test]
fn a_detached_content_outlives_its_file() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("detach");
    let mut d = drive(&node, &ws);
    let big: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();
    for f in ["/local", "/now", "/later"] {
        d.create(f, false).unwrap();
        d.write(f, 0, &big).unwrap();
    }
    let mut local = d.detach("/local").unwrap();
    d.remove("/local").unwrap();
    d.sync().unwrap();
    // Sans historique : blocs libérés dès la synchronisation, repris avant.
    let now = d.detach("/now").unwrap();
    assert!(matches!(now, Detached::Local(_)));
    d.remove("/now").unwrap();
    d.set_retention(3600);
    let mut later = d.detach("/later").unwrap();
    assert!(matches!(later, Detached::Remote(_)));
    d.remove("/later").unwrap();
    d.sync().unwrap();
    assert!(names(&mut d, "/").is_empty());
    for x in [&local, &now, &later] {
        assert_eq!(d.detached_size(x).unwrap(), 150_000);
        assert_eq!(d.detached_read(x, 65_000, 1000).unwrap(), big[65_000..66_000]);
    }
    for x in [&mut local, &mut later] {
        d.detached_write(x, 2, b"XY").unwrap();
        d.detached_set_size(x, 5).unwrap();
        assert_eq!(d.detached_read(x, 0, 100).unwrap(), [big[0], big[1], b'X', b'Y', big[4]]);
    }
    assert_eq!(d.pending(), 0);
    drop((local, now, later));
    assert_eq!(std::fs::read_dir(ws.join("files")).unwrap().count(), 0, "aucune copie oubliée");
}

/// Noms que Windows ne peut pas afficher : signalés tant qu'ils existent.
#[test]
fn names_that_windows_cannot_show_are_listed_until_they_are_fixed() {
    let node = Arc::new(MemNode::default());
    let ws = workspace("noms");
    let mut d = drive(&node, &ws);
    let file = ws.join("noms.json");
    let w = s3m_connector::windows_names::Watch::open(file.clone());
    for (p, dir) in [("/d", true), ("/d/a:b", false), ("/d/ok", false), ("/Note", false), ("/note", false)] {
        d.create(p, dir).unwrap();
        w.note(None, p);
    }
    assert_eq!(w.review(&mut d), vec!["/d/a:b", "/note"].into_iter().map(String::from).chain(["/Note".into()]).collect::<std::collections::BTreeSet<String>>().into_iter().collect::<Vec<_>>());
    d.rename("/d", "/e", false).unwrap();
    w.note(Some("/d"), "/e");
    d.remove("/Note").unwrap();
    // Gardés d'un démarrage à l'autre.
    let _ = w.review(&mut d);
    let w = s3m_connector::windows_names::Watch::open(file);
    assert_eq!(w.review(&mut d), vec!["/e/a:b"]);
    d.rename("/e/a:b", "/e/a-b", false).unwrap();
    assert!(w.review(&mut d).is_empty());
}

/// Un élément ne peut pas s'appeler `..` : sur un autre appareil, ce nom
/// désignerait le dossier parent.
#[test]
fn parent_folder_names_are_refused_when_writing() {
    let ws = std::env::temp_dir().join(format!("p2p-drive-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    let mut d = Drive::open(Arc::new(MemNode::default()), [9; 32], ws.clone(), Arc::new(|| 1000)).unwrap();
    d.create("/a", true).unwrap();
    d.create("/a/f.txt", false).unwrap();
    for p in ["/..", "/a/..", "/a/../b", "\\a\\..\\b"] {
        assert!(matches!(d.create(p, true), Err(DriveError::BadName)), "{p}");
        assert!(matches!(d.rename("/a/f.txt", p, true), Err(DriveError::BadName)), "{p}");
    }
    let src = ws.join("source");
    std::fs::write(&src, b"x").unwrap();
    assert!(matches!(d.place_file("/a/..", &src, None), Err(DriveError::BadName)));
    d.create("/a/..b", false).unwrap();
    let _ = std::fs::remove_dir_all(&ws);
}
