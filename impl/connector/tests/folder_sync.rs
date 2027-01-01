//! Mode dossier (`protocols.acces-applicatif#mode-dossier`), partie commune :
//! enregistrement par blocs, plan de mise à jour des fantômes, temps de calme.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_connector::drive::*;
use s3m_connector::folder_sync::*;
use s3m_connector::fs::BlockHash;

#[derive(Default)]
struct MemNode {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    puts: Mutex<usize>,
}

impl BlockIo for MemNode {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.blocks.lock().unwrap().get(h).cloned()
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        *self.puts.lock().unwrap() += 1;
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

fn drive(name: &str) -> Drive {
    let ws = std::env::temp_dir().join(format!("p2p-folder-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    Drive::open(Arc::new(MemNode::default()), [9; 32], ws, Arc::new(|| 1000)).unwrap()
}

#[test]
fn local_file_is_stored_block_by_block() {
    let mut d = drive("apply");
    let mut content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    assert!(apply_local_file(&mut d, "/a.bin", &content).unwrap());
    assert_eq!(d.read("/a.bin", 0, content.len()).unwrap(), content);
    assert!(
        !apply_local_file(&mut d, "/a.bin", &content).unwrap(),
        "rien n'a changé"
    );
    // Un octet du 2e bloc, puis raccourci.
    content[70_000] ^= 0xff;
    assert!(apply_local_file(&mut d, "/a.bin", &content).unwrap());
    assert_eq!(d.read("/a.bin", 0, content.len()).unwrap(), content);
    content.truncate(10);
    assert!(apply_local_file(&mut d, "/a.bin", &content).unwrap());
    assert_eq!(d.stat("/a.bin").unwrap().unwrap().size, 10);
    d.create("/dir", true).unwrap();
    assert!(apply_local_file(&mut d, "/dir", b"x").is_err());
}

fn meta(is_dir: bool, size: u64, t: u64) -> Meta {
    Meta {
        is_dir,
        size,
        created_at: t,
        modified_at: t,
    }
}

fn local(name: &str, in_sync: bool, size: u64, t: u64) -> LocalEntry {
    LocalEntry {
        name: name.into(),
        is_dir: false,
        in_sync,
        size,
        modified_at: t,
    }
}

#[test]
fn refresh_plan_never_touches_unsaved_local_changes() {
    let remote = vec![
        ("Nouveau.txt".to_string(), meta(false, 3, 10)),
        ("Change.txt".to_string(), meta(false, 9, 20)),
        ("Pareil.txt".to_string(), meta(false, 5, 10)),
        ("Modifie.txt".to_string(), meta(false, 7, 30)),
        ("docs".to_string(), meta(true, 0, 10)),
    ];
    let local = vec![
        local("change.TXT", true, 5, 10),
        local("Pareil.txt", true, 5, 10),
        local("Modifie.txt", false, 1, 99),
        local("Supprime.txt", true, 1, 10),
        local("Brouillon.txt", false, 1, 10),
        LocalEntry {
            name: "docs".into(),
            is_dir: true,
            in_sync: true,
            size: 0,
            modified_at: 5,
        },
    ];
    let plan = plan_refresh(&remote, &local);
    assert_eq!(plan.create, vec!["Nouveau.txt".to_string()]);
    assert_eq!(plan.remove, vec!["Supprime.txt".to_string()]);
    assert_eq!(plan.update, vec!["change.TXT".to_string()]);
}

#[test]
fn changes_are_read_after_two_quiet_seconds() {
    let mut d = Debounce::default();
    d.touch("a", 0);
    d.touch("b", 500);
    assert!(d.due(1_999).is_empty());
    d.touch("a", 1_500);
    assert_eq!(d.due(2_600), vec!["b".to_string()]);
    assert_eq!(d.due(3_500), vec!["a".to_string()]);
    assert!(d.due(10_000).is_empty());
}

/// `protocols.acces-applicatif#mode-dossier` : changements faits pendant que
/// le Connecteur était fermé, déduits du relevé précédent.
#[test]
fn changes_made_while_closed_are_told_apart() {
    use s3m_connector::folder_sync::{while_closed, Known};
    let known = |l: &[(&str, i64)]| -> std::collections::BTreeMap<String, Known> {
        l.iter()
            .map(|(p, id)| (p.to_string(), Known { id: *id, is_dir: !p.contains('.'), size: 1, modified_at: 1, open: true }))
            .collect()
    };
    let disk = |l: &[(&str, i64)]| l.iter().map(|(p, id)| (p.to_string(), *id)).collect();
    let run = |k: &[(&str, i64)], d: &[(&str, i64)]| {
        let c = while_closed(&known(k), &disk(d));
        let r: Vec<String> = c.renamed.iter().map(|(a, b)| format!("{a}>{b}")).collect();
        (r.join(" "), c.deleted.join(" "))
    };
    let is = |r: &str, d: &str| (r.to_string(), d.to_string());
    // Rien, fichier nouveau, fichier remplacé par un éditeur.
    assert_eq!(run(&[("/a.t", 1)], &[("/a.t", 1), ("/n.t", 9)]), is("", ""));
    assert_eq!(run(&[("/a.t", 1)], &[("/a.t", 0)]), is("", ""));
    // Dossier supprimé : une fois, sans son contenu.
    assert_eq!(run(&[("/d", 1), ("/d/a.t", 2), ("/d-e", 3)], &[]), is("", "/d /d-e"));
    // Sorti d'un dossier ensuite supprimé.
    assert_eq!(run(&[("/d", 1), ("/d/a.t", 2)], &[("/a.t", 2)]), is("/d/a.t>/a.t", "/d"));
    // Dossier renommé, un fichier renommé et un autre supprimé dedans.
    assert_eq!(
        run(&[("/d", 1), ("/d/a.t", 2), ("/d/b.t", 3), ("/d/c.t", 4)], &[("/e", 1), ("/e/a.t", 2), ("/e/z.t", 3)]),
        is("/d>/e /e/b.t>/e/z.t", "/e/c.t")
    );
    // Déplacé dans un dossier lui-même renommé : le dossier d'abord.
    assert_eq!(
        run(&[("/r.t", 1), ("/v", 2), ("/v/a.t", 3)], &[("/w", 2), ("/w/a.t", 3), ("/w/r.t", 1)]),
        is("/v>/w /r.t>/w/r.t", "")
    );
    // Prend la place d'un fichier disparu.
    assert_eq!(run(&[("/a.t", 1), ("/b.t", 2)], &[("/b.t", 1)]), is("/a.t>/b.t", ""));
    // Ambigus : noms échangés, renommages en chaîne.
    assert_eq!(run(&[("/a.t", 1), ("/b.t", 2)], &[("/a.t", 2), ("/b.t", 1)]), is("", ""));
    assert_eq!(run(&[("/a.t", 1), ("/b.t", 2)], &[("/b.t", 1), ("/c.t", 2)]), is("", ""));
}

/// Chemin sous le dossier synchronisé, quels que soient la casse et les
/// caractères qui changent de longueur en minuscules.
#[test]
fn the_path_under_the_folder_keeps_its_own_characters() {
    let root = "\\Users\\\u{130}lker\\S3m";
    assert_eq!(after_root("\\users\\\u{130}LKER\\s3M\\\u{130}\u{212A}.txt", root), Some("\\\u{130}\u{212A}.txt"));
    assert_eq!(after_root(root, root), Some(""));
    for other in ["\\Users\\\u{130}lker\\S3m2\\a", "\\Users\\\u{130}lker", "\\Autre\\S3m\\a", ""] {
        assert_eq!(after_root(other, root), None, "{other}");
    }
}
