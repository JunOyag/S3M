//! Clés des contacts (`deploiement.contacts#cles`) : codes vérifiés et retenus,
//! copiés d'un appareil à l'autre par l'espace, réécrits après une rotation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_connector::contact_keys::*;
use s3m_connector::contacts::Contacts;
use s3m_connector::drive::*;
use s3m_connector::fs::BlockHash;
use s3m_core::hybrid::user_kem_public;
use s3m_protocol::contact_card::{build, own_card, text};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn id(s: &[u8; 32]) -> String {
    hex::encode(pk(s))
}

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

fn device(node: &Arc<MemNode>, name: &str) -> Drive {
    let dir = std::env::temp_dir().join(format!("p2p-cards-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Drive::open(node.clone(), [9; 32], dir, Arc::new(|| 1000)).unwrap()
}

#[test]
fn a_known_key_is_never_replaced_by_another_one() {
    let mut k = ContactKeys::default();
    let card = own_card(&ALICE).unwrap();
    assert!(k.learn(&card).unwrap());
    assert!(!k.learn(&card).unwrap(), "rien de neuf");
    assert_eq!(k.kem_of(&pk(&ALICE)).unwrap(), Some(user_kem_public(&ALICE).unwrap()));
    assert_eq!(k.kem_of(&pk(&BOB)).unwrap(), None);
    // Ed25519 d'Alice cassée : code bien signé, autre clé.
    let forged = build(&ALICE, &[(2, user_kem_public(&BOB).unwrap())]);
    assert!(k.learn(&forged).unwrap_err().contains("ne correspond pas"));
    // Transition : la clé suivante s'ajoute, puis un ancien code ne la retire pas.
    let both = build(&ALICE, &[(2, user_kem_public(&ALICE).unwrap()), (3, vec![5; 100])]);
    assert!(k.learn(&both).unwrap());
    assert!(!k.learn(&card).unwrap());
    assert_eq!(k.code_of(&id(&ALICE)), Some(text(&both).as_str()));
    let mut bad = card.clone();
    bad[40] ^= 1;
    assert!(k.learn(&bad).is_err());
}

#[test]
fn codes_travel_with_an_export_and_survive_on_disk() {
    let mut k = ContactKeys::default();
    k.learn(&own_card(&ALICE).unwrap()).unwrap();
    let mut c = Contacts::default();
    c.upsert(None, "Alice", &id(&ALICE), 5).unwrap();
    c.upsert(None, "Bob", &id(&BOB), 5).unwrap();
    let export = c.export(&k);
    assert_eq!(codes_in(&export), [own_card(&ALICE).unwrap()]);
    assert_eq!(Contacts::parse(&export).unwrap().list.len(), 2, "lisible comme avant");
    let dir = std::env::temp_dir().join(format!("p2p-cards-disk-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    k.save(&dir).unwrap();
    assert_eq!(ContactKeys::load(&dir), k);
    // Rangé sous un autre identifiant : écarté.
    let f = dir.join(FILE);
    let moved = std::fs::read_to_string(&f).unwrap().replace(&id(&ALICE), &id(&BOB));
    std::fs::write(&f, moved).unwrap();
    assert_eq!(ContactKeys::load(&dir), ContactKeys::default());
}

#[test]
fn codes_reach_the_other_devices_through_the_hidden_folder() {
    let node = Arc::new(MemNode::default());
    let (mut pc, mut phone) = (device(&node, "pc"), device(&node, "phone"));
    let (mut on_pc, mut on_phone) = (ContactKeys::default(), ContactKeys::default());
    let root = |n: &Arc<MemNode>| *n.root.lock().unwrap();
    // Rien à garder : rien d'écrit.
    assert_eq!(on_pc.sync(&mut pc, &[], Some(&root(&node))), (false, false));
    assert!(pc.stat("/.s3m").unwrap().is_none());
    on_pc.learn(&own_card(&ALICE).unwrap()).unwrap();
    // Racine du Nœud inconnue, ou autre : rien d'écrit.
    assert!(!on_pc.sync(&mut pc, &[], None).1);
    assert!(!on_pc.sync(&mut pc, &[], Some(&[7; 32])).1);
    assert!(on_pc.sync(&mut pc, &[], Some(&root(&node))).1);
    pc.sync().unwrap();
    assert_eq!(on_pc.sync(&mut pc, &[], Some(&root(&node))), (false, false), "stable");

    // Le portable connaît Bob : il reçoit Alice, et rend les deux.
    on_phone.learn(&own_card(&BOB).unwrap()).unwrap();
    phone.adopt_root(pc.root()).unwrap();
    let r = root(&node);
    assert_eq!(on_phone.sync(&mut phone, &[], Some(&r)), (true, true));
    phone.sync().unwrap();
    assert!(pc.follow_root(pc.root_hash(), phone.root()).unwrap());
    assert!(on_pc.sync(&mut pc, &[], Some(&root(&node))).0);
    assert!(on_pc.code_of(&id(&BOB)).is_some() && on_phone.code_of(&id(&ALICE)).is_some());

    // Contact supprimé : son code s'oublie, ici puis là-bas.
    let gone = [id(&BOB)];
    assert_eq!(on_pc.sync(&mut pc, &gone, Some(&root(&node))), (true, true));
    pc.sync().unwrap();
    assert!(phone.follow_root(phone.root_hash(), pc.root()).unwrap());
    assert!(on_phone.sync(&mut phone, &gone, Some(&root(&node))).0);
    assert_eq!((on_pc.code_of(&id(&BOB)), on_phone.code_of(&id(&BOB))), (None, None));
    assert!(on_phone.code_of(&id(&ALICE)).is_some());
}

/// Après une rotation, la copie est réécrite sous la nouvelle clé : elle ne
/// dépend plus de l'ancienne, que S3m finit par supprimer.
#[test]
fn the_copy_is_rewritten_under_the_new_master_key() {
    let node = Arc::new(MemNode::default());
    let mut pc = device(&node, "rot");
    let mut k = ContactKeys::default();
    k.learn(&own_card(&ALICE).unwrap()).unwrap();
    let root = |n: &Arc<MemNode>| *n.root.lock().unwrap();
    pc.sync().unwrap();
    assert!(k.sync(&mut pc, &[], Some(&root(&node))).1);
    pc.sync().unwrap();
    let (v, old) = (pc.key_version(), pc.keys());
    let mut keys = old.clone();
    keys.insert(v + 1, [8; 32]);
    pc.set_keys(keys, v + 1);
    assert!(k.sync(&mut pc, &[], Some(&root(&node))).1, "réécrite");
    pc.sync().unwrap();
    assert_eq!(k.sync(&mut pc, &[], Some(&root(&node))), (false, false));
    pc.set_keys([(v + 1, [8; 32])].into(), v + 1);
    let b = pc.read(TREE_PATH, 0, usize::MAX).expect("lisible sans l'ancienne clé");
    assert!(String::from_utf8(b).unwrap().contains(&id(&ALICE)));
}
