//! Contacts : pseudo à la place de l'identifiant (partages, affichage).

use s3m_connector::contacts::Contacts;
use s3m_protocol::entries::{published_contacts, MAX_CONTACTS};

const A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const NOW: u64 = 1_000;
const B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

#[test]
fn contacts_are_added_edited_resolved_and_removed() {
    let mut c = Contacts::default();
    c.upsert(None, "Alice", A, NOW).unwrap();
    c.upsert(None, "", &B.to_uppercase(), NOW).unwrap();
    // Unicité : identifiant, et pseudo (sans casse).
    assert!(c.upsert(None, "Autre", A, NOW).is_err());
    assert!(c.upsert(None, "alice", "cc".repeat(32).as_str(), NOW).is_err());
    assert!(c.upsert(None, "x", "pas un identifiant", NOW).is_err());
    // Destinataire : pseudo (sans casse), identifiant, vide.
    assert_eq!(
        c.resolve("ALICE").unwrap().map(hex::encode).as_deref(),
        Some(A)
    );
    assert_eq!(c.resolve(B).unwrap().map(hex::encode).as_deref(), Some(B));
    assert_eq!(c.resolve("  ").unwrap(), None);
    assert!(c.resolve("Inconnu").is_err());
    // Affichage : pseudo s'il existe, sinon empreinte.
    assert_eq!(c.display(A), "Alice");
    assert_ne!(c.display(B), "");
    assert_ne!(c.display(B), B);
    assert_eq!(c.pseudos(), vec!["Alice".to_string()]);
    // Modification : pseudo et identifiant ; son propre pseudo reste permis.
    c.upsert(Some(A), "Alice", A, NOW).unwrap();
    c.upsert(Some(B), "Bob", B, NOW).unwrap();
    assert_eq!(c.display(B), "Bob");
    let n = "dd".repeat(32);
    c.upsert(Some(B), "Bob", &n, NOW).unwrap();
    assert_eq!(c.pseudo_of(&n).as_deref(), Some("Bob"));
    assert!(c.pseudo_of(B).is_none());
    // Suppression.
    assert!(c.remove(&n, NOW));
    assert!(!c.remove(&n, NOW));
    assert_eq!(c.list.len(), 1);
    // Import : nouveaux ajoutés, présents gardés, pseudo pris abandonné.
    let export = c.export(&Default::default());
    assert!(!export.contains("marks") && !export.contains("updated_at"), "{export}");
    let mut other = Contacts::parse(&export).unwrap();
    other.upsert(None, "Alice", &"ee".repeat(32), NOW).unwrap_err();
    other.upsert(None, "Eve", &"ee".repeat(32), NOW).unwrap();
    let mut clash = Contacts::default();
    clash.upsert(None, "Eve", &"ff".repeat(32), NOW).unwrap();
    let (added, skipped) = clash.merge(&other, NOW);
    assert_eq!(
        (added, skipped),
        (2, 0),
        "Alice ajoutée, Eve (pseudo pris) sans pseudo"
    );
    assert_eq!(clash.pseudo_of(&"ee".repeat(32)), None);
    assert_eq!(clash.pseudo_of(A).as_deref(), Some("Alice"));
    assert_eq!(clash.merge(&other, NOW), (0, 2), "déjà présents");
    assert!(Contacts::parse("n'importe quoi").is_err());
    let list = serde_json::to_string(&c.list).unwrap();
    assert_eq!(Contacts::parse(&list).unwrap().list, c.list);
    // Carnet d'une version antérieure : sans date ni marque.
    let old = Contacts::parse(&format!(r#"{{"list":[{{"pseudo":"Alice","user_id":"{A}"}}]}}"#)).unwrap();
    assert_eq!((old.pseudo_of(A).as_deref(), old.list[0].updated_at), (Some("Alice"), 0));

    // Conservation.
    let dir = std::env::temp_dir().join(format!("p2p-contacts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    c.save(&dir).unwrap();
    assert_eq!(Contacts::load(&dir), c);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn own_identifier_is_never_a_contact() {
    let own = [0x11u8; 32];
    let own_hex = hex::encode(own);
    // Enregistré avant le correctif : retiré au chargement de l'identité.
    let mut c = Contacts::default();
    c.upsert(None, "Moi", &own_hex, NOW).unwrap();
    c.upsert(None, "Alice", A, NOW).unwrap();
    let mut c = c.for_identity(&own);
    assert_eq!(c.list.len(), 1);
    assert!(c.pseudo_of(&own_hex).is_none());
    // Ajout manuel et édition refusés.
    let e = c.upsert(None, "Moi", &own_hex.to_uppercase(), NOW).unwrap_err();
    assert_eq!(e, "c'est votre propre identifiant");
    assert!(c.upsert(Some(A), "Alice", &own_hex, NOW).is_err());
    // Import : compté parmi les ignorés.
    let mut other = Contacts::default();
    other.upsert(None, "Moi", &own_hex, NOW).unwrap();
    other.upsert(None, "Bob", B, NOW).unwrap();
    assert_eq!(c.merge(&other, NOW), (1, 1));
    assert!(c.list.iter().all(|x| x.user_id != own_hex));
    // L'identifiant propre n'est pas écrit dans l'export.
    assert!(!serde_json::to_string(&c).unwrap().contains(&own_hex));
}

#[test]
fn two_devices_end_with_the_same_contacts() {
    let c_id = "cc".repeat(32);
    let own = [0x11; 32];
    let (mut pc, mut phone) = (Contacts::default().for_identity(&own), Contacts::default().for_identity(&own));
    pc.upsert(None, "Alice", A, 10).unwrap();
    pc.upsert(None, "Bob", B, 10).unwrap();
    assert!(phone.adopt(&pc.records(), 11));
    assert_eq!(phone.list, pc.list);
    assert!(!phone.adopt(&pc.records(), 11), "rien de neuf");
    // Supprimé d'un côté : ne revient pas de l'autre, même à horloge en retard.
    assert!(phone.remove(A, 5));
    assert!(phone.adopt(&pc.records(), 12) || phone.pseudo_of(A).is_none());
    assert!(phone.pseudo_of(A).is_none());
    assert!(pc.adopt(&phone.records(), 12));
    assert!(pc.pseudo_of(A).is_none());
    // Identifiant modifié : l'ancien disparaît partout.
    pc.upsert(Some(B), "Bob", &c_id, 20).unwrap();
    phone.adopt(&pc.records(), 21);
    assert_eq!((phone.pseudo_of(B), phone.pseudo_of(&c_id).as_deref()), (None, Some("Bob")));
    // Recréé après suppression : gagne sur la marque.
    phone.upsert(None, "Alice", A, 1).unwrap();
    pc.adopt(&phone.records(), 22);
    assert_eq!(pc.pseudo_of(A).as_deref(), Some("Alice"));
    // Les marques survivent à l'enregistrement.
    let saved: Contacts = serde_json::from_str(&serde_json::to_string(&pc).unwrap()).unwrap();
    assert_eq!(saved.marks, pc.marks);
    assert_eq!(saved.marks.len(), 1);
}

#[test]
fn at_most_200_contacts_and_marks_give_way() {
    let id = |i: usize| format!("{i:064x}");
    let mut c = Contacts::default();
    for i in 1..=MAX_CONTACTS {
        c.upsert(None, "", &id(i), 10).unwrap();
    }
    let e = c.upsert(None, "", &id(900), 10).unwrap_err();
    assert_eq!(e, "carnet plein : 200 contacts au plus");
    c.upsert(Some(&id(1)), "Un", &id(1), 11).unwrap();
    assert!(c.remove(&id(2), 12));
    assert_eq!((c.list.len(), c.marks.len()), (199, 1));
    c.upsert(None, "", &id(901), 13).unwrap();
    assert_eq!((c.list.len(), c.marks.len()), (200, 0), "marque retirée pour faire place");
    // Deux carnets pleins et différents : rien n'est perdu sur l'appareil.
    let mut other = Contacts::default();
    other.upsert(None, "", &id(950), 14).unwrap();
    assert!(c.adopt(&other.records(), 15));
    assert_eq!(c.list.len(), 201);
    assert_eq!(published_contacts(&c.records()).len(), MAX_CONTACTS);
}

#[test]
fn a_contact_keeps_its_name_after_renewing_its_identity() {
    let mut c = Contacts::default().for_identity(&[0x11; 32]);
    c.upsert(None, "Alice", A, 10).unwrap();
    assert!(c.follow(A, B, 11));
    assert_eq!((c.pseudo_of(A), c.pseudo_of(B).as_deref()), (None, Some("Alice")));
    assert!(!c.follow(A, B, 12), "déjà suivi");
    // Nouvel identifiant ajouté à la main avant : un seul contact, nommé.
    let n = "cc".repeat(32);
    c.upsert(None, "", &n, 13).unwrap();
    assert!(c.follow(B, &n, 14));
    assert_eq!((c.list.len(), c.pseudo_of(&n).as_deref()), (1, Some("Alice")));
    assert!(!c.follow(&n, &hex::encode([0x11; 32]), 15), "jamais soi-même");
}
