//! `deploiement.packaging#sauvegarde-phrase` : historique scellé des
//! affichages, vérification, fusion entre appareils (`network.PhraseEvent`).
#![cfg(feature = "vault")]

use s3m_protocol::phrase_history::*;
use s3m_protocol::phrase_proof::{ProofError, State};

const KEY: [u8; 32] = [7; 32];
const PC: [u8; 16] = [1; 16];
const LAPTOP: [u8; 16] = [2; 16];

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-historique-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn kinds(h: &History) -> Vec<Kind> {
    h.events().iter().map(|e| e.kind).collect()
}

#[test]
fn a_phrase_is_shown_until_it_is_verified() {
    let p = path_of(&dir("verifiee").join("user.seed"));
    let mut h = History::start(&p, &KEY, PC, Kind::Created, 100).unwrap();
    assert!(h.can_show() && h.status() == Status::ToVerify);
    h.add(Kind::Shown, 110).unwrap();
    h.add(Kind::Shown, 120).unwrap();
    assert!(h.can_show());
    assert_eq!(h.shown().map(|e| e.at).collect::<Vec<_>>(), [110, 120]);
    h.add(Kind::Verified, 130).unwrap();
    assert!(!h.can_show());
    // Relu au lancement suivant.
    let h = History::open(&p, &KEY, PC, 200);
    assert_eq!(h.status(), Status::Verified(130));
    assert_eq!(kinds(&h), [Kind::Created, Kind::Shown, Kind::Shown, Kind::Verified]);
}

#[test]
fn a_phrase_typed_here_is_never_shown() {
    let h = History::start(&path_of(&dir("saisie").join("user.seed")), &KEY, PC, Kind::Typed, 100).unwrap();
    assert!(!h.can_show());
    assert_eq!(h.status(), Status::Verified(100));
}

#[test]
fn an_unrecognized_display_blocks_the_phrase_until_verified_again() {
    let mut h = History::start(&path_of(&dir("doute").join("user.seed")), &KEY, PC, Kind::Created, 100).unwrap();
    h.add(Kind::Shown, 110).unwrap();
    h.add(Kind::Doubted, 120).unwrap();
    assert!(!h.can_show());
    assert_eq!(h.status(), Status::Doubted(120));
    // Dans la même seconde : la dernière décision l'emporte.
    h.add(Kind::Verified, 120).unwrap();
    assert!(matches!(h.status(), Status::Verified(_)));
    assert!(!h.can_show());
}

/// Effacer, couper, modifier ou remplacer le fichier se voit, et ne rend
/// jamais la phrase visible.
#[test]
fn a_missing_or_altered_history_is_noticed_and_hides_the_phrase() {
    let d = dir("altere");
    let p = path_of(&d.join("user.seed"));
    let fresh = || {
        let mut h = History::start(&p, &KEY, PC, Kind::Created, 100).unwrap();
        h.add(Kind::Shown, 110).unwrap();
        h.add(Kind::Shown, 120).unwrap();
        std::fs::read_to_string(&p).unwrap()
    };
    let lost = |what: &str, kept: &[Kind]| {
        let h = History::open(&p, &KEY, PC, 500);
        assert!(!h.can_show(), "{what}");
        assert_eq!(h.status(), Status::Lost(500), "{what}");
        assert_eq!(kinds(&h), [kept, &[Kind::Lost]].concat(), "{what}");
        // Inscrit une fois pour toutes.
        assert_eq!(kinds(&History::open(&p, &KEY, PC, 900)), kinds(&h), "{what}");
    };
    fresh();
    std::fs::remove_file(&p).unwrap();
    lost("fichier effacé", &[]);

    let edit = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_str(&fresh()).unwrap();
        f(&mut v);
        std::fs::write(&p, v.to_string()).unwrap();
    };
    edit(&|v| drop(v["lignes"].as_array_mut().unwrap().pop()));
    lost("dernière ligne retirée", &[Kind::Created, Kind::Shown]);
    edit(&|v| drop(v["lignes"].as_array_mut().unwrap().remove(1)));
    lost("ligne du milieu retirée", &[Kind::Created]);
    edit(&|v| v["lignes"][1]["le"] = 50.into());
    lost("date modifiée", &[Kind::Created]);
    edit(&|v| v["lignes"] = serde_json::json!([]));
    lost("tout retiré", &[]);

    fresh();
    std::fs::write(&p, b"{").unwrap();
    lost("illisible", &[]);
    // Historique d'une autre phrase.
    History::start(&p, &[8; 32], PC, Kind::Created, 100).unwrap();
    lost("autre phrase", &[]);
}

#[test]
fn events_from_every_device_are_gathered() {
    let d = dir("fusion");
    let p = path_of(&d.join("user.seed"));
    let mut pc = History::start(&p, &KEY, PC, Kind::Created, 100).unwrap();
    pc.add(Kind::Shown, 110).unwrap();
    let published = pc.events().to_vec();
    let mut laptop = History::start(&path_of(&d.join("b.seed")), &KEY, LAPTOP, Kind::Typed, 300).unwrap();
    assert!(laptop.adopt(&published).unwrap());
    assert!(!laptop.adopt(&published).unwrap(), "déjà réunis");
    assert_eq!(kinds(&laptop), [Kind::Created, Kind::Shown, Kind::Typed]);
    // Vérifiée là-bas : plus affichée ici.
    assert!(pc.can_show() && pc.adopt(laptop.events()).unwrap() && !pc.can_show());
    assert_eq!(pc.events(), laptop.events());
    // Ligne effacée ici en remettant un ancien fichier : elle revient.
    let old = {
        History::start(&p, &KEY, PC, Kind::Created, 100).unwrap();
        History::open(&p, &KEY, PC, 400)
    };
    let mut back = old;
    assert!(back.can_show());
    assert!(back.adopt(laptop.events()).unwrap() && !back.can_show());
    assert_eq!(kinds(&History::open(&p, &KEY, PC, 400)), [Kind::Created, Kind::Shown, Kind::Typed]);
}

#[test]
fn a_long_history_drops_the_oldest_displays_only() {
    let p = path_of(&dir("long").join("user.seed"));
    let mut h = History::start(&p, &KEY, PC, Kind::Created, 1).unwrap();
    h.add(Kind::Doubted, 2).unwrap();
    for t in 10..200 {
        h.add(Kind::Shown, t).unwrap();
    }
    assert_eq!(h.events().len(), MAX_EVENTS);
    assert_eq!(kinds(&h)[..3], [Kind::Created, Kind::Doubted, Kind::Shown]);
    assert_eq!((h.events()[2].at, h.events()[3].at, h.events()[MAX_EVENTS - 1].at), (10, 139, 199));
    // Réunir deux fois ne change rien : pas de publication sans fin.
    let e = h.events().to_vec();
    assert!(!h.adopt(&e).unwrap());
    assert_eq!(merge(&e, &(10..200).map(|at| Event { at, kind: Kind::Shown, device: PC }).collect::<Vec<_>>()), e);
}

#[test]
fn an_unwritable_history_refuses_the_event() {
    let d = dir("lecture-seule");
    let p = path_of(&d.join("user.seed"));
    let mut h = History::start(&p, &KEY, PC, Kind::Created, 100).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
    assert!(h.add(Kind::Shown, 110).is_err());
    assert_eq!(kinds(&h), [Kind::Created]);
}

const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident \
    account accuse achieve acid acoustic acquire across act action actor actress actual";

#[test]
fn the_whole_phrase_is_checked_and_small_mistakes_are_corrected() {
    let typed = |f: &dyn Fn(usize, &str) -> String| {
        PHRASE.split_whitespace().enumerate().map(|(i, w)| f(i, w)).collect::<Vec<_>>().join(" ")
    };
    let mut s = State::default();
    assert_eq!(s.verify_whole(PHRASE, &typed(&|_, w| w.to_uppercase() + " "), 1), Ok(vec![]));
    // Quatre lettres suffisent.
    assert_eq!(s.verify_whole(PHRASE, &typed(&|_, w| w.chars().take(4).collect()), 1), Ok(vec![]));
    let wrong = |n: usize| typed(&|i, w| if i < n { "zoo".into() } else { w.into() });
    assert_eq!(
        s.verify_whole(PHRASE, &wrong(3), 1),
        Ok(vec![(1, "abandon".into()), (2, "ability".into()), (3, "able".into())])
    );
    assert_eq!(s.verify_whole(PHRASE, &wrong(4), 1), Err(ProofError::Wrong(4)));
    // Mot manquant : expliqué, sans coûter un essai.
    assert_eq!(s.verify_whole(PHRASE, "abandon ability", 1), Err(ProofError::Count(2, 24)));
    for left in [3, 2, 1] {
        assert_eq!(s.verify_whole(PHRASE, &wrong(24), 1), Err(ProofError::Wrong(left)));
    }
    assert!(matches!(s.verify_whole(PHRASE, &wrong(24), 1), Err(ProofError::Locked(_))));
    assert!(matches!(s.verify_whole(PHRASE, PHRASE, 2), Err(ProofError::Locked(_))), "bloqué même avec la bonne phrase");
}
