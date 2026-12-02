//! Tests de `securite.incidents-compromissions#preuve-phrase` (partie commune).

use s3m_protocol::phrase_proof::*;
use serde_json::json;

const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident \
                      account accuse achieve acid acoustic acquire across act action actor actress actual";

fn word(p: u8) -> String {
    PHRASE.split_whitespace().nth(usize::from(p) - 1).unwrap().to_string()
}

#[test]
fn four_right_words_prove_the_phrase_and_consume_the_question() {
    let mut st = State::default();
    let pos = st.challenge(&[7, 1, 200, 3, 9, 99, 42, 5], 24);
    assert_eq!(pos.len(), 4);
    assert_eq!(st.challenge(&[0; 8], 24), pos, "même question tant qu'elle n'est pas tentée");
    assert_eq!(st.verify(PHRASE, &word, 1_000), Ok(()));
    assert!(st.positions.is_empty(), "une nouvelle question sera tirée");
    assert_eq!(st.verify(PHRASE, &word, 1_000), Err(ProofError::NoChallenge));
}

#[test]
fn four_letters_suffice_and_case_is_ignored() {
    assert!(word_matches("abstract", "abst"));
    assert!(word_matches("abstract", " ABSTRACT "));
    assert!(!word_matches("abstract", "abs"), "3 lettres ne suffisent pas");
    assert!(!word_matches("abstract", "absurd"));
}

#[test]
fn one_wrong_word_fails_without_saying_which_and_redraws() {
    let mut st = State::default();
    let pos = st.challenge(&[1, 2, 3, 4, 5, 6, 7, 8], 24);
    let bad = pos[2];
    let r = st.verify(PHRASE, &|p| if p == bad { "zoo".into() } else { word(p) }, 10);
    assert_eq!(r, Err(ProofError::Wrong(MAX_FAILURES - 1)));
    assert!(st.positions.is_empty());
}

#[test]
fn five_failures_lock_for_15_minutes_and_the_lock_survives_serialization() {
    let mut st = State::default();
    for i in 1..MAX_FAILURES {
        st.challenge(&[i as u8; 8], 24);
        assert_eq!(st.verify(PHRASE, &|_| "zoo".into(), 100), Err(ProofError::Wrong(MAX_FAILURES - i)));
    }
    st.challenge(&[9; 8], 24);
    assert_eq!(st.verify(PHRASE, &|_| "zoo".into(), 100), Err(ProofError::Locked(15)));
    // Gardé sur le disque : un redémarrage ne lève pas le blocage.
    let mut back: State = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
    back.challenge(&[3; 8], 24);
    assert!(matches!(back.verify(PHRASE, &word, 100 + LOCK_S - 1), Err(ProofError::Locked(1))));
    assert_eq!(back.locked(100 + LOCK_S), None);
    back.challenge(&[3; 8], 24);
    assert_eq!(back.verify(PHRASE, &word, 100 + LOCK_S), Ok(()));
}

#[test]
fn form_gets_one_field_per_word_and_the_positions() {
    let mut f = json!({ "nom": "show_totp", "champs": ["code"] });
    add_to_form(&mut f, &[2, 9, 17, 24], 24);
    assert_eq!(f["champs"], json!(["mot 2", "mot 9", "mot 17", "mot 24", "code"]));
    assert_eq!(f["preuve_phrase"], json!([2, 9, 17, 24]));
    assert_eq!(f["preuve_phrase_mots"], json!(24));
    assert_eq!(answer_of(&json!({ "mot 9": "acid" }), 9), "acid");
}

#[test]
fn a_12_word_phrase_is_asked_among_its_12_words() {
    let short = "abandon ability able about above absent absorb abstract absurd abuse access accident";
    assert_eq!(word_count(short), 12);
    let mut st = State::default();
    let pos = st.challenge(&[255; 8], 12);
    assert!(pos.iter().all(|p| (1..=12).contains(p)));
    assert_eq!(st.verify(short, &word, 5), Ok(()));
}
