//! `deploiement.packaging#sauvegarde-phrase` : ce que la page montre et ce que
//! ses boutons font, pour l'Utilisateur et pour le Nœud.
#![cfg(feature = "vault")]

use std::sync::Mutex;

use s3m_protocol::phrase_backup::*;
use s3m_protocol::phrase_history::{path_of, History, Kind, Status};
use s3m_protocol::phrase_proof::State;
use s3m_protocol::presence::Answer;
use serde_json::{json, Value};

const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident \
    account accuse achieve acid acoustic acquire across act action actor actress actual";

struct Bench {
    history: Mutex<History>,
    tries: Mutex<State>,
}

impl Bench {
    fn new(name: &str, first: Kind) -> Self {
        let d = std::env::temp_dir().join(format!("s3m-sauvegarde-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let h = History::start(&path_of(&d.join("user.seed")), &[7; 32], [1; 16], first, 100).unwrap();
        Self { history: Mutex::new(h), tries: Mutex::default() }
    }

    fn act(&self, name: &str, v: Value, at: u64, ask: Answer) -> Result<Value, String> {
        let b = Backup { owner: Owner::User, history: &self.history, tries: &self.tries, phrase: PHRASE };
        b.act(name, &v, &|| at, &|_| ask.clone())
    }

    fn view(&self, at: u64) -> Value {
        let mut v = json!({});
        let b = Backup { owner: Owner::User, history: &self.history, tries: &self.tries, phrase: PHRASE };
        b.show_in(&mut v, at, &|_| "PC".into(), &[("identité", "Alice".into())]);
        v
    }

    fn status(&self) -> Status {
        self.history.lock().unwrap().status()
    }

    /// Réponses justes aux mots demandés par la grille.
    fn words(&self, at: u64) -> Value {
        let p = self.tries.lock().unwrap().open(&[3, 0, 9, 0, 1, 0, 7, 0], 24, at).unwrap();
        let w: Vec<&str> = PHRASE.split_whitespace().collect();
        let mut v = json!({});
        for n in p {
            v[format!("mot {n}")] = json!(w[usize::from(n) - 1]);
        }
        v
    }
}

fn buttons(v: &Value) -> Vec<&str> {
    v[SECTIONS_USER.0]["_formulaires"].as_array().unwrap().iter().map(|f| f["libellé"].as_str().unwrap()).collect()
}

#[test]
fn the_page_never_holds_the_words() {
    let b = Bench::new("etat", Kind::Created);
    b.act(SHOW, json!({}), 110, Answer::Confirmed).unwrap();
    let text = b.view(120).to_string();
    assert!(PHRASE.split_whitespace().filter(|w| w.len() > 5).all(|w| !text.contains(w)), "{text}");
}

#[test]
fn each_display_is_recorded_and_stops_once_verified() {
    let b = Bench::new("affichages", Kind::Created);
    assert_eq!(buttons(&b.view(101)), ["Afficher ma phrase", "Vérifier 4 mots", "Vérifier les 24 mots", "Imprimer la fiche"]);
    for t in [110, 120] {
        let r = b.act(SHOW, json!({}), t, Answer::Unavailable).unwrap();
        assert_eq!(r["révéler"]["24 mots"], PHRASE);
        assert_eq!(r["révéler"]["fermer après"], 120);
    }
    let v = b.view(125);
    let rows = v[SECTIONS_USER.1].as_array().unwrap();
    assert_eq!(rows.iter().map(|r| (r["date"].as_u64().unwrap(), r["appareil"].as_str().unwrap())).collect::<Vec<_>>(), [(120, "PC"), (110, "PC"), (100, "PC")], "le plus récent d'abord");

    // La question sur les affichages n'est pas esquivée.
    let w = b.words(130);
    assert!(b.act(VERIFY, w.clone(), 130, Answer::Confirmed).is_err());
    let mut ok = w;
    ok[RECOGNIZED] = json!("oui");
    b.act(VERIFY, ok, 130, Answer::Confirmed).unwrap();
    assert_eq!(b.status(), Status::Verified(130));
    assert!(b.act(SHOW, json!({}), 140, Answer::Confirmed).is_err());
    assert!(!buttons(&b.view(141)).contains(&"Afficher ma phrase"));
}

#[test]
fn a_refused_windows_prompt_shows_and_records_nothing() {
    let b = Bench::new("refus", Kind::Created);
    let e = b.act(SHOW, json!({}), 110, Answer::Refused("demande annulée".into())).unwrap_err();
    assert!(e.contains("annulée"), "{e}");
    assert_eq!(b.history.lock().unwrap().shown().count(), 0);
}

#[test]
fn an_unrecognized_display_is_recorded_even_with_the_right_words() {
    let b = Bench::new("doute", Kind::Created);
    b.act(SHOW, json!({}), 110, Answer::Confirmed).unwrap();
    let r = b.act(VERIFY_WHOLE, json!({ "phrase de récupération": PHRASE, "affichages reconnus": "non" }), 120, Answer::Confirmed).unwrap();
    assert!(r["message"].as_str().unwrap().contains("identité"), "{r}");
    assert!(matches!(b.status(), Status::Doubted(_)));
    assert!(b.act(SHOW, json!({}), 130, Answer::Confirmed).is_err());
    let h = b.history.lock().unwrap();
    assert!(banner(Owner::User, &h, 140).unwrap()["texte"].as_str().unwrap().contains("reconnu"));
}

#[test]
fn a_miscopied_word_is_given_back_and_wrong_phrases_lock() {
    let b = Bench::new("fautes", Kind::Created);
    let typed = PHRASE.replacen("able ", "zoo ", 1);
    let r = b.act(VERIFY_WHOLE, json!({ "phrase de récupération": typed }), 110, Answer::Confirmed).unwrap();
    assert!(r["révéler"]["texte"].to_string().contains("« able »"), "{r}");
    assert_eq!(b.status(), Status::Verified(110));
    for _ in 0..5 {
        assert!(b.act(VERIFY_WHOLE, json!({ "phrase de récupération": (["zoo"; 24].join(" ")) }), 120, Answer::Confirmed).is_err());
    }
    assert!(b.act(VERIFY_WHOLE, json!({ "phrase de récupération": PHRASE }), 121, Answer::Confirmed).is_err(), "bloqué");
    let v = b.view(122);
    assert!(v[SECTIONS_USER.0]["_formulaires"][0]["désactivé"].is_string(), "{v}");
}

#[test]
fn the_whole_phrase_is_typed_word_by_word_in_a_grid() {
    let v = Bench::new("grille", Kind::Typed).view(110);
    let forms = v[SECTIONS_USER.0]["_formulaires"].as_array().unwrap();
    let f = &forms.iter().find(|f| f["nom"] == VERIFY_WHOLE).unwrap()["panneau"]["formulaires"][0];
    assert_eq!(f["types"]["phrase de récupération"], "mots");
    assert_eq!(f["cases"]["phrase de récupération"], 24);
    // La phrase peut être collée, mais en entier.
    assert!(f["coller"] == true && f["court"].is_null(), "{f}");
}

#[test]
fn a_phrase_to_restore_opens_a_grid_that_can_be_pasted_into() {
    let a = s3m_protocol::phrase_backup::typed("restore", "Reprendre cette identité");
    assert!(a["champs"].is_null(), "un simple bouton : {a}");
    let f = &a["panneau"]["formulaires"][0];
    assert_eq!((f["nom"].as_str(), f["libellé"].as_str()), (Some("restore"), Some("Reprendre cette identité")));
    assert_eq!(f["types"]["phrase de récupération"], "mots");
    assert_eq!((f["cases"]["phrase de récupération"].as_u64(), f["coller"].as_bool()), (Some(24), Some(true)));
    assert_eq!(f["court"], 12, "phrase de 12 mots acceptée");
}

#[test]
fn the_reminder_comes_after_a_year_and_can_be_turned_off() {
    const YEAR: u64 = 365 * 86_400;
    let b = Bench::new("rappel", Kind::Typed);
    let due = |t: u64| banner(Owner::User, &b.history.lock().unwrap(), t).is_some();
    assert!(!due(100 + YEAR - 1) && due(100 + YEAR));
    b.act(REMINDER, json!({ "rappel": false }), 200, Answer::Confirmed).unwrap();
    assert!(!due(100 + YEAR));
    b.act(REMINDER, json!({ "rappel": true }), 200, Answer::Confirmed).unwrap();
    assert!(due(100 + YEAR));
}

#[test]
fn the_sheet_has_empty_boxes_and_never_the_words() {
    let b = Bench::new("fiche", Kind::Created);
    let v = b.view(101);
    let sheet = &v[SECTIONS_USER.0]["_formulaires"].as_array().unwrap().last().unwrap()["imprimer"];
    assert_eq!(sheet["cases"], 24);
    assert_eq!(sheet["lignes"][0], json!(["identité", "Alice"]));
}
