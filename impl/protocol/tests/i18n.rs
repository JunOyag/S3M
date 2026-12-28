//! Libellés en transit (`deploiement.packaging#langues`) : textes du
//! catalogue convertis en clés anglaises, paramètres compris.

use s3m_protocol::i18n::{keyify, keyify_str};
use serde_json::json;

#[test]
fn known_texts_become_english_keys_with_their_parameters() {
    assert_eq!(keyify_str("Enregistrer").as_deref(), Some("⟦label.save⟧"));
    assert_eq!(keyify_str("enregistrer").as_deref(), Some("⟦label.save⟧"), "majuscule initiale changée");
    assert_eq!(keyify_str("12 élément(s) déplacé(s)").as_deref(), Some("⟦explorer.moved_n|{\"n\":\"12\"}⟧"));
    // Paramètre lui-même au catalogue : converti aussi.
    let k = keyify_str("action différée exécutée : Enregistrer").unwrap();
    assert_eq!(k, "⟦node2fa.done|{\"0\":\"⟦label.save⟧\"}⟧");
    assert_eq!(keyify_str("texte libre d'un utilisateur"), None);
    // Identifiants et données jamais convertis.
    let mut v = json!({ "titre": "Enregistrer", "nom": "Enregistrer", "valeurs": { "x": "Enregistrer" },
                        "champs": ["Enregistrer"], "lignes": [{ "état": "Enregistrer" }] });
    keyify(&mut v);
    assert_eq!(v["titre"], "⟦label.save⟧");
    assert_eq!(v["nom"], "Enregistrer");
    assert_eq!(v["valeurs"]["x"], "Enregistrer");
    assert_eq!(v["champs"][0], "Enregistrer");
    assert_eq!(v["lignes"][0]["état"], "⟦label.save⟧");
}

#[test]
fn keyed_texts_render_back_to_french() {
    use s3m_protocol::i18n::{keyed, render_fr};
    for s in ["Enregistrer", "12 élément(s) déplacé(s)", "action différée exécutée : Enregistrer", "texte libre"] {
        assert_eq!(render_fr(&keyed(s)), s);
    }
}

#[test]
fn units_dated_events_and_map_kinds() {
    // Unité : paramètre numérique seulement (« À jour » n'est pas une durée).
    assert_eq!(keyify_str("3 jour").as_deref(), Some("⟦unit.day|{\"n\":\"3\"}⟧"));
    assert_eq!(keyify_str("À jour").as_deref(), Some("⟦label.up_to_date⟧"));
    // Événement daté : l'instant reste en tête, le texte est converti.
    let k = keyify_str("1796402315 réparation : 6/6 fragment(s) replacé(s), stripe 55bf2f5a651a…").unwrap();
    assert!(k.starts_with("1796402315 ⟦msg.repair_fragment_s_re_placed_stripe|"), "{k}");
    // Message UPnP, ports remappés compris.
    let k = keyify_str("port ouvert : 82.236.27.159 — TCP 4001 → 20385, UDP 4001 → 20385 (box 192.168.0.254:5678 ; 4001 déjà pris sur la box)").unwrap();
    assert!(k.starts_with("⟦msg.upnp_port_open_remapped|"), "{k}");
    // Catégorie d'un point de la carte : comparée par map.js, jamais convertie.
    let mut v = json!({ "points": [{ "kind": "partenaire", "detail": "partenaire" }] });
    keyify(&mut v);
    assert_eq!(v["points"][0]["kind"], "partenaire");
    assert_eq!(v["points"][0]["detail"], "⟦label.partner_state⟧");
}

#[test]
fn journal_is_english() {
    use s3m_protocol::i18n::english;
    // Texte français du catalogue (erreur, état, notification) : en anglais.
    assert_eq!(english("À jour"), "Up to date");
    assert_eq!(english("Votre Nœud est de nouveau joignable."), "Your Node is reachable again.");
    // Texte absent du catalogue, ou déjà anglais : inchangé.
    assert_eq!(english("texte libre"), "texte libre");
    // Lignes du journal (Nœud, S3m.exe) : jamais prises pour du français.
    for l in [
        "node started",
        "volume 3 drained and removed",
        "import of volume 2 finished: 10 kept, 0 already present, 1 deleted",
        "draining volume 2: disk full",
        "repair: 6/6 fragment(s) replaced, stripe 55bf2f5a651a...",
        "incomplete repair: 2 stripe(s) of 55bf2f5a651a... without enough available partners (3 usable partner(s))",
        "fragment lost at 55bf2f5a651a1234... (stripe 55bf2f5a651a...): replaced",
        "local block 55bf2f5a651a... rebuilt from parity",
        "maintenance finished: 3 block(s) rebuilt, 1 unrecoverable",
        "fraud: 55bf2f5a651a1234 blacklisted",
        "partnership accepted (request from 55bf2f5a651a...)",
        "4 candidate(s) discovered",
        "withdrawal of 55bf2f5a651a... (score 0.42)",
        "end of partnership with 55bf2f5a651a...",
        "new partner 55bf2f5a651a...",
        "delayed action executed: Save",
        "node 2FA enabled",
        "restart requested from the dashboard",
        "volume 3 alerts marked as resolved",
        "2 withdrawn partner(s) rehabilitated",
        "user 55bf2f5a651a1234... permanently deleted (inactivity period elapsed)",
        "starting",
        "stop requested",
        "state (identity 1): Up to date",
        "connector started (identity 1: Alice)",
        "notification: Your Node is reachable again.",
        "mount requested (identity 1)",
        "identity 1 unmounted",
        "failure (identity 2): Node unreachable",
        "start with Windows: true",
        "adding identity 3",
        "sync paused",
        "sync resumed",
    ] {
        assert_eq!(keyify_str(l), None, "{l}");
        assert_eq!(english(l), l);
    }
    // Champs du journal : jamais convertis.
    let mut v = json!({ "lignes": [{ "source": "volumes", "événement": "partenaire" }] });
    keyify(&mut v);
    assert_eq!(v["lignes"][0]["événement"], "partenaire");
    assert_eq!(v["lignes"][0]["source"], "volumes");
}

#[test]
fn texts_are_rendered_in_the_chosen_language_english_by_default() {
    use s3m_protocol::i18n::{localize, Lang};
    assert_eq!(Lang::default(), Lang::En);
    assert_eq!(localize("Mode expert", Lang::En), "Expert mode");
    assert_eq!(localize("Mode expert", Lang::Ko), "전문가 모드");
    assert_eq!(localize("Mode expert", Lang::Fr), "Mode expert");
    // Texte déjà à clés, et texte hors catalogue (inchangé).
    assert_eq!(localize("⟦label.expert_mode⟧", Lang::En), "Expert mode");
    assert_eq!(localize("zzz hors catalogue", Lang::Ko), "zzz hors catalogue");
    // Modèle : paramètres repris.
    assert_eq!(
        localize("--lang : langue inconnue « xx » (fr, en ou ko)", Lang::En),
        "--lang: unknown language “xx” (fr, en or ko)"
    );
    for l in Lang::ALL {
        assert_eq!(Lang::parse(l.code()), Some(l));
    }
    assert_eq!(Lang::parse(" KO "), Some(Lang::Ko));
    assert_eq!(Lang::parse("kr"), None);
}

#[test]
fn lang_option_is_taken_from_the_arguments() {
    use s3m_protocol::i18n::{take_lang_arg, Lang};
    let mut a: Vec<String> = ["--net", "testnet", "--lang", "fr", "x"].map(String::from).to_vec();
    assert_eq!(take_lang_arg(&mut a), Ok(Some(Lang::Fr)));
    assert_eq!(a, ["--net", "testnet", "x"]);
    let mut a = vec!["--lang=ko".to_string()];
    assert_eq!(take_lang_arg(&mut a), Ok(Some(Lang::Ko)));
    assert!(a.is_empty());
    let mut a = vec!["x".to_string()];
    assert_eq!(take_lang_arg(&mut a), Ok(None));
    assert!(take_lang_arg(&mut vec!["--lang".into(), "kr".into()]).is_err());
    assert!(take_lang_arg(&mut vec!["--lang".into()]).is_err());
}

/// Une empreinte tirée au hasard peut contenir « LE » ou « UN » : ce n'est pas
/// du français (échec intermittent des essais sinon).
#[test]
fn a_random_fingerprint_is_not_taken_for_french() {
    use s3m_protocol::i18n::french_leftovers;
    assert!(french_leftovers(&serde_json::json!({ "a": "Laptop (IY42-LE4Y-UN42)" })).is_empty());
    assert_eq!(french_leftovers(&serde_json::json!({ "a": "ouvre le dossier", "b": "l'état" })).len(), 2);
}
