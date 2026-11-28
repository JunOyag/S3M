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
