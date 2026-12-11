//! Langue de S3m (`deploiement.packaging#langue-application`).

use s3m_connector::app_lang::{load, resolve, save};
use s3m_protocol::i18n::Lang;

#[test]
fn app_language_comes_from_the_option_then_the_file_then_the_first_launch_dialog() {
    let dir = std::env::temp_dir().join(format!("p2p-app-lang-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Premier lancement, boîte fermée sans choix : anglais, enregistré.
    assert_eq!(resolve(&dir, None, || None), Lang::En);
    assert_eq!(load(&dir), Some(Lang::En));
    // Langue enregistrée : la boîte n'est plus affichée.
    assert_eq!(resolve(&dir, None, || panic!("boîte affichée à tort")), Lang::En);
    // `--lang` l'emporte et est enregistrée.
    assert_eq!(resolve(&dir, Some(Lang::Ko), || panic!("boîte affichée à tort")), Lang::Ko);
    assert_eq!(load(&dir), Some(Lang::Ko));
    // Premier lancement avec un choix dans la boîte.
    std::fs::remove_file(dir.join("langue")).unwrap();
    assert_eq!(resolve(&dir, None, || Some(Lang::Fr)), Lang::Fr);
    assert_eq!(std::fs::read_to_string(dir.join("langue")).unwrap(), "fr");
    // Fichier illisible : traité comme absent.
    save(&dir, Lang::En).unwrap();
    std::fs::write(dir.join("langue"), "xx").unwrap();
    assert_eq!(load(&dir), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dashboard_default_is_the_wizard_choice_else_the_app_language() {
    use s3m_connector::local_http::{default_dashboard_lang, DASHBOARD_LANG_FILE};
    let dir = std::env::temp_dir().join(format!("p2p-dash-lang-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    s3m_protocol::i18n::set_ui_lang(Lang::Ko);
    assert_eq!(default_dashboard_lang(Some(&dir)), Lang::Ko, "langue de S3m sans choix");
    assert_eq!(default_dashboard_lang(None), Lang::Ko);
    std::fs::write(dir.join(DASHBOARD_LANG_FILE), "fr").unwrap();
    assert_eq!(default_dashboard_lang(Some(&dir)), Lang::Fr, "choix de l'assistant");
    s3m_protocol::i18n::set_ui_lang(Lang::En);
    let _ = std::fs::remove_dir_all(&dir);
}
