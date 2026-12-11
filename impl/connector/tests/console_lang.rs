//! Console du Connecteur (`deploiement.packaging#langue-console`) : textes
//! source en français, affichés en anglais par défaut ou dans la langue de
//! `--lang`.

use s3m_protocol::i18n::{localize, Lang};

#[test]
fn console_texts_are_english_by_default_and_follow_the_lang_option() {
    let cases = [
        ("Connecteur démarré.", "Connector started."),
        ("Tableau de bord : http://127.0.0.1:8766/", "Dashboard: http://127.0.0.1:8766/"),
        ("Réseau : testnet", "Network: testnet"),
        (
            "Phrase de récupération écrite dans C:\\s3m\\user.seed : copiez-la hors de cet ordinateur.",
            "Recovery phrase written to C:\\s3m\\user.seed: copy it somewhere off this machine.",
        ),
        (
            "trousseau récupéré depuis l'espace : 3 ancienne(s) clé(s)",
            "keyring recovered from the space: 3 old key(s)",
        ),
        (
            "clé de rattachement : renouvelée ; redémarrage de l'identité",
            "attachment key: renewed; identity restarting",
        ),
        (
            "erreur : --lang : langue inconnue « kr » (fr, en ou ko)",
            "error: --lang: unknown language “kr” (fr, en or ko)",
        ),
    ];
    for (fr, en) in cases {
        assert_eq!(localize(fr, Lang::En), en, "{fr}");
        assert_eq!(localize(fr, Lang::Fr), fr);
        let ko = localize(fr, Lang::Ko);
        assert_ne!(ko, fr, "{fr} : traduction coréenne attendue");
    }
    assert_eq!(localize("Connecteur démarré.", Lang::Ko), "커넥터가 시작되었습니다.");
}
