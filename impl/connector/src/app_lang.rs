//! Langue de S3m (`deploiement.packaging#langue-application`) : propre à
//! l'application, commune à toutes les identités, rangée dans le fichier
//! `langue` du dossier de l'application.

use std::path::Path;

use s3m_protocol::i18n::Lang;

pub const LANG_FILE: &str = "langue";

/// Langue enregistrée, `None` si le fichier est absent ou illisible.
pub fn load(app: &Path) -> Option<Lang> {
    std::fs::read_to_string(app.join(LANG_FILE))
        .ok()
        .and_then(|s| Lang::parse(&s))
}

pub fn save(app: &Path, lang: Lang) -> std::io::Result<()> {
    std::fs::write(app.join(LANG_FILE), lang.code())
}

/// Langue au lancement : `--lang` (enregistrée), sinon la langue
/// enregistrée, sinon celle de la boîte de dialogue du premier lancement
/// (`ask`), anglais si elle est fermée sans choix ; enregistrée dans ces
/// deux derniers cas aussi.
pub fn resolve(app: &Path, arg: Option<Lang>, ask: impl FnOnce() -> Option<Lang>) -> Lang {
    if let Some(l) = arg {
        let _ = save(app, l);
        return l;
    }
    if let Some(l) = load(app) {
        return l;
    }
    let l = ask().unwrap_or_default();
    let _ = save(app, l);
    l
}
