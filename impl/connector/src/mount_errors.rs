//! Erreurs de montage du lecteur (`deploiement.packaging`) : un texte du
//! catalogue des langues, avec une marche à suivre et le code Windows,
//! jamais le message système brut (localisé dans la langue de Windows, pas
//! dans celle choisie pour S3m).

/// `STATUS_OBJECT_NAME_COLLISION` : lettre déjà prise.
const NAME_COLLISION: u32 = 0xC000_0035;
/// `STATUS_OBJECT_NAME_INVALID` : point de montage mal formé.
const NAME_INVALID: u32 = 0xC000_0033;

/// NTSTATUS d'un code rendu par WinFsp : tel quel, ou converti en HRESULT
/// (`HRESULT_FROM_NT`, bit 28 levé) par la crate `windows`.
fn ntstatus(code: u32) -> u32 {
    code & !0x1000_0000
}

/// Code affiché : hexadécimal, comme dans la documentation Windows.
pub fn hex(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Texte d'un échec de montage du lecteur sur `letter`.
pub fn mount_failed(code: u32, letter: &str) -> String {
    match ntstatus(code) {
        NAME_COLLISION => format!(
            "La lettre {letter} est déjà utilisée sur cet ordinateur : choisissez-en une autre dans les réglages du Connecteur."
        ),
        NAME_INVALID => format!(
            "{letter} n'est pas une lettre de lecteur valide : choisissez une lettre libre dans les réglages du Connecteur."
        ),
        _ => format!(
            "Le lecteur {letter} n'a pas pu être monté (code {}) : redémarrez S3m ; si l'erreur persiste, choisissez une autre lettre ou le mode « Dossier ».",
            hex(code)
        ),
    }
}

/// WinFsp présent sur le disque mais impossible à charger.
pub fn winfsp_unusable(code: u32) -> String {
    format!(
        "WinFsp est installé mais inutilisable (code {}) : redémarrez l'ordinateur, sinon réinstallez WinFsp avec un compte administrateur.",
        hex(code)
    )
}

/// WinFsp absent.
pub const WINFSP_MISSING: &str = "WinFsp n'est pas installé sur cet ordinateur : sans lui, le lecteur ne peut pas être monté. Son installation demande une fois un compte administrateur (winget install WinFsp.WinFsp, ou https://winfsp.dev), puis relancez S3m.";

#[cfg(test)]
mod tests {
    use super::*;
    use s3m_protocol::i18n::{localize, Lang};

    #[test]
    fn letter_taken_is_named_whatever_the_code_form() {
        // HRESULT observé (0xD0000035) et NTSTATUS brut : même texte.
        for code in [0xD000_0035, 0xC000_0035] {
            let t = mount_failed(code, "Z:");
            assert!(t.starts_with("La lettre Z: est déjà utilisée"), "{t}");
            assert!(!t.contains("0x"), "{t}");
        }
    }

    #[test]
    fn unknown_code_gives_guidance_and_hex_code() {
        let t = mount_failed(0x8007_0005, "P:");
        assert!(t.contains("(code 0x80070005)"), "{t}");
        assert!(t.contains("redémarrez S3m"), "{t}");
    }

    /// Chaque texte est au catalogue : traduit, plus aucun mot français.
    #[test]
    fn every_text_is_translated() {
        let texts = [
            mount_failed(0xD000_0035, "Z:"),
            mount_failed(0xC000_0033, "Z:"),
            mount_failed(0x8007_0005, "Z:"),
            winfsp_unusable(0x8007_0505),
            WINFSP_MISSING.to_string(),
            format!("Lecteur non monté : {}", mount_failed(0xD000_0035, "Z:")),
        ];
        for t in texts {
            let en = localize(&t, Lang::En);
            assert_ne!(en, t, "hors catalogue : {t}");
            for fr in ["lecteur", "lettre", "redémarrez", "réglages", "installé"] {
                assert!(!en.contains(fr), "« {fr} » non traduit : {en}");
            }
            assert_ne!(localize(&t, Lang::Ko), t, "coréen manquant : {t}");
            assert_eq!(localize(&t, Lang::Fr), t);
        }
    }
}
