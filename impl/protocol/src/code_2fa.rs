//! Forme d'un code 2FA saisi (`securite.incidents-compromissions#2fa`) :
//! vérifiée avant l'essai, dans la page puis par celui qui contrôle le code.
//! Une saisie qui ne peut pas être un code (champ vide, faute de frappe) ne
//! consomme pas un des 5 essais : elle n'apprend rien à un attaquant.

use serde_json::{json, Value};

/// 6 chiffres, éventuellement séparés en deux groupes (« 123 456 »).
pub const TOTP: &str = r"^\d{3}\s?\d{3}$";
/// 6 chiffres, ou code de secours (« ABCD-EF23 »).
pub const ANY: &str = r"^(\d{3}\s?\d{3}|[A-Za-z0-9]{4}[-\s]?[A-Za-z0-9]{4})$";

pub const TOTP_EXPECTED: &str = "saisissez les 6 chiffres affichés par votre application";
pub const ANY_EXPECTED: &str = "saisissez les 6 chiffres affichés par votre application, ou un code de secours (8 caractères)";

/// Code de l'application : ses 6 chiffres, sans espaces ; `None` si la
/// saisie ne peut pas en être un.
pub fn totp(text: &str) -> Option<String> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit())).then_some(t)
}

/// Code de l'application ou de secours ; `None` si la saisie ne peut être ni
/// l'un ni l'autre.
pub fn any(text: &str) -> Option<String> {
    totp(text).or_else(|| {
        let t = text.trim();
        let kept = t.chars().filter(char::is_ascii_alphanumeric).count();
        let plain = t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c.is_whitespace());
        (kept == 8 && plain).then(|| t.to_string())
    })
}

/// Entrée de `formats` d'un formulaire du tableau de bord : contrôle fait
/// par la page avant l'envoi. `optional` : champ vide accepté (opération
/// différée, ou 2FA non activé).
pub fn format(recovery: bool, optional: bool) -> Value {
    let (re, err) = if recovery { (ANY, ANY_EXPECTED) } else { (TOTP, TOTP_EXPECTED) };
    json!({ "regexp": re, "erreur": err, "vide": optional })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plausible_codes_are_tried() {
        for ok in ["123456", " 123 456 ", "000000"] {
            assert!(totp(ok).is_some_and(|c| c.len() == 6), "{ok}");
        }
        for bad in ["", "   ", "12345", "1234567", "12a456", "+12345", "١٢٣٤٥٦"] {
            assert!(totp(bad).is_none() && any(bad).is_none(), "{bad}");
        }
        for ok in ["ABCD-EF23", "abcdef23", "abcd ef23", "123456"] {
            assert!(any(ok).is_some(), "{ok}");
        }
        assert!(totp("ABCD-EF23").is_none() && any("ABCD-EF2").is_none() && any("ABCD_EF23").is_none());
    }
}
