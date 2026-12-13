//! Preuve de la phrase avant l'activation du 2FA
//! (`securite.incidents-compromissions#preuve-phrase`) : 4 mots de la phrase
//! (24 mots, ou 12 pour une phrase reprise plus courte), à des positions
//! tirées au hasard, de nouveau à chaque
//! tentative ; 5 échecs bloquent 15 min. Logique pure : l'appelant fournit
//! l'aléa et l'heure, et garde l'état (sérialisable) sur le disque.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Mots demandés.
pub const ASKED: usize = 4;
/// Mots d'une phrase générée par S3m.
pub const PHRASE_WORDS: u8 = 24;
/// Échecs avant blocage.
pub const MAX_FAILURES: u32 = 5;
/// Durée du blocage (s).
pub const LOCK_S: u64 = 15 * 60;

/// Préfixe des champs de formulaire : `mot 3` pour le 3ᵉ mot.
pub const FIELD_PREFIX: &str = "mot ";

/// État d'une preuve : positions demandées (1 à 24), échecs consécutifs,
/// fin du blocage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub positions: Vec<u8>,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub locked_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// Bloqué jusqu'à cette heure (unix, s).
    #[error("trop d'essais : nouvel essai possible dans {0} min")]
    Locked(u64),
    /// Aucune question en cours (page à rafraîchir).
    #[error("aucune question en cours : rafraîchissez la page")]
    NoChallenge,
    /// Au moins un mot faux ; essais restants avant blocage.
    #[error("mots incorrects : {0} essai(s) restant(s)")]
    Wrong(u32),
}

impl State {
    /// Fin du blocage, s'il est en cours.
    pub fn locked(&self, now: u64) -> Option<u64> {
        (self.locked_until > now).then_some(self.locked_until)
    }

    /// Minutes restantes du blocage en cours (arrondies au-dessus).
    pub fn locked_minutes(&self, now: u64) -> Option<u64> {
        self.locked(now).map(|t| (t - now).div_ceil(60))
    }

    /// Positions à demander parmi les `words` mots de la phrase : celles en
    /// cours, sinon 4 positions distinctes tirées de `random` (8 octets).
    pub fn challenge(&mut self, random: &[u8], words: u8) -> Vec<u8> {
        if self.positions.len() != ASKED || self.positions.iter().any(|p| *p > words) {
            self.positions = draw(random, words);
        }
        self.positions.clone()
    }

    /// Vérifie les mots saisis (`answer(position)`) contre `phrase`. Toute
    /// tentative consomme la question (de nouvelles positions seront
    /// tirées) ; un échec ne dit pas quel mot est faux.
    pub fn verify(&mut self, phrase: &str, answer: &dyn Fn(u8) -> String, now: u64) -> Result<(), ProofError> {
        if let Some(min) = self.locked_minutes(now) {
            return Err(ProofError::Locked(min));
        }
        if self.positions.len() != ASKED {
            return Err(ProofError::NoChallenge);
        }
        let words: Vec<&str> = phrase.split_whitespace().collect();
        let positions = std::mem::take(&mut self.positions);
        let ok = positions.len() == ASKED
            && positions
                .iter()
                .all(|p| words.get(usize::from(*p).wrapping_sub(1)).is_some_and(|w| word_matches(w, &answer(*p))));
        if ok {
            self.failures = 0;
            self.locked_until = 0;
            return Ok(());
        }
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            self.failures = 0;
            self.locked_until = now + LOCK_S;
            return Err(ProofError::Locked(LOCK_S / 60));
        }
        Err(ProofError::Wrong(MAX_FAILURES - self.failures))
    }
}

/// Nombre de mots de `phrase`, pour [`State::challenge`].
pub fn word_count(phrase: &str) -> u8 {
    u8::try_from(phrase.split_whitespace().count()).unwrap_or(u8::MAX)
}

/// 4 positions distinctes parmi 1..=`words`, dans l'ordre croissant.
fn draw(random: &[u8], words: u8) -> Vec<u8> {
    let mut pool: Vec<u8> = (1..=words.max(ASKED as u8)).collect();
    let mut out = Vec::with_capacity(ASKED);
    for i in 0..ASKED {
        let r = u16::from_le_bytes([random.get(2 * i).copied().unwrap_or(0), random.get(2 * i + 1).copied().unwrap_or(0)]);
        out.push(pool.remove(usize::from(r) % pool.len()));
    }
    out.sort_unstable();
    out
}

/// Mot saisi accepté : le mot lui-même, ou ses 4 premières lettres au moins
/// (elles désignent un seul mot de la liste BIP-39 anglaise) ; casse et
/// espaces ignorés.
pub fn word_matches(word: &str, answer: &str) -> bool {
    let a = answer.trim().to_lowercase();
    let w = word.to_lowercase();
    a == w || (a.chars().count() >= 4 && w.starts_with(&a))
}

/// Nom du champ du mot `position`.
pub fn field(position: u8) -> String {
    format!("{FIELD_PREFIX}{position}")
}

/// Mot saisi pour `position` dans les valeurs d'un formulaire.
pub fn answer_of(values: &Value, position: u8) -> String {
    values.get(field(position)).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Complète un formulaire du tableau de bord : un champ par mot demandé,
/// `preuve_phrase` (positions) et `preuve_phrase_mots` (taille de la
/// phrase), que le tableau de bord affiche en grille de 4 colonnes (6 × 4
/// pour 24 mots) avec ces seules cases ouvertes.
pub fn add_to_form(form: &mut Value, positions: &[u8], words: u8) {
    let Some(o) = form.as_object_mut() else { return };
    let mut champs: Vec<Value> = o.get("champs").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut fields: Vec<Value> = positions.iter().map(|p| json!(field(*p))).collect();
    fields.append(&mut champs);
    o.insert("champs".into(), Value::Array(fields));
    o.insert("preuve_phrase".into(), json!(positions));
    o.insert("preuve_phrase_mots".into(), json!(words));
}

/// [`add_to_form`] sur chaque formulaire nommé dans `names`, partout dans
/// l'état présenté (sections, panneaux, actions). Pendant un blocage
/// (`locked` : minutes restantes), leur bouton est grisé avec l'explication
/// et les mots ne sont pas demandés.
pub fn add_to_forms(v: &mut Value, names: &[&str], positions: &[u8], words: u8, locked: Option<u64>) {
    match v {
        Value::Object(m) => {
            let is_form = m.get("nom").and_then(Value::as_str).is_some_and(|n| names.contains(&n))
                && (m.contains_key("libellé") || m.contains_key("champs"))
                && !m.contains_key("panneau")
                && !m.contains_key("preuve_phrase");
            if is_form {
                match locked {
                    Some(min) => {
                        m.insert("désactivé".into(), json!(ProofError::Locked(min).to_string()));
                    }
                    None => add_to_form(v, positions, words),
                }
                return;
            }
            for x in m.values_mut() {
                add_to_forms(x, names, positions, words, locked);
            }
        }
        Value::Array(a) => {
            for x in a {
                add_to_forms(x, names, positions, words, locked);
            }
        }
        _ => {}
    }
}

/// Retire des valeurs reçues les champs des mots.
pub fn strip_answers(values: &mut Value) {
    if let Some(o) = values.as_object_mut() {
        o.retain(|k, _| !k.starts_with(FIELD_PREFIX));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_gives_four_distinct_positions_in_range() {
        for seed in 0u8..=255 {
            let r: Vec<u8> = (0..8).map(|i| seed.wrapping_mul(31).wrapping_add(i * 17)).collect();
            for words in [12, PHRASE_WORDS] {
                let p = draw(&r, words);
                assert_eq!(p.len(), ASKED);
                assert!(p.iter().all(|x| (1..=words).contains(x)));
                assert!(p.windows(2).all(|w| w[0] < w[1]));
            }
        }
    }
}
