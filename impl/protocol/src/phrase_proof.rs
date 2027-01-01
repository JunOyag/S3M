//! Preuve de la phrase avant l'activation du 2FA
//! (`securite.incidents-compromissions#preuve-phrase`) : 4 mots de la phrase
//! (24 mots, ou 12 pour une phrase reprise plus courte), à des positions
//! tirées au hasard, de nouveau à chaque ouverture de la grille ; 5 échecs,
//! ou 10 ouvertures en 15 min sans réussite, bloquent 15 min. Logique pure : l'appelant fournit
//! l'aléa et l'heure, et garde l'état (sérialisable) sur le disque.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Mots demandés.
pub const ASKED: usize = 4;
/// Mots d'une phrase générée par S3m.
pub const PHRASE_WORDS: u8 = 24;
/// Échecs avant blocage.
pub const MAX_FAILURES: u32 = 5;
/// Ouvertures de la grille sans réussite, par période de [`LOCK_S`]. Sans
/// cette limite, il suffirait de la rouvrir jusqu'à ce qu'elle ne demande que
/// des mots déjà connus.
pub const MAX_OPENINGS: u32 = 10;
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
    /// Ouvertures de la grille depuis `opened_at`, remises à zéro par une
    /// réussite.
    #[serde(default)]
    pub opened: u32,
    #[serde(default)]
    pub opened_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// Bloqué jusqu'à cette heure (unix, s).
    #[error("trop d'essais : nouvel essai possible dans {0} min")]
    Locked(u64),
    /// Aucune question en cours, ou réponses à une question remplacée depuis
    /// (grille ouverte dans un autre onglet) : ne compte pas comme un échec.
    #[error("cette grille n'est plus valable : rouvrez-la, elle demandera d'autres mots")]
    NoChallenge,
    /// Au moins un mot faux ; essais restants avant blocage.
    #[error("mots incorrects : {0} essai(s) restant(s)")]
    Wrong(u32),
    /// Phrase entière : `(mots saisis, mots attendus)`. Pas un échec.
    #[error("{0} mot(s) saisi(s) sur {1}")]
    Count(usize, usize),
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

    /// Ouverture de la grille : 4 nouvelles positions distinctes parmi les
    /// `words` mots de la phrase, tirées de `random` (8 octets). Les
    /// précédentes ne valent plus : des mots vus à l'écran puis abandonnés ne
    /// servent pas à l'ouverture suivante.
    pub fn open(&mut self, random: &[u8], words: u8, now: u64) -> Result<Vec<u8>, ProofError> {
        if let Some(min) = self.locked_minutes(now) {
            return Err(ProofError::Locked(min));
        }
        // Période écoulée, ou horloge reculée.
        if now >= self.opened_at + LOCK_S || now < self.opened_at {
            self.opened = 0;
            self.opened_at = now;
        }
        if self.opened >= MAX_OPENINGS {
            return Err(self.lock(now));
        }
        self.opened += 1;
        self.positions = draw(random, words);
        Ok(self.positions.clone())
    }

    fn lock(&mut self, now: u64) -> ProofError {
        *self = Self { locked_until: now + LOCK_S, ..Default::default() };
        ProofError::Locked(LOCK_S / 60)
    }

    /// Vérifie les mots saisis (`answer(position)`) contre `phrase`. Toute
    /// tentative complète consomme la question ; un échec ne dit pas quel mot
    /// est faux.
    pub fn verify(&mut self, phrase: &str, answer: &dyn Fn(u8) -> String, now: u64) -> Result<(), ProofError> {
        if let Some(min) = self.locked_minutes(now) {
            return Err(ProofError::Locked(min));
        }
        if self.positions.len() != ASKED || self.positions.iter().any(|p| answer(*p).trim().is_empty()) {
            return Err(ProofError::NoChallenge);
        }
        let words: Vec<&str> = phrase.split_whitespace().collect();
        let positions = std::mem::take(&mut self.positions);
        let ok = positions.len() == ASKED
            && positions
                .iter()
                .all(|p| words.get(usize::from(*p).wrapping_sub(1)).is_some_and(|w| word_matches(w, &answer(*p))));
        if ok {
            *self = Self::default();
            return Ok(());
        }
        Err(self.failed(now))
    }

    fn failed(&mut self, now: u64) -> ProofError {
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            return self.lock(now);
        }
        ProofError::Wrong(MAX_FAILURES - self.failures)
    }

    /// Vérifie la phrase entière (`deploiement.packaging#sauvegarde-phrase`) :
    /// `(position, mot juste)` des fautes de copie, [`MAX_MISTAKES`] au plus.
    /// Au-delà, échec compté comme ceux de la grille.
    pub fn verify_whole(&mut self, phrase: &str, typed: &str, now: u64) -> Result<Vec<(u8, String)>, ProofError> {
        if let Some(min) = self.locked_minutes(now) {
            return Err(ProofError::Locked(min));
        }
        let (words, typed): (Vec<&str>, Vec<&str>) = (phrase.split_whitespace().collect(), typed.split_whitespace().collect());
        if typed.len() != words.len() {
            return Err(ProofError::Count(typed.len(), words.len()));
        }
        let wrong: Vec<(u8, String)> = words
            .iter()
            .zip(&typed)
            .zip(1u8..)
            .filter(|((w, t), _)| !word_matches(w, t))
            .map(|((w, _), i)| (i, w.to_string()))
            .collect();
        if wrong.len() > MAX_MISTAKES {
            return Err(self.failed(now));
        }
        *self = Self::default();
        Ok(wrong)
    }
}

/// Mots faux tolérés dans la phrase entière : qui a les autres pourrait
/// retrouver ceux-là.
pub const MAX_MISTAKES: usize = 3;

/// Nombre de mots de `phrase`, pour [`State::open`].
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

/// Action du tableau de bord qui ouvre la grille ([`State::open`]).
pub const OPEN_ACTION: &str = "phrase_challenge";

/// Réponse à [`OPEN_ACTION`] : positions demandées et taille de la phrase,
/// affichées en grille de 4 colonnes (6 × 4 pour 24 mots).
pub fn opened(positions: &[u8], words: u8) -> Value {
    json!({ "ok": true, "données": { "positions": positions, "mots": words } })
}

/// `preuve_phrase` sur chaque formulaire nommé dans `names`, partout dans
/// l'état présenté (sections, panneaux, actions) : la page ouvre la grille
/// ([`OPEN_ACTION`]) avant l'envoi. Les positions ne sont pas dans l'état.
/// Pendant un blocage (`locked` : minutes restantes), leur bouton est grisé
/// avec l'explication et les mots ne sont pas demandés.
pub fn add_to_forms(v: &mut Value, names: &[&str], locked: Option<u64>) {
    match v {
        Value::Object(m) => {
            let is_form = m.get("nom").and_then(Value::as_str).is_some_and(|n| names.contains(&n))
                && (m.contains_key("libellé") || m.contains_key("champs"))
                && !m.contains_key("panneau")
                && !m.contains_key("preuve_phrase");
            if is_form {
                match locked {
                    Some(min) => m.insert("désactivé".into(), json!(ProofError::Locked(min).to_string())),
                    None => m.insert("preuve_phrase".into(), json!(true)),
                };
                return;
            }
            for x in m.values_mut() {
                add_to_forms(x, names, locked);
            }
        }
        Value::Array(a) => {
            for x in a {
                add_to_forms(x, names, locked);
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
