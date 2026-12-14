//! Éléments existants touchés récemment
//! (`protocols.historique-versions#seuil`) : une modification massive envoyée
//! par petits paquets (l'Explorateur synchronise après chaque suppression)
//! se compte sur l'ensemble des paquets, pas un par un.

use std::collections::BTreeMap;

/// Fenêtre glissante du comptage (s).
pub const WINDOW_S: u64 = 600;

/// Chemins touchés et leur date ; un élément touché plusieurs fois compte
/// une fois.
#[derive(Debug, Default)]
pub struct Recent(BTreeMap<String, u64>);

impl Recent {
    /// Éléments distincts touchés dans la fenêtre, `paths` compris.
    pub fn count_with(&mut self, paths: &[String], now: u64) -> usize {
        self.0.retain(|_, at| at.saturating_add(WINDOW_S) > now);
        let new: std::collections::BTreeSet<&String> = paths.iter().filter(|p| !self.0.contains_key(*p)).collect();
        self.0.len() + new.len()
    }

    /// Modification acceptée (synchronisée, ou adoptée d'un autre appareil).
    pub fn add(&mut self, paths: Vec<String>, now: u64) {
        self.0.extend(paths.into_iter().map(|p| (p, now)));
    }

    /// Décision de l'Utilisateur : le comptage repart de zéro.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_add_up_within_the_window() {
        let p = |a: usize, b: usize| (a..b).map(|i| format!("/{i}")).collect::<Vec<_>>();
        let mut r = Recent::default();
        assert_eq!(r.count_with(&p(0, 6), 1000), 6);
        r.add(p(0, 6), 1000);
        assert_eq!(r.count_with(&p(4, 9), 1300), 9, "un élément touché deux fois compte une fois");
        r.add(p(4, 9), 1300);
        assert_eq!(r.count_with(&[], 1000 + WINDOW_S), 5, "au-delà de la fenêtre : oublié");
        r.clear();
        assert_eq!(r.count_with(&p(0, 2), 1301), 2);
    }
}
