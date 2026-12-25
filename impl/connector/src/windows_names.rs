//! Noms acceptés par un lecteur Linux et que Windows ne peut pas afficher
//! (`protocols.acces-applicatif#lecteur-fuse`) : relevés à la création et
//! au déplacement, signalés au tableau de bord.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::drive::Drive;

/// Noms gardés au plus.
const MAX: usize = 200;

/// Windows ne peut-il pas afficher ce nom ? (caractère interdit, nom de
/// périphérique, point ou espace final)
pub fn impossible(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end().to_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|d| {
            stem.strip_prefix(d)
                .is_some_and(|n| n.chars().count() == 1 && n.chars().all(|c| "123456789¹²³".contains(c)))
        });
    device
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c))
}

/// Chemins à signaler, gardés d'un démarrage à l'autre dans `file`.
pub struct Watch {
    file: PathBuf,
    /// Relevés, pas encore examinés ; chemins retenus.
    state: Mutex<(BTreeSet<String>, BTreeSet<String>)>,
}

fn split(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some(x) => x,
        None => ("/", path),
    }
}

impl Watch {
    pub fn open(file: PathBuf) -> Self {
        let kept = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Watch { file, state: Mutex::new((BTreeSet::new(), kept)) }
    }

    /// `path` créé, ou déplacé depuis `from`.
    pub fn note(&self, from: Option<&str>, path: &str) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(from) = from {
            // Le contenu d'un dossier déplacé suit.
            let below = format!("{from}/");
            for set in [0, 1] {
                let set = if set == 0 { &mut s.0 } else { &mut s.1 };
                let moved: Vec<String> = set.iter().filter(|p| p.starts_with(&below)).cloned().collect();
                for p in moved {
                    set.remove(&p);
                    set.insert(format!("{path}{}", &p[from.len()..]));
                }
            }
        }
        s.0.insert(path.to_string());
    }

    /// Chemins que Windows ne peut pas afficher : nom impossible, ou qui ne
    /// diffère d'un voisin que par la casse. Seulement ceux qui existent
    /// encore.
    pub fn review(&self, d: &mut Drive) -> Vec<String> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = s.1.clone();
        let mut todo = std::mem::take(&mut s.0);
        todo.extend(before.iter().cloned());
        let mut kept = BTreeSet::new();
        // Un seul listage par dossier.
        let mut dir: Option<(String, Vec<String>)> = None;
        for p in todo {
            let (parent, name) = split(&p);
            if dir.as_ref().is_none_or(|(d, _)| d != parent) {
                let names = match d.list(parent) {
                    Ok(l) => l.into_iter().map(|(n, _)| n).collect(),
                    Err(crate::drive::DriveError::NotFound | crate::drive::DriveError::NotADirectory) => Vec::new(),
                    // Dossier illisible pour l'instant : décidé plus tard.
                    Err(_) => {
                        if before.contains(&p) {
                            kept.insert(p);
                        } else {
                            s.0.insert(p);
                        }
                        continue;
                    }
                };
                dir = Some((parent.to_string(), names));
            }
            let names = dir.as_ref().map(|(_, n)| n.as_slice()).unwrap_or_default();
            let low = name.to_lowercase();
            if names.iter().any(|n| n == name)
                && (impossible(name) || names.iter().any(|n| n != name && n.to_lowercase() == low))
                && kept.len() < MAX
            {
                kept.insert(p);
            }
        }
        if kept != before {
            let _ = std::fs::write(&self.file, serde_json::to_vec(&kept).expect("sérialisable"));
            s.1 = kept;
        }
        s.1.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_that_windows_refuses_are_reported() {
        for n in ["a:b", "quoi ?", "CON", "con.txt", "Com1.log", "LPT¹", "fin.", "fin ", "a\tb", "x|y", "\"q\""] {
            assert!(impossible(n), "{n}");
        }
        for n in ["a.txt", "CONTRAT.pdf", "com.txt", "COM10", "lpt", "été (1).md", ".bashrc", "a'b", "nul-part"] {
            assert!(!impossible(n), "{n}");
        }
    }
}
