//! Mode dossier (`protocols.acces-applicatif#mode-dossier`), partie commune
//! à tous les systèmes : enregistrement d'un fichier modifié localement par
//! blocs, plan de mise à jour des fantômes d'un dossier, attente du calme
//! avant relecture. Les appels au système (Cloud Files sous Windows) sont
//! dans `cloud_folder`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::drive::{Drive, DriveError, Meta};

/// Taille des blocs comparés (celle des blocs du protocole).
pub const BLOCK: usize = 65_536;
/// Délai sans nouvelle écriture avant relecture d'un fichier modifié.
pub const QUIET_MS: u64 = 2_000;

/// Suite de `path` après le dossier `root`, casse indifférente ; `None` hors
/// de `root`. La coupe se fait dans le texte d'origine : certains caractères
/// (« İ », signe kelvin) changent de longueur en minuscules.
pub fn after_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let mut want = root.chars().flat_map(char::to_lowercase).peekable();
    let mut chars = path.chars();
    while want.peek().is_some() {
        for c in chars.next()?.to_lowercase() {
            if want.next() != Some(c) {
                return None;
            }
        }
    }
    let rest = chars.as_str();
    (rest.is_empty() || rest.starts_with('\\')).then_some(rest)
}

/// Enregistre le contenu `content` du fichier local `path` dans le lecteur :
/// création au besoin, puis seuls les blocs qui diffèrent sont écrits.
/// Renvoie `true` si quelque chose a changé.
pub fn apply_local_file(drive: &mut Drive, path: &str, content: &[u8]) -> Result<bool, DriveError> {
    let old_size = match drive.stat(path)? {
        Some(m) if m.is_dir => return Err(DriveError::IsADirectory),
        Some(m) => m.size,
        None => {
            drive.create(path, false)?;
            0
        }
    };
    let mut changed = false;
    for (i, chunk) in content.chunks(BLOCK).enumerate() {
        let off = (i * BLOCK) as u64;
        let same = off < old_size && drive.read(path, off, chunk.len())? == chunk;
        if !same {
            drive.write(path, off, chunk)?;
            changed = true;
        }
    }
    if old_size != content.len() as u64 {
        drive.set_size(path, content.len() as u64)?;
        changed = true;
    }
    Ok(changed)
}

/// Entrée locale d'un dossier déjà ouvert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    pub name: String,
    pub is_dir: bool,
    /// Fantôme géré et synchronisé (ni nouveau, ni modifié localement).
    pub in_sync: bool,
    pub size: u64,
    pub modified_at: u64,
}

/// Mise à jour des fantômes d'un dossier après un changement distant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshPlan {
    /// Absents localement : fantômes à créer.
    pub create: Vec<String>,
    /// Absents du lecteur et synchronisés : à retirer.
    pub remove: Vec<String>,
    /// Fichiers synchronisés dont la taille ou la date a changé : fantômes à
    /// remplacer (contenu local libéré).
    pub update: Vec<String>,
}

/// Compare le lecteur et le dossier local. Un élément créé ou modifié
/// localement et pas encore enregistré (`in_sync` faux) n'est jamais
/// retiré ni remplacé. Comparaison des noms sans casse, comme Windows.
pub fn plan_refresh(remote: &[(String, Meta)], local: &[LocalEntry]) -> RefreshPlan {
    let key = |n: &str| n.to_lowercase();
    let r: BTreeMap<String, (&String, &Meta)> =
        remote.iter().map(|(n, m)| (key(n), (n, m))).collect();
    let l: BTreeMap<String, &LocalEntry> = local.iter().map(|e| (key(&e.name), e)).collect();
    let mut plan = RefreshPlan::default();
    for (k, (name, _)) in &r {
        if !l.contains_key(k) {
            plan.create.push((*name).clone());
        }
    }
    for (k, e) in &l {
        if !e.in_sync {
            continue;
        }
        match r.get(k) {
            None => plan.remove.push(e.name.clone()),
            Some((_, m)) if !m.is_dir && !e.is_dir => {
                if m.size != e.size || m.modified_at != e.modified_at {
                    plan.update.push(e.name.clone());
                }
            }
            Some(_) => {}
        }
    }
    plan
}

/// Élément du dossier synchronisé tel que l'appareil le montrait, gardé d'un
/// lancement à l'autre : ce qui a changé pendant que le Connecteur était
/// fermé s'en déduit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    /// Numéro du fichier sur le disque : inchangé par un renommage.
    pub id: i64,
    pub is_dir: bool,
    /// Version de l'espace qu'il montrait.
    pub size: u64,
    pub modified_at: u64,
    /// Dossier dont le contenu a été montré.
    pub open: bool,
}

impl Known {
    /// L'espace en est toujours à la version que l'appareil montrait.
    pub fn is(&self, m: &Meta) -> bool {
        self.is_dir == m.is_dir && (m.is_dir || (self.size, self.modified_at) == (m.size, m.modified_at))
    }
}

/// Changements faits pendant que le Connecteur était fermé.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WhileClosed {
    /// `(ancien, nouveau)`, à appliquer dans cet ordre.
    pub renamed: Vec<(String, String)>,
    pub deleted: Vec<String>,
}

/// Compare ce que l'appareil montrait (`known`) et ce qui est sur le disque
/// (`disk` : chemin → numéro, 0 pour un fichier ordinaire). Seuls les cas sans
/// ambiguïté sont rendus : pour les autres (noms échangés, renommages en
/// chaîne), l'espace fait foi.
pub fn while_closed(known: &BTreeMap<String, Known>, disk: &BTreeMap<String, i64>) -> WhileClosed {
    let with_id = |p: &&String| known[*p].id != 0;
    let mut w = Walk {
        known,
        disk,
        by_id: disk.iter().filter(|(_, id)| **id != 0).map(|(p, id)| (*id, p)).collect(),
        known_by_id: known.keys().filter(with_id).map(|p| (known[p].id, p)).collect(),
        seen: BTreeSet::new(),
        gone: BTreeSet::new(),
        out: WhileClosed::default(),
    };
    for p in known.keys() {
        w.visit(p);
    }
    w.out
}

struct Walk<'a> {
    known: &'a BTreeMap<String, Known>,
    disk: &'a BTreeMap<String, i64>,
    by_id: HashMap<i64, &'a String>,
    known_by_id: HashMap<i64, &'a String>,
    seen: BTreeSet<&'a str>,
    gone: BTreeSet<String>,
    out: WhileClosed,
}

impl<'a> Walk<'a> {
    fn visit(&mut self, p: &'a str) {
        let Some(k) = self.known.get(p).filter(|k| k.id != 0) else {
            return;
        };
        if !self.seen.insert(p) {
            return;
        }
        // Un dossier avant son contenu, et avant ce qui y a été déplacé.
        let (known, disk) = (self.known, self.disk);
        for (i, _) in p.match_indices('/').skip(1) {
            if let Some((dir, _)) = known.get_key_value(&p[..i]) {
                self.visit(dir);
            }
        }
        let found = self.by_id.get(&k.id).copied();
        for (i, _) in found.into_iter().flat_map(|q| q.match_indices('/')).skip(1) {
            let host = disk.get(&found.expect("trouvé")[..i]).and_then(|id| self.known_by_id.get(id)).copied();
            if let Some(dir) = host {
                self.visit(dir);
            }
        }
        // Emplacement attendu, une fois ses dossiers parents renommés.
        let at = self.out.renamed.iter().fold(p.to_string(), |at, (from, to)| match at.strip_prefix(from.as_str()) {
            Some(rest) if rest.starts_with('/') => format!("{to}{rest}"),
            _ => at,
        });
        if disk.contains_key(&at) {
            return;
        }
        match found {
            Some(q) => {
                // Nom déjà pris avant : remplacé seulement si son ancien
                // fichier n'est plus nulle part.
                if known.get(q).is_none_or(|old| !self.by_id.contains_key(&old.id)) {
                    self.out.renamed.push((at, q.clone()));
                }
            }
            None => {
                let inside = at.match_indices('/').any(|(i, _)| self.gone.contains(&at[..i]));
                if !inside {
                    self.out.deleted.push(at.clone());
                    self.gone.insert(at);
                }
            }
        }
    }
}

/// Retire de l'espace `path`, supprimé pendant que le Connecteur était fermé,
/// sauf ce qui a changé ou s'est ajouté ailleurs entre-temps
/// (`protocols.write-queue#resolution-de-conflit`). Rend `true` si quelque
/// chose a été retiré.
pub fn remove_unchanged(drive: &mut Drive, known: &BTreeMap<String, Known>, path: &str) -> Result<bool, DriveError> {
    if unchanged(drive, known, path)? {
        drive.remove_tree(path)?;
        return Ok(true);
    }
    let mut any = false;
    if drive.stat(path)?.is_some_and(|m| m.is_dir) && known.get(path).is_some_and(|k| k.is_dir) {
        for (n, _) in drive.list(path)? {
            any |= remove_unchanged(drive, known, &format!("{path}/{n}"))?;
        }
    }
    Ok(any)
}

fn unchanged(drive: &mut Drive, known: &BTreeMap<String, Known>, path: &str) -> Result<bool, DriveError> {
    let (Some(m), Some(k)) = (drive.stat(path)?, known.get(path)) else {
        return Ok(false);
    };
    if !k.is(&m) {
        return Ok(false);
    }
    if k.is_dir && k.open {
        for (n, _) in drive.list(path)? {
            if !unchanged(drive, known, &format!("{path}/{n}"))? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Chemins signalés modifiés, relus après [`QUIET_MS`] sans nouvel
/// événement.
#[derive(Debug, Default)]
pub struct Debounce {
    seen: BTreeMap<String, u64>,
}

impl Debounce {
    pub fn touch(&mut self, path: &str, now_ms: u64) {
        self.seen.insert(path.to_string(), now_ms);
    }

    /// Chemins calmes depuis [`QUIET_MS`], retirés de l'attente.
    pub fn due(&mut self, now_ms: u64) -> Vec<String> {
        let ready: Vec<String> = self
            .seen
            .iter()
            .filter(|(_, t)| now_ms >= **t + QUIET_MS)
            .map(|(p, _)| p.clone())
            .collect();
        for p in &ready {
            self.seen.remove(p);
        }
        ready
    }
}

/// Bilan d'une libération d'espace (dossier synchronisé).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Freed {
    pub files: u64,
    pub bytes: u64,
    /// Fichiers gardés : pas encore en deux copies (« Libérer
    /// l'espace seulement si le fichier existe en deux copies »).
    pub kept: u64,
}
