//! Copies en cours de l'Explorateur (`deploiement.packaging#explorateur`) :
//! les morceaux reçus attendent à part, et le fichier prend sa place dans
//! l'espace d'un coup, une fois complet. Une synchronisation qui passe pendant
//! la copie n'envoie donc jamais de fichier incomplet, et un fichier remplacé
//! garde son contenu jusqu'au bout.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::drive::{Drive, DriveError};

/// Dossier des copies en cours, dans l'espace de travail du lecteur.
pub const DIR: &str = "uploads";
/// Copie sans nouveau morceau depuis cette durée : abandonnée.
const IDLE: Duration = Duration::from_secs(3600);
const INTERRUPTED: &str = "copie interrompue : recommencez l'envoi de ce fichier";

/// Fichier d'attente, effacé avec la copie sauf s'il a pris sa place.
struct Upload {
    file: PathBuf,
    size: u64,
    last: Instant,
}

impl Drop for Upload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

pub struct Uploads {
    dir: PathBuf,
    open: Mutex<(u64, HashMap<String, Upload>)>,
}

impl Uploads {
    /// Efface les copies laissées par le dernier arrêt.
    pub fn new(workspace: &Path) -> std::io::Result<Self> {
        let dir = workspace.join(DIR);
        let _ = std::fs::remove_dir_all(&dir);
        s3m_protocol::vault::private_dir(&dir)?;
        Ok(Self { dir, open: Default::default() })
    }

    /// Ajoute le morceau `data` à la copie de `path` ; `offset` nul : nouvelle
    /// copie ; `last` : fichier complet, mis en place. Rend la taille reçue.
    /// Tout refus abandonne la copie.
    pub fn write(&self, drive: &Mutex<Drive>, path: &str, offset: u64, data: &[u8], last: bool) -> Result<u64, String> {
        let text = |e: DriveError| match e {
            DriveError::IsADirectory => format!("{path} est un dossier"),
            e => e.to_string(),
        };
        let mut g = self.open.lock().unwrap();
        let (next, open) = &mut *g;
        // Sortie de la table : rangée de nouveau seulement si tout va bien.
        let mut u = match open.remove(path).filter(|_| offset > 0) {
            Some(u) if u.size == offset => u,
            None if offset == 0 => {
                open.retain(|_, u| u.last.elapsed() < IDLE);
                drive.lock().unwrap().can_place(path).map_err(text)?;
                *next += 1;
                let u = Upload { file: self.dir.join(format!("{next:08}")), size: 0, last: Instant::now() };
                std::fs::File::create(&u.file).map_err(|e| e.to_string())?;
                u
            }
            _ => return Err(INTERRUPTED.into()),
        };
        let mut f = std::fs::OpenOptions::new().append(true).open(&u.file).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        drop(f);
        u.size += data.len() as u64;
        u.last = Instant::now();
        let size = u.size;
        if last {
            drive.lock().unwrap().place_file(path, &u.file, None).map_err(text)?;
        } else {
            open.insert(path.to_owned(), u);
        }
        Ok(size)
    }

    /// Abandonne la copie de `path` ; le fichier existant n'est pas touché.
    pub fn cancel(&self, path: &str) {
        self.open.lock().unwrap().1.remove(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_left_by_the_last_stop_are_erased() {
        let dir = std::env::temp_dir().join(format!("s3m-uploads-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(DIR)).unwrap();
        std::fs::write(dir.join(DIR).join("00000001"), b"reste").unwrap();
        Uploads::new(&dir).unwrap();
        assert_eq!(std::fs::read_dir(dir.join(DIR)).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
