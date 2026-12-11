//! Journal des validations de racine — id `protocols.echange-blocs`
//! (§ CommitRoot durable). Réf. spec : docs/04-protocols/echange-blocs.md.
//!
//! L'état du Nœud n'est écrit sur disque que périodiquement. Un `CommitRoot`
//! accepté est donc d'abord ajouté à ce journal, écrit sur disque, avant la
//! réponse : un arrêt brutal ne fait jamais reculer la racine d'un
//! Utilisateur. Au démarrage, le journal est rejoué sur l'état chargé. À
//! chaque sauvegarde de l'état, le journal courant est mis de côté pendant
//! la capture, puis effacé une fois l'état écrit.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const CURRENT: &str = "roots.log";
const SEALED: &str = "roots.log.old";

/// Une validation acceptée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRecord {
    pub user: String,
    /// Racine remplacée (hex) : le rejeu n'applique que la suite exacte.
    pub base: String,
    pub root: String,
    /// Descripteur scellé fourni (hex) ; vide : aucun.
    pub seal: String,
    pub at: u64,
    /// `PeerId` (hex) de l'appareil qui l'a validée ; vide : inconnu
    /// (`protocols.historique-versions#blocage`).
    #[serde(default)]
    pub by: String,
}

/// Journal dans le répertoire de données du Nœud.
#[derive(Debug, Clone)]
pub struct RootLog {
    dir: PathBuf,
}

impl RootLog {
    pub fn new(dir: &Path) -> Self {
        Self { dir: dir.to_path_buf() }
    }

    /// Répertoire de données du Nœud.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Ajoute une validation et attend qu'elle soit sur disque.
    pub fn append(&self, r: &RootRecord) -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(CURRENT))?;
        let mut line = serde_json::to_vec(r).expect("sérialisable");
        line.push(b'\n');
        f.write_all(&line)?;
        f.sync_data()
    }

    /// Avant la capture de l'état : le journal courant est mis de côté
    /// (ajouté au précédent si une sauvegarde a échoué entre-temps).
    pub fn seal(&self) -> std::io::Result<()> {
        let cur = self.dir.join(CURRENT);
        if !cur.exists() {
            return Ok(());
        }
        let old = self.dir.join(SEALED);
        if old.exists() {
            let data = std::fs::read(&cur)?;
            let mut f = OpenOptions::new().append(true).open(&old)?;
            f.write_all(&data)?;
            f.sync_data()?;
            std::fs::remove_file(&cur)
        } else {
            std::fs::rename(&cur, &old)
        }
    }

    /// L'état capturé est écrit : le journal mis de côté ne sert plus.
    pub fn forget_sealed(&self) {
        let _ = std::fs::remove_file(self.dir.join(SEALED));
    }

    /// Validations à rejouer, dans l'ordre (une dernière ligne tronquée par
    /// un arrêt brutal est ignorée : sa validation n'a pas été confirmée).
    pub fn read_all(&self) -> Vec<RootRecord> {
        let mut out = Vec::new();
        for name in [SEALED, CURRENT] {
            let Ok(f) = std::fs::File::open(self.dir.join(name)) else { continue };
            for line in BufReader::new(f).lines() {
                let Ok(line) = line else { break };
                if let Ok(r) = serde_json::from_str::<RootRecord>(&line) {
                    out.push(r);
                }
            }
        }
        out
    }
}
