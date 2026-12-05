//! État de dispersion du Nœud dans `store.sqlite` (révision du 2026-12-05
//! de `protocols.dispersion-transactionnelle`) : une ligne par stripe de
//! données, stripe d'index et nœud de l'arbre ; seules les lignes modifiées
//! depuis la dernière sauvegarde sont écrites. L'ancien `dispersal.json` est
//! migré au premier chargement, puis renommé `dispersal.json.migre`.
//!
//! Copie de secours (`protocols.dispersion-transactionnelle#copie-secours`) :
//! quand la base refuse une sauvegarde, l'état exact est écrit dans
//! `dispersal.json` ; cette copie, plus récente que la base, est prise en
//! premier au démarrage, et effacée à la première sauvegarde réussie.
//! Surveillance de la base : `protocols.stockage-physique#surveillance-base`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection};
use s3m_core::symmetric_suite::hash_sha256;

use crate::dispersal_engine::{DispersalState, StripeRec, TreeNode};

const STRIPE: i64 = 0;
const INDEX: i64 = 1;
const NODE: i64 = 2;

type Key = (i64, String, String);

/// Dernier état écrit, par base : `(seq, empreinte)` par ligne.
#[derive(Default)]
struct Written {
    rows: HashMap<Key, (i64, [u8; 32])>,
    max_seq: HashMap<String, i64>,
}

static WRITTEN: Mutex<Option<HashMap<PathBuf, Written>>> = Mutex::new(None);

fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("store.sqlite")
}

fn json_path(data_dir: &Path) -> PathBuf {
    data_dir.join("dispersal.json")
}

fn open(data_dir: &Path) -> Result<Connection, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let c = Connection::open(db_path(data_dir)).map_err(|e| e.to_string())?;
    c.busy_timeout(std::time::Duration::from_secs(30))
        .map_err(|e| e.to_string())?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS dispersal_meta (
             name TEXT PRIMARY KEY,
             value BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS dispersal_rows (
             kind INTEGER NOT NULL,
             user TEXT NOT NULL,
             key TEXT NOT NULL,
             seq INTEGER NOT NULL,
             value BLOB NOT NULL,
             PRIMARY KEY (kind, user, key)
         );",
    )
    .map_err(|e| e.to_string())?;
    Ok(c)
}

fn has_meta(c: &Connection) -> Result<bool, String> {
    c.query_row("SELECT COUNT(*) FROM dispersal_meta WHERE name = 'state'", [], |r| r.get::<_, i64>(0))
        .map(|n| n > 0)
        .map_err(|e| e.to_string())
}

/// Un état de dispersion existe (base ou ancien fichier JSON).
pub fn exists(data_dir: &Path) -> bool {
    json_path(data_dir).exists()
        || (db_path(data_dir).exists() && open(data_dir).and_then(|c| has_meta(&c)).unwrap_or(false))
}

/// Clés uniques des stripes de données, même pour deux stripes identiques.
fn stripe_keys(stripes: &[StripeRec]) -> Vec<String> {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    stripes
        .iter()
        .map(|s| {
            let n = seen.entry(s.id.as_str()).or_default();
            *n += 1;
            if *n == 1 {
                s.id.clone()
            } else {
                format!("{}#{n}", s.id)
            }
        })
        .collect()
}

/// Lit l'état : `dispersal.json` d'abord (ancien format, ou copie de
/// secours plus récente que la base), recopié dans la base ; sinon la base.
/// `None` : aucun état.
pub fn load(data_dir: &Path) -> Result<Option<DispersalState>, String> {
    let json = json_path(data_dir);
    if let Ok(bytes) = std::fs::read(&json) {
        let mut st: DispersalState = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        // Base encore en échec : la copie reste, l'état est quand même rendu.
        if save(data_dir, &mut st).is_ok() {
            std::fs::rename(&json, json.with_extension("json.migre")).map_err(|e| e.to_string())?;
        }
        return Ok(Some(st));
    }
    let c = open(data_dir)?;
    if !has_meta(&c)? {
        return Ok(None);
    }
    let meta: Vec<u8> = c
        .query_row("SELECT value FROM dispersal_meta WHERE name = 'state'", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    let mut st: DispersalState = serde_json::from_slice(&meta).map_err(|e| e.to_string())?;
    let mut written = Written::default();
    {
        let mut q = c
            .prepare("SELECT kind, user, key, seq, value FROM dispersal_rows ORDER BY kind, user, seq")
            .map_err(|e| e.to_string())?;
        let rows = q
            .query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, Vec<u8>>(4)?))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (kind, user, key, seq, value) = row.map_err(|e| e.to_string())?;
            let u = st.users.entry(user.clone()).or_default();
            match kind {
                STRIPE => {
                    u.stripes.push(serde_json::from_slice(&value).map_err(|e| e.to_string())?);
                    let m = written.max_seq.entry(user.clone()).or_default();
                    *m = (*m).max(seq);
                }
                INDEX => u.index.push(serde_json::from_slice(&value).map_err(|e| e.to_string())?),
                NODE => {
                    let lvl = (seq >> 32) as usize;
                    while u.tree.levels.len() <= lvl {
                        u.tree.levels.push(Vec::new());
                    }
                    let n: TreeNode = serde_json::from_slice(&value).map_err(|e| e.to_string())?;
                    u.tree.levels[lvl].push(n);
                }
                _ => continue,
            }
            written.rows.insert((kind, user, key), (seq, hash_sha256(&value)));
        }
    }
    WRITTEN
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(db_path(data_dir), written);
    Ok(Some(st))
}

/// Dernier état écrit, relu de la base si ce processus ne l'a pas encore.
fn written_from(c: &Connection) -> Result<Written, String> {
    let mut w = Written::default();
    let mut q = c
        .prepare("SELECT kind, user, key, seq, value FROM dispersal_rows")
        .map_err(|e| e.to_string())?;
    let rows = q
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, Vec<u8>>(4)?))
        })
        .map_err(|e| e.to_string())?;
    for row in rows {
        let (kind, user, key, seq, value) = row.map_err(|e| e.to_string())?;
        if kind == STRIPE {
            let m = w.max_seq.entry(user.clone()).or_default();
            *m = (*m).max(seq);
        }
        w.rows.insert((kind, user, key), (seq, hash_sha256(&value)));
    }
    Ok(w)
}

/// Écrit l'état : les lignes changées seulement, en une transaction.
pub fn save(data_dir: &Path, st: &mut DispersalState) -> Result<(), String> {
    let mut c = open(data_dir)?;
    // Reste de l'état, sans les listes rangées ligne par ligne.
    let mut taken = Vec::new();
    for (user, u) in st.users.iter_mut() {
        taken.push((
            user.clone(),
            std::mem::take(&mut u.stripes),
            std::mem::take(&mut u.index),
            std::mem::take(&mut u.tree.levels),
        ));
    }
    let meta = serde_json::to_vec(&*st);
    for (user, stripes, index, levels) in taken {
        let u = st.users.get_mut(&user).expect("user present");
        u.stripes = stripes;
        u.index = index;
        u.tree.levels = levels;
    }
    let meta = meta.map_err(|e| e.to_string())?;

    let path = db_path(data_dir);
    let mut guard = WRITTEN.lock().unwrap();
    let all = guard.get_or_insert_with(HashMap::new);
    if !all.contains_key(&path) {
        all.insert(path.clone(), written_from(&c)?);
    }
    let w = all.get_mut(&path).unwrap();
    let mut next = Written { rows: HashMap::new(), max_seq: w.max_seq.clone() };
    let tx = c.transaction().map_err(|e| e.to_string())?;
    {
        let mut put = tx
            .prepare("INSERT OR REPLACE INTO dispersal_rows (kind, user, key, seq, value) VALUES (?1, ?2, ?3, ?4, ?5)")
            .map_err(|e| e.to_string())?;
        let mut write = |key: Key, seq: Option<i64>, value: Vec<u8>, next: &mut Written| -> Result<(), String> {
            let h = hash_sha256(&value);
            let seq = match seq {
                Some(s) => s,
                // Stripe de données : rang d'arrivée, stable.
                None => match w.rows.get(&key) {
                    Some((s, _)) => *s,
                    None => {
                        let m = next.max_seq.entry(key.1.clone()).or_default();
                        *m += 1;
                        *m
                    }
                },
            };
            if w.rows.get(&key) != Some(&(seq, h)) {
                put.execute(params![key.0, key.1, key.2, seq, value])
                    .map_err(|e| e.to_string())?;
            }
            next.rows.insert(key, (seq, h));
            Ok(())
        };
        for (user, u) in &st.users {
            for (key, s) in stripe_keys(&u.stripes).into_iter().zip(&u.stripes) {
                let v = serde_json::to_vec(s).map_err(|e| e.to_string())?;
                write((STRIPE, user.clone(), key), None, v, &mut next)?;
            }
            for (i, (key, s)) in stripe_keys(&u.index).into_iter().zip(&u.index).enumerate() {
                let v = serde_json::to_vec(s).map_err(|e| e.to_string())?;
                write((INDEX, user.clone(), key), Some(i as i64), v, &mut next)?;
            }
            for (lvl, nodes) in u.tree.levels.iter().enumerate() {
                for (pos, n) in nodes.iter().enumerate() {
                    let v = serde_json::to_vec(n).map_err(|e| e.to_string())?;
                    let seq = ((lvl as i64) << 32) | pos as i64;
                    write((NODE, user.clone(), n.uid.to_string()), Some(seq), v, &mut next)?;
                }
            }
        }
        let mut del = tx
            .prepare("DELETE FROM dispersal_rows WHERE kind = ?1 AND user = ?2 AND key = ?3")
            .map_err(|e| e.to_string())?;
        let gone: HashSet<&Key> = w.rows.keys().filter(|k| !next.rows.contains_key(*k)).collect();
        for k in gone {
            del.execute(params![k.0, k.1, k.2]).map_err(|e| e.to_string())?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO dispersal_meta (name, value) VALUES ('state', ?1)",
            params![meta],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    *w = next;
    Ok(())
}

/// Délai entre deux copies de secours tant que la base refuse l'état.
pub const FALLBACK_EVERY_S: u64 = 600;
/// Échecs continus au-delà desquels l'alerte est levée.
pub const SAVE_ALERT_AFTER_S: u64 = 300;

/// Santé des sauvegardes de l'état de dispersion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveHealth {
    /// Premier échec de la série en cours.
    pub failing_since: Option<u64>,
    pub last_error: String,
    /// Dernière copie de secours tentée, et son issue.
    pub fallback_at: Option<u64>,
    pub fallback_ok: Option<bool>,
    /// Corruption constatée par le contrôle quotidien : plus aucune
    /// écriture dans la base, copie de secours seulement.
    pub corrupt: Option<(u64, String)>,
    pub last_check: u64,
}

impl SaveHealth {
    /// Alerte « sauvegarde de l'état impossible » à lever.
    pub fn save_alert(&self, now: u64) -> bool {
        self.corrupt.is_none() && self.failing_since.is_some_and(|t| now >= t + SAVE_ALERT_AFTER_S)
    }
}

/// Écrit la copie de secours (atomique).
pub fn write_fallback(data_dir: &Path, st: &DispersalState) -> Result<(), String> {
    let json = json_path(data_dir);
    let tmp = json.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(st).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &json).map_err(|e| e.to_string())
}

/// Sauvegarde l'état ; en cas d'échec, copie de secours au premier échec,
/// puis au plus toutes les [`FALLBACK_EVERY_S`] (toujours si `force`).
pub fn persist(data_dir: &Path, st: &mut DispersalState, h: &mut SaveHealth, now: u64, force: bool) {
    let res = match &h.corrupt {
        Some(_) => Err("base du stockage corrompue".to_string()),
        None => save(data_dir, st),
    };
    match res {
        Ok(()) => {
            h.failing_since = None;
            h.last_error.clear();
            h.fallback_at = None;
            h.fallback_ok = None;
            let json = json_path(data_dir);
            if json.exists() {
                let _ = std::fs::remove_file(json);
            }
        }
        Err(e) => {
            h.last_error = e;
            let first = h.failing_since.is_none();
            h.failing_since.get_or_insert(now);
            if force || first || h.fallback_at.is_none_or(|t| now >= t + FALLBACK_EVERY_S) {
                h.fallback_ok = Some(write_fallback(data_dir, st).is_ok());
                h.fallback_at = Some(now);
            }
        }
    }
}

/// Contrôle d'intégrité rapide de la base, en lecture seule.
pub fn quick_check(data_dir: &Path) -> Result<(), String> {
    let c = Connection::open_with_flags(db_path(data_dir), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| e.to_string())?;
    c.busy_timeout(std::time::Duration::from_secs(60)).map_err(|e| e.to_string())?;
    let mut q = c.prepare("PRAGMA quick_check").map_err(|e| e.to_string())?;
    let rows: Vec<String> = q
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    if rows.len() == 1 && rows[0] == "ok" {
        Ok(())
    } else {
        Err(rows.into_iter().take(3).collect::<Vec<_>>().join(" ; "))
    }
}

/// Repère qui fait mettre la base de côté au prochain démarrage
/// (`protocols.stockage-physique#reconstruction-index`).
pub fn corrupt_marker(data_dir: &Path) -> PathBuf {
    data_dir.join("store.sqlite.corrompue")
}
