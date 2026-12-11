//! Stockage local du Connecteur (`deploiement.packaging#stockage-local`,
//! `#cache-local`) : réglages du cache des blocs, place occupée par
//! catégorie, « Vider le cache », suppression des identités archivées,
//! anciennes configurations effacées après un nouveau rattachement.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::daemon::{human_bytes, identity_number, Config, Shared};

/// Élagage des blocs de répertoire hors de l'arborescence courante : au plus
/// toutes les 6 h.
const PRUNE_EVERY_S: u64 = 6 * 3600;
/// Taille maximale du cache : bornes acceptées (Gio).
const MIN_GIB: f64 = 0.25;
const MAX_GIB: f64 = 1_000_000.0;

#[derive(Default)]
pub struct State {
    pruned_at: u64,
    set_aside_done: bool,
}

/// Emplacement du cache des blocs : réglé, sinon `data\workspace\cache`.
pub fn cache_dir(c: &Config) -> PathBuf {
    c.cache_dir.clone().unwrap_or_else(|| default_cache_dir(c))
}

fn default_cache_dir(c: &Config) -> PathBuf {
    c.data_dir.join("workspace").join("cache")
}

/// Taille d'un dossier (liens non suivis).
pub fn dir_size(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
    if m.is_file() {
        return m.len();
    }
    if !m.is_dir() {
        return 0;
    }
    std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| dir_size(&e.path())).sum()
}

/// Dossier de l'identité et dossier de l'application.
fn dirs(c: &Config) -> Option<(PathBuf, PathBuf)> {
    let src = c.source.as_deref()?;
    let dir = src.parent()?.to_path_buf();
    let app = match identity_number(src) {
        Some(_) => dir.parent()?.parent()?.to_path_buf(),
        None => dir.clone(),
    };
    Some((dir, app))
}

/// Ancienne configuration mise de côté par un changement de Nœud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    pub stamp: String,
    pub data: PathBuf,
    pub config: PathBuf,
    pub bytes: u64,
    /// Modifications pas encore envoyées : gardée.
    pub pending: bool,
}

/// Données gardant des modifications pas encore envoyées (journal, copies
/// locales, blocs non dispersés, dépôt d'urgence).
fn has_pending(data: &Path) -> bool {
    let ws = data.join("workspace");
    let journal_changes = std::fs::read(ws.join("journal.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|j| j.get("changes").and_then(Value::as_object).map(|m| !m.is_empty()))
        .unwrap_or(false);
    let non_empty = |p: PathBuf| std::fs::read_dir(p).map(|mut r| r.next().is_some()).unwrap_or(false);
    journal_changes || non_empty(ws.join("files")) || non_empty(ws.join("emergency")) || non_empty(data.join("unsent"))
}

/// Anciennes configurations (`data.<horodatage>`, `connector.<horodatage>.json`).
pub fn set_aside_list(dir: &Path) -> Vec<SetAside> {
    let mut out: Vec<SetAside> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let stamp = name.strip_prefix("data.")?;
            (!stamp.is_empty() && stamp.chars().all(|c| c.is_ascii_digit()) && e.path().is_dir()).then(|| SetAside {
                stamp: stamp.to_string(),
                data: e.path(),
                config: dir.join(format!("connector.{stamp}.json")),
                bytes: dir_size(&e.path()),
                pending: has_pending(&e.path()),
            })
        })
        .collect();
    out.sort_by(|a, b| a.stamp.cmp(&b.stamp));
    out
}

/// Après un rattachement réussi : anciennes configurations sans
/// modification en attente effacées ; rend `(effacées, octets, gardées)`.
pub fn purge_set_aside(dir: &Path) -> (usize, u64, usize) {
    let (mut n, mut bytes, mut kept) = (0, 0, 0);
    for s in set_aside_list(dir) {
        if s.pending {
            kept += 1;
            continue;
        }
        if std::fs::remove_dir_all(&s.data).is_ok() {
            let _ = std::fs::remove_file(&s.config);
            n += 1;
            bytes += s.bytes;
        }
    }
    (n, bytes, kept)
}

/// Tour périodique : anciennes configurations (une fois connecté), blocs
/// gardés épinglés, index du cache écrit, répertoires élagués.
pub async fn tick(sh: &Shared, connected: bool, now: u64) {
    if connected && !sh.local_storage.lock().unwrap().set_aside_done {
        sh.local_storage.lock().unwrap().set_aside_done = true;
        if let Some((dir, _)) = dirs(&sh.config) {
            let (n, bytes, kept) = purge_set_aside(&dir);
            if n > 0 {
                eprintln!("{}", s3m_protocol::i18n::tr(&format!("anciennes configurations effacées : {n} ({})", human_bytes(bytes))));
            }
            if kept > 0 {
                eprintln!("{}", s3m_protocol::i18n::tr(&format!("anciennes configurations gardées (modifications pas encore envoyées) : {kept}")));
            }
        }
    }
    let Some(d) = sh.drive.clone() else { return };
    let prune = connected && {
        let mut st = sh.local_storage.lock().unwrap();
        let due = now.saturating_sub(st.pruned_at) >= PRUNE_EVERY_S;
        if due {
            st.pruned_at = now;
        }
        due
    };
    let keep = sh.keep_offline.lock().unwrap().clone();
    let pin = crate::daemon::access_mode(&sh.config) != "dossier";
    let _ = tokio::task::spawn_blocking(move || {
        if pin {
            d.lock().unwrap().pin_offline(&keep);
        }
        if prune {
            d.lock().unwrap().prune_dir_blocks();
        }
        d.lock().unwrap().block_cache().flush();
    })
    .await;
}

fn row(cat: &str, place: &Path, bytes: u64) -> Value {
    json!({ "catégorie": cat, "emplacement": place.display().to_string(), "taille": human_bytes(bytes) })
}

/// Section « stockage local » (Paramètres).
pub fn status(sh: &Shared) -> Value {
    let mut rows = Vec::new();
    let mut notes = Vec::new();
    let c = &sh.config;
    match sh.drive.as_ref().map(|d| d.lock().unwrap().block_cache().stats()) {
        Some(s) => {
            rows.push(json!({ "catégorie": "cache des blocs", "emplacement": s.dir.display().to_string(),
                "taille": format!("{} / {}", human_bytes(s.total_bytes), human_bytes(s.max_bytes)) }));
            if s.over() {
                notes.push(format!(
                    "Les éléments gardés hors connexion et les dossiers occupent {} dans le cache, plus que sa taille maximale ({}) : rien n'est retiré. Augmentez la taille maximale ou gardez moins d'éléments.",
                    human_bytes(s.protected_bytes),
                    human_bytes(s.max_bytes)
                ));
            }
        }
        None => rows.push(row("cache des blocs", &cache_dir(c), dir_size(&cache_dir(c)))),
    }
    let ws = c.data_dir.join("workspace");
    rows.push(row(
        "modifications pas encore envoyées",
        &c.data_dir,
        dir_size(&ws.join("files")) + dir_size(&c.data_dir.join("unsent")),
    ));
    rows.push(row("écriture d'urgence", &ws.join("emergency"), dir_size(&ws.join("emergency"))));
    if let Some((dir, app)) = dirs(c) {
        for s in set_aside_list(&dir) {
            let mut r = row("ancienne configuration", &s.data, s.bytes);
            if s.pending {
                r["état"] = json!("gardée : modifications pas encore envoyées");
            }
            rows.push(r);
        }
        for (n, d) in crate::identities::list(&app) {
            if d != dir {
                let mut r = row("autre identité", &d, dir_size(&d));
                r["identité"] = json!(n.to_string());
                rows.push(r);
            }
        }
        for a in crate::identities::archived(&app) {
            let mut r = row("identité archivée", &a.dir, dir_size(&a.dir));
            r["identité"] = json!(a.label());
            r["_actions"] = json!([{ "nom": "purge_archived_identity", "libellé": "Supprimer définitivement", "style": "danger",
                "valeurs": { "dossier": a.dir.display().to_string() },
                "confirmer": "Supprimer définitivement cette identité de cet appareil, phrase de récupération comprise ? Seule la phrase notée permettra ensuite de retrouver ses données ; sans appareil connecté, ses entrées dans l'annuaire expirent au bout de 6 mois." }]);
            rows.push(r);
        }
    }
    let mut v = json!({ "_contenu": rows });
    if !notes.is_empty() {
        v["_note"] = json!(notes.join(" "));
    }
    v
}

/// Formulaires des Paramètres (onglet « Stockage local »).
pub fn forms(sh: &Shared) -> Vec<Value> {
    let c = &sh.config;
    let (dir, max) = match sh.drive.as_ref().map(|d| d.lock().unwrap().block_cache().stats()) {
        Some(s) => (s.dir, s.max_bytes),
        None => (cache_dir(c), c.cache_max_bytes),
    };
    let gib = max as f64 / f64::from(1u32 << 30);
    vec![
        json!({ "nom": "set_cache", "titre": "Configuration — Stockage local", "libellé": "Enregistrer le cache",
            "champs": ["emplacement du cache", "taille maximale du cache (Gio)"],
            "types": { "emplacement du cache": "chemin", "taille maximale du cache (Gio)": "number" },
            "valeurs": { "emplacement du cache": dir.display().to_string(), "taille maximale du cache (Gio)": (gib * 100.0).round() / 100.0 },
            "aide": {
                "emplacement du cache": "Dossier où S3m garde les blocs reçus de votre Nœud, chiffrés (rien de lisible). Vide : emplacement par défaut. Un nouvel emplacement reçoit les éléments gardés hors connexion ; le reste du cache est vidé.",
                "taille maximale du cache (Gio)": "Au-delà, les blocs les moins récemment lus sont retirés (ils seront relus chez votre Nœud). Les éléments gardés hors connexion ne sont jamais retirés.",
            } }),
        json!({ "nom": "clear_cache", "titre": "Configuration — Stockage local", "libellé": "Vider le cache", "style": "secondary",
            "champs": [], "confirmer": "Vider le cache des blocs ? Les éléments gardés hors connexion et vos modifications pas encore envoyées restent ; le reste sera relu chez votre Nœud." }),
    ]
}

/// Actions du stockage local ; `None` si l'action n'en est pas une.
pub fn action(sh: &Shared, name: &str, v: &Value) -> Option<Result<Value, String>> {
    Some(match name {
        "set_cache" => set_cache(sh, v),
        "clear_cache" => {
            let d = sh.drive.clone()?;
            let freed = d.lock().unwrap().clear_cache();
            Ok(json!({ "ok": true, "message": format!("Cache vidé : {} libérés", human_bytes(freed)) }))
        }
        "purge_archived_identity" => purge_archived(sh, v),
        _ => return None,
    })
}

fn set_cache(sh: &Shared, v: &Value) -> Result<Value, String> {
    let c = &sh.config;
    let text = v.get("emplacement du cache").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let dir = if text.is_empty() { default_cache_dir(c) } else { PathBuf::from(&text) };
    if !dir.is_absolute() {
        return Err("emplacement du cache : chemin complet attendu (ex. D:\\S3m\\cache)".into());
    }
    let raw = v.get("taille maximale du cache (Gio)");
    let gib = raw
        .and_then(Value::as_f64)
        .or_else(|| raw.and_then(Value::as_str).and_then(|s| s.trim().replace(',', ".").parse().ok()))
        .filter(|g: &f64| g.is_finite() && (MIN_GIB..=MAX_GIB).contains(g))
        .ok_or("taille maximale du cache : au moins 0,25 Gio")?;
    let max = (gib * f64::from(1u32 << 30)) as u64;
    if let Some(d) = sh.drive.clone() {
        let cache = d.lock().unwrap().block_cache();
        cache.relocate(&dir).map_err(|e| format!("emplacement du cache : {e}"))?;
        cache.set_max(max);
    }
    let default = same(&dir, &default_cache_dir(c));
    crate::daemon::write_config_key(sh, "cache_dir", if default { Value::Null } else { json!(dir.display().to_string()) })?;
    crate::daemon::write_config_key(sh, "cache_max_bytes", json!(max))?;
    Ok(json!({ "ok": true, "message": format!("Cache des blocs : {}, {} au plus", dir.display(), human_bytes(max)) }))
}

fn same(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

fn purge_archived(sh: &Shared, v: &Value) -> Result<Value, String> {
    let (_, app) = dirs(&sh.config).ok_or("dossier de l'application inconnu")?;
    let dir = PathBuf::from(v.get("dossier").and_then(Value::as_str).unwrap_or(""));
    crate::identities::purge(&app, &dir)?;
    Ok(json!({ "ok": true, "message": "Identité archivée supprimée de cet appareil" }))
}
