//! Page « Explorateur » du dashboard Connecteur : arborescence de l'espace,
//! création de dossiers, envoi et téléchargement de fichiers par morceaux,
//! déplacement, suppression. Partage et « garder sur cet appareil »
//! réutilisent les actions des pages Partages et Fichiers.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::daemon::Shared;
use crate::drive::SHARED_DIR;

/// Taille d'un morceau envoyé ou lu (octets) : sous la limite des requêtes
/// du dashboard une fois encodé en hexadécimal.
pub const CHUNK: usize = 512 * 1024;

fn text(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Chemin de l'espace normalisé (`/a/b`).
fn norm(p: &str) -> String {
    let parts: Vec<&str> = p.split('/').filter(|x| !x.is_empty()).collect();
    format!("/{}", parts.join("/"))
}

pub(crate) fn writable(p: &str) -> Result<(), String> {
    if p == "/" {
        return Err("la racine ne peut pas être modifiée".into());
    }
    if crate::keychain::hidden(p) {
        return Err("« .s3m » est réservé à S3m : choisissez un autre nom".into());
    }
    if p == SHARED_DIR {
        return Err("« .shared » est réservé aux partages reçus : choisissez un autre nom".into());
    }
    if p.starts_with(&format!("{SHARED_DIR}/")) {
        return Err("« .shared » est en lecture seule".into());
    }
    Ok(())
}

/// Modification enregistrée : synchronisation avec le Nœud.
fn changed(sh: &Arc<Shared>, path: &str, size: u64) {
    noted(sh, path, size);
    crate::daemon::sync_now(sh);
}

/// Modification notée sans synchroniser : import en cours (`"import": true`),
/// une seule synchronisation à la fin (`sync_now`), pas une par fichier.
fn noted(sh: &Arc<Shared>, path: &str, size: u64) {
    sh.scheduler
        .lock()
        .unwrap()
        .on_write(path, size, (sh.clock)());
}

fn importing(v: &Value) -> bool {
    v.get("import").and_then(Value::as_bool).unwrap_or(false)
}

/// Favori de l'Explorateur (`deploiement.packaging#favoris`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Favorite {
    pub chemin: String,
    pub nom: String,
    #[serde(default)]
    pub dossier: bool,
}

/// Fichier absent de l'appareil, Nœud et partenaires injoignables.
pub const OFFLINE_TEXT: &str = "Votre Nœud et ses partenaires sont injoignables, et ce fichier n'est pas sur cet appareil : il sera lisible à leur retour. Pour la prochaine fois, rendez vos fichiers importants disponibles hors connexion.";

/// Contenu distant illisible : Nœud injoignable et lecture de secours
/// impossible (aucun partenaire en ligne, ou échec récent). Avec des
/// partenaires en ligne, les fichiers sont reconstruits depuis la parité.
/// Partenaires pas encore sondés (début de panne) : la lecture est tentée
/// (`protocols.integrite-lecture#noeud-hors-ligne`).
pub fn remote_unreadable(sh: &Shared) -> bool {
    let h = sh.health.lock().unwrap().clone();
    if !crate::daemon::node_down(sh) {
        return false;
    }
    let none_online = h.partners_checked && !h.partners_online.is_some_and(|(online, _)| online > 0);
    none_online || sh.rescue.is_down()
}

/// Élément récemment envoyé ou téléchargé.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Recent {
    pub chemin: String,
    pub action: String,
    pub le: u64,
}

/// Éléments récents gardés.
pub const RECENTS: usize = 10;

fn store_path(sh: &Shared, f: &str) -> std::path::PathBuf {
    sh.config.data_dir.join(f)
}

pub fn favorites(sh: &Shared) -> Vec<Favorite> {
    std::fs::read(store_path(sh, "favoris.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_favorites(sh: &Shared, f: &[Favorite]) -> Result<(), String> {
    std::fs::write(store_path(sh, "favoris.json"), serde_json::to_vec_pretty(f).expect("sérialisable"))
        .map_err(|e| e.to_string())
}

/// Couleurs de dossier choisies dans l'Explorateur (chemin → couleur CSS).
pub fn colors(sh: &Shared) -> std::collections::BTreeMap<String, String> {
    std::fs::read(store_path(sh, "couleurs.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_colors(sh: &Shared, c: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    std::fs::write(store_path(sh, "couleurs.json"), serde_json::to_vec_pretty(c).expect("sérialisable"))
        .map_err(|e| e.to_string())
}

/// Couleur CSS acceptée : `#rgb` ou `#rrggbb`.
fn valid_color(c: &str) -> bool {
    let h = c.strip_prefix('#').unwrap_or("");
    (h.len() == 3 || h.len() == 6) && h.chars().all(|x| x.is_ascii_hexdigit())
}

pub fn recents(sh: &Shared) -> Vec<Recent> {
    std::fs::read(store_path(sh, "recents.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Mémorise un envoi ou un téléchargement (le plus récent en tête).
pub fn note_recent(sh: &Shared, chemin: &str, action: &str) {
    let mut r = recents(sh);
    r.retain(|x| x.chemin != chemin);
    r.insert(0, Recent { chemin: chemin.into(), action: action.into(), le: (sh.clock)() });
    r.truncate(RECENTS);
    let _ = std::fs::write(store_path(sh, "recents.json"), serde_json::to_vec_pretty(&r).expect("sérialisable"));
}

/// Dossier à ouvrir dans l'Explorateur pour un élément.
pub fn folder_of(chemin: &str, dossier: bool) -> String {
    if dossier {
        return chemin.to_string();
    }
    match chemin.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => chemin[..i].to_string(),
    }
}

/// Version passée désignée par son hash (`protocols.historique-versions`).
fn version_root(sh: &Arc<Shared>, id: &str) -> Result<crate::access::Root, String> {
    let find = |h: &crate::daemon::HistoryView| {
        h.versions
            .iter()
            .find(|v| hex::encode(v.hash) == id)
            .map(|v| v.root.clone())
    };
    // Dernières versions connues : lisibles sans le Nœud.
    let cached = crate::daemon::known_versions(sh).as_ref().and_then(find);
    let found = match cached {
        Some(r) => Some(r),
        None if crate::daemon::node_down(sh) => return Err(crate::daemon::HISTORY_OFFLINE.into()),
        None => find(&crate::daemon::read_versions(sh)?),
    };
    found
        .ok_or("version introuvable (purgée ou expirée)")?
        .ok_or_else(|| "version illisible : descripteur absent".to_string())
}

/// Copie `src` de la version `root` vers l'espace courant (dossier compris).
fn restore_from(
    d: &mut crate::drive::Drive,
    root: &crate::access::Root,
    src: &str,
) -> Result<u64, String> {
    let m = d
        .stat_at(root, src)
        .map_err(|e| e.to_string())?
        .ok_or("introuvable dans cette version")?;
    if m.is_dir {
        if d.stat(src).map_err(|e| e.to_string())?.is_none() {
            d.create(src, true).map_err(|e| e.to_string())?;
        }
        let mut n = 0;
        for (name, _) in d.list_at(root, src).map_err(|e| e.to_string())? {
            n += restore_from(d, root, &format!("{}/{name}", src.trim_end_matches('/')))?;
        }
        return Ok(n);
    }
    let data = d
        .read_at(root, src, 0, usize::MAX)
        .map_err(|e| e.to_string())?;
    match d.stat(src).map_err(|e| e.to_string())? {
        Some(c) if c.is_dir => return Err(format!("{src} est devenu un dossier")),
        Some(_) => d.set_size(src, 0).map_err(|e| e.to_string())?,
        None => d.create(src, false).map_err(|e| e.to_string())?,
    }
    if !data.is_empty() {
        d.write(src, 0, &data).map_err(|e| e.to_string())?;
    }
    Ok(1)
}

/// Réécrit `p` (dossier compris) : ses blocs sont chiffrés de nouveau avec
/// la clé maîtresse courante (`securite.incidents-compromissions#rotation-user`).
fn reencrypt(d: &mut crate::drive::Drive, p: &str) -> Result<u64, String> {
    // Déjà sous la nouvelle clé : rien à faire.
    let mut budget = usize::MAX;
    if !d.uses_old_key(p, &mut budget) {
        return Ok(0);
    }
    let m = d.stat(p).map_err(|e| e.to_string())?.ok_or("introuvable")?;
    if m.is_dir {
        let mut n = u64::from(d.rekey_empty_dir(p).map_err(|e| e.to_string())?);
        for (name, _) in d.list(p).map_err(|e| e.to_string())? {
            let c = format!("{}/{name}", p.trim_end_matches('/'));
            if writable(&c).is_ok() {
                n += reencrypt(d, &c)?;
            }
        }
        return Ok(n);
    }
    let data = d.read(p, 0, usize::MAX).map_err(|e| e.to_string())?;
    d.set_size(p, 0).map_err(|e| e.to_string())?;
    if !data.is_empty() {
        d.write(p, 0, &data).map_err(|e| e.to_string())?;
    }
    Ok(1)
}

/// Actions de l'explorateur ; `None` si le nom n'en est pas une.
pub fn action(sh: &Arc<Shared>, name: &str, v: &Value) -> Option<Result<Value, String>> {
    if !name.starts_with("explorer_") {
        return None;
    }
    let Some(drive) = sh.drive.clone() else {
        return Some(Err("accès aux fichiers non configuré".into()));
    };
    Some((|| match name {
        "explorer_list" if !text(v, "version").is_empty() => {
            let p = norm(&text(v, "chemin"));
            let root = version_root(sh, &text(v, "version"))?;
            let mut entries = drive
                .lock()
                .unwrap()
                .list_at(&root, &p)
                .map_err(|e| e.to_string())?;
            entries.sort_by(|a, b| {
                b.1.is_dir
                    .cmp(&a.1.is_dir)
                    .then(a.0.to_lowercase().cmp(&b.0.to_lowercase()))
            });
            Ok(json!({
                "chemin": p,
                "version": text(v, "version"),
                "lecture seule": true,
                "entrées": entries.iter().map(|(n, m)| json!({ "nom": n, "dossier": m.is_dir,
                    "taille": m.size, "modifié": m.modified_at, "lecture seule": true })).collect::<Vec<_>>(),
            }))
        }
        "explorer_versions" => {
            let p = norm(&text(v, "chemin"));
            // Nœud injoignable : dernières versions connues.
            let live = if crate::daemon::node_down(sh) { None } else { crate::daemon::read_versions(sh).ok() };
            let offline = live.is_none();
            let h = live
                .or_else(|| crate::daemon::known_versions(sh))
                .ok_or(crate::daemon::HISTORY_OFFLINE)?;
            let mut d = drive.lock().unwrap();
            let current = d.stat(&p).map_err(|e| e.to_string())?;
            let mut rows = Vec::new();
            // Chaque version comparée à la précédente (plus ancienne) : ce
            // qu'elle a ajouté, supprimé, modifié. La plus récente vient de
            // l'actuelle.
            let split = |c: Option<(u64, u64, u64)>| (c.map(|c| c.0), c.map(|c| c.1), c.map(|c| c.2));
            let readable: Vec<(&crate::daemon::Version, crate::access::Root)> = h
                .versions
                .iter()
                .filter_map(|v| v.root.clone().map(|r| (v, r)))
                .collect();
            let current_root = d.root();
            let is_dir = current.map(|m| m.is_dir).unwrap_or(true);
            if is_dir {
                if let Some((_, newest)) = readable.first() {
                    let (a, s, m) = split(d.diff_at(newest, &current_root, &p));
                    rows.push(json!({ "version": Value::Null, "du": readable[0].0.replaced_at,
                        "actuelle": true, "dossier": true, "ajouts": a, "suppressions": s, "modifications": m }));
                }
            }
            for (i, (ver, root)) in readable.iter().enumerate() {
                let found = d.stat_at(root, &p);
                // Dossiers de cette version absents de l'appareil et
                // injoignables : montrée, sans action possible.
                if found.is_err() {
                    rows.push(json!({ "version": hex::encode(ver.hash), "du": ver.valid_from,
                        "remplacée le": ver.replaced_at, "dossier": is_dir, "indisponible": true }));
                }
                if let Ok(Some(m)) = found {
                    let counts = match (m.is_dir, readable.get(i + 1)) {
                        (true, Some((_, older))) => {
                            let (a, s, md) = split(d.diff_at(older, root, &p));
                            json!([a, s, md])
                        }
                        _ => Value::Null,
                    };
                    rows.push(json!({ "version": hex::encode(ver.hash), "du": ver.valid_from,
                        "remplacée le": ver.replaced_at, "dossier": m.is_dir, "taille": m.size,
                        "modifié": m.modified_at,
                        "ajouts": counts.get(0), "suppressions": counts.get(1), "modifications": counts.get(2) }));
                }
            }
            Ok(json!({ "chemin": p, "actuelle": current.map(|m| json!({ "taille": m.size, "modifié": m.modified_at })),
                "versions": rows, "conservation (jours)": h.retention_s / 86_400,
                "hors ligne": offline, "relevées le": h.at }))
        }
        "explorer_favorite" => {
            let p = norm(&text(v, "chemin"));
            let mut f = favorites(sh);
            let on = !f.iter().any(|x| x.chemin == p);
            if on {
                let dossier = drive.lock().unwrap().stat(&p).ok().flatten().is_some_and(|m| m.is_dir);
                let nom = p.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("Mon espace").to_string();
                f.push(Favorite { chemin: p.clone(), nom, dossier });
            } else {
                f.retain(|x| x.chemin != p);
            }
            save_favorites(sh, &f)?;
            Ok(json!({ "ok": true, "favori": on, "message": if on { "Ajouté aux favoris" } else { "Retiré des favoris" } }))
        }
        "explorer_color" => {
            let p = norm(&text(v, "chemin"));
            let c = text(v, "couleur");
            let mut all = colors(sh);
            if c.is_empty() {
                all.remove(&p);
            } else if valid_color(&c) {
                all.insert(p, c.to_lowercase());
            } else {
                return Err("couleur invalide".into());
            }
            save_colors(sh, &all)?;
            Ok(json!({ "ok": true, "message": if c.is_empty() { "Couleur retirée" } else { "Couleur du dossier enregistrée" } }))
        }
        "explorer_shares" => {
            let p = norm(&text(v, "chemin"));
            let contacts = sh.contacts.lock().unwrap().clone();
            let s = sh.shares.lock().unwrap();
            let rows: Vec<Value> = s
                .given
                .iter()
                .filter(|g| g.path == p && !g.revoked)
                .map(|g| json!({ "id": g.id,
                    "pour": g.recipient.as_ref().map(|r| contacts.display(r)).unwrap_or_else(|| "Lien public".into()),
                    "lien public": g.recipient.is_none(),
                    "créé le": g.created_at, "expire le": g.expires_at,
                    "état": match &g.last_error { Some(e) => format!("erreur : {e}"), None if g.seq == 0 => "publication en cours".into(), None => "actif".into() } }))
                .collect();
            Ok(json!({ "chemin": p, "partages": rows }))
        }
        "explorer_fav_rename" => {
            let p = norm(&text(v, "chemin"));
            let nom = text(v, "nom");
            let mut f = favorites(sh);
            let x = f.iter_mut().find(|x| x.chemin == p).ok_or("favori introuvable")?;
            x.nom = if nom.is_empty() { p.rsplit('/').next().unwrap_or("").to_string() } else { nom };
            save_favorites(sh, &f)?;
            Ok(json!({ "ok": true, "message": "Favori renommé" }))
        }
        "explorer_fav_remove" => {
            let p = norm(&text(v, "chemin"));
            let mut f = favorites(sh);
            f.retain(|x| x.chemin != p);
            save_favorites(sh, &f)?;
            Ok(json!({ "ok": true, "message": "Retiré des favoris" }))
        }
        "explorer_reencrypt" => {
            let p = norm(&text(v, "chemin"));
            if p != "/" {
                writable(&p)?;
            }
            let mut d = drive.lock().unwrap();
            if d.key_version() <= crate::drive::KEY_VERSION {
                return Err("aucun changement d'identité : rien à rechiffrer".into());
            }
            let n = reencrypt(&mut d, &p)?;
            drop(d);
            if n == 0 {
                return Ok(json!({ "ok": true, "message": "Déjà protégé par la nouvelle clé : rien à rechiffrer" }));
            }
            changed(sh, &p, 0);
            Ok(json!({ "ok": true, "message": format!("{n} fichier(s) rechiffré(s) avec la nouvelle clé (envoi en cours)") }))
        }
        "explorer_restore_all" => {
            let root = version_root(sh, &text(v, "version"))?;
            drive
                .lock()
                .unwrap()
                .restore_root(root)
                .map_err(|e| e.to_string())?;
            *sh.history.lock().unwrap() = None;
            Ok(json!({ "ok": true, "message": "Tout votre espace est revenu à cette version ; la version précédente reste dans l'historique." }))
        }
        "explorer_restore" => {
            let p = norm(&text(v, "chemin"));
            writable(&p)?;
            let root = version_root(sh, &text(v, "version"))?;
            let n = restore_from(&mut drive.lock().unwrap(), &root, &p)?;
            changed(sh, &p, 0);
            Ok(json!({ "ok": true, "message": format!("{p} restauré ({n} fichier(s))") }))
        }
        "explorer_list" => {
            let p = norm(&text(v, "chemin"));
            let mut d = drive.lock().unwrap();
            let listed = d.list(&p);
            drop(d);
            let mut entries = listed.map_err(|e| {
                if sh.health.lock().unwrap().files_missing {
                    crate::daemon::FILES_MISSING.to_string()
                } else {
                    e.to_string()
                }
            })?;
            entries.sort_by(|a, b| {
                b.1.is_dir
                    .cmp(&a.1.is_dir)
                    .then(a.0.to_lowercase().cmp(&b.0.to_lowercase()))
            });
            let keep = sh.keep_offline.lock().unwrap().clone();
            let folder = crate::daemon::access_mode(&sh.config) == "dossier";
            let kept = |path: &str| {
                keep.iter().any(|k| {
                    let k = k.trim_end_matches('/');
                    path.eq_ignore_ascii_case(k)
                        || path
                            .to_lowercase()
                            .starts_with(&format!("{}/", k.to_lowercase()))
                })
            };
            let pseudos = sh.contacts.lock().unwrap().pseudos();
            // Trousseau des anciennes clés : jamais montré ni modifiable ici.
            let entries = crate::keychain::shown(&p, entries);
            let favs: Vec<String> = favorites(sh).into_iter().map(|f| f.chemin).collect();
            let tints = colors(sh);
            let shared: Vec<String> = sh
                .shares
                .lock()
                .unwrap()
                .given
                .iter()
                .filter(|g| !g.revoked)
                .map(|g| g.path.clone())
                .collect();
            let pseudo = sh.names.lock().unwrap().pseudo.clone();
            // Nœud injoignable : fichiers absents de cet appareil signalés.
            let offline = remote_unreadable(sh);
            let local: Vec<bool> = {
                let mut d = drive.lock().unwrap();
                entries
                    .iter()
                    .map(|(n, m)| !offline || m.is_dir || d.is_local(&format!("{}/{n}", p.trim_end_matches('/'))))
                    .collect()
            };
            let reencrypt = drive.lock().unwrap().key_version() > crate::drive::KEY_VERSION;
            // Éléments encore protégés par l'ancienne clé (compromise).
            let old: Vec<bool> = if reencrypt {
                let mut d = drive.lock().unwrap();
                entries
                    .iter()
                    .map(|(n, _)| {
                        let mut budget = 2_000;
                        d.uses_old_key(&format!("{}/{n}", p.trim_end_matches('/')), &mut budget)
                    })
                    .collect()
            } else {
                vec![false; entries.len()]
            };
            Ok(json!({
                "chemin": p,
                "pseudo": pseudo,
                "contacts": pseudos,
                "rechiffrer": reencrypt,
                "éléments à l'ancienne clé": old.iter().filter(|x| **x).count(),
                "mode dossier": folder,
                "lecture seule": writable(&p).is_err() && p != "/",
                "hors ligne": offline,
                "entrées": entries.iter().zip(&old).zip(&local).map(|(((n, m), o), l)| {
                    let full = format!("{}/{n}", p.trim_end_matches('/'));
                    json!({ "nom": n, "dossier": m.is_dir, "taille": m.size,
                            "indisponible": !l,
                            "modifié": m.modified_at, "gardé": kept(&full),
                            "ancienne clé": o,
                            "favori": favs.contains(&full),
                            "partages": shared.iter().filter(|s| **s == full).count(),
                            "couleur": tints.get(&full),
                            "buckets s3": crate::s3_api::buckets_of(sh, &full),
                            "lecture seule": writable(&full).is_err() })
                }).collect::<Vec<_>>(),
            }))
        }
        "explorer_mkdir" => {
            let p = norm(&text(v, "chemin"));
            writable(&p)?;
            drive
                .lock()
                .unwrap()
                .create(&p, true)
                .map_err(|e| e.to_string())?;
            if importing(v) {
                noted(sh, &p, 0);
            } else {
                changed(sh, &p, 0);
            }
            Ok(json!({ "ok": true, "message": format!("Dossier {p} créé") }))
        }
        "explorer_write" => {
            let p = norm(&text(v, "chemin"));
            writable(&p)?;
            let offset = v.get("offset").and_then(|x| x.as_u64()).unwrap_or(0);
            let data = hex::decode(text(v, "données")).map_err(|_| "données invalides")?;
            let last = v.get("fin").and_then(|x| x.as_bool()).unwrap_or(false);
            let mut d = drive.lock().unwrap();
            if offset == 0 {
                // Nouveau fichier, ou remplacement d'un fichier existant.
                match d.stat(&p).map_err(|e| e.to_string())? {
                    Some(m) if m.is_dir => return Err(format!("{p} est un dossier")),
                    Some(_) => d.set_size(&p, 0).map_err(|e| e.to_string())?,
                    None => d.create(&p, false).map_err(|e| e.to_string())?,
                }
            }
            if !data.is_empty() {
                d.write(&p, offset, &data).map_err(|e| e.to_string())?;
            }
            drop(d);
            let size = offset + data.len() as u64;
            if last {
                if importing(v) {
                    noted(sh, &p, size);
                } else {
                    changed(sh, &p, size);
                }
                note_recent(sh, &p, "envoyé");
            }
            Ok(json!({ "ok": true, "taille": size }))
        }
        "explorer_read" => {
            let p = norm(&text(v, "chemin"));
            let offset = v.get("offset").and_then(|x| x.as_u64()).unwrap_or(0);
            let version = text(v, "version");
            // Nœud injoignable et contenu absent : refus immédiat (pas
            // d'attente bloc après bloc).
            let offline = || version.is_empty() && remote_unreadable(sh) && !drive.lock().unwrap().is_local(&p);
            if offset == 0 && offline() {
                return Err(OFFLINE_TEXT.into());
            }
            let data = if version.is_empty() {
                drive.lock().unwrap().read(&p, offset, CHUNK)
            } else {
                let root = version_root(sh, &version)?;
                drive.lock().unwrap().read_at(&root, &p, offset, CHUNK)
            };
            // Lecture de secours tentée en vain : même explication.
            let data = data.map_err(|e| if offline() { OFFLINE_TEXT.into() } else { e.to_string() })?;
            if offset == 0 && version.is_empty() {
                // `affichage` : montré dans la page, rien n'est enregistré.
                let shown = v.get("affichage").and_then(|x| x.as_bool()).unwrap_or(false);
                note_recent(sh, &p, if shown { "affiché" } else { "téléchargé" });
            }
            Ok(json!({ "données": hex::encode(&data), "fin": data.len() < CHUNK }))
        }
        "explorer_move" => {
            let from = norm(&text(v, "de"));
            let to = norm(&text(v, "vers"));
            writable(&from)?;
            writable(&to)?;
            if to == from || to.starts_with(&format!("{from}/")) {
                return Err("un dossier ne peut pas être déplacé dans lui-même".into());
            }
            let dir = match to.rfind('/') {
                Some(0) | None => "/".to_string(),
                Some(i) => to[..i].to_string(),
            };
            let mut dr = drive.lock().unwrap();
            match dr.stat(&dir).map_err(|e| e.to_string())? {
                None => return Err(format!("le dossier de destination {dir} n'existe pas")),
                Some(m) if !m.is_dir => return Err(format!("{dir} n'est pas un dossier")),
                Some(_) => {}
            }
            dr.rename(&from, &to, false).map_err(|e| e.to_string())?;
            drop(dr);
            // Couleurs de dossier : suivent l'élément déplacé.
            let mut tints = colors(sh);
            let moved: Vec<(String, String)> = tints
                .iter()
                .filter(|(k, _)| **k == from || k.starts_with(&format!("{from}/")))
                .map(|(k, c)| (k.clone(), c.clone()))
                .collect();
            if !moved.is_empty() {
                for (k, c) in moved {
                    tints.remove(&k);
                    tints.insert(format!("{to}{}", &k[from.len()..]), c);
                }
                let _ = save_colors(sh, &tints);
            }
            crate::s3_api::moved(sh, &from, Some(&to))?;
            changed(sh, &to, 0);
            Ok(json!({ "ok": true, "message": format!("{from} → {to}") }))
        }
        "explorer_delete" => {
            let p = norm(&text(v, "chemin"));
            writable(&p)?;
            drive.lock().unwrap().remove_tree(&p).map_err(|e| e.to_string())?;
            crate::s3_api::moved(sh, &p, None)?;
            changed(sh, &p, 0);
            Ok(json!({ "ok": true, "message": format!("{p} supprimé") }))
        }
        other => Err(format!("action inconnue : {other}")),
    })())
}
