//! Audit de la dispersion — id `securite.audit-dispersion`, partie
//! connector. Réf. spec : docs/05-securite/audit-dispersion.md.
//!
//! - Contrôle du catalogue (24 h par défaut) : catalogue publié, lisible, au
//!   nom de l'Utilisateur et de son Nœud ; stripes bien formés ; blocs
//!   anciens (présents dans la version d'il y a plus que le délai toléré et
//!   dans la version courante) tous dispersés.
//! - Contrôle des fragments (6 h, 8 fragments par défaut) : fragment de
//!   parité recalculé depuis les k blocs de données (hash du catalogue
//!   vérifié), puis `Challenge` au partenaire indiqué, sous l'autorisation
//!   de secours.
//! - Verdict pour l'Utilisateur seul : rien n'est envoyé au Nœud.

use std::collections::HashSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use s3m_core::erasure::{check_parity_placement, encode_parity, padding_block};
use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::dispersal::{PartnerDesc, StripeDesc};
use s3m_protocol::exchange::Refusal;

use crate::daemon::Shared;
use crate::exchange::ExchangeError;
use crate::fs::BlockHash;
use crate::rescue::Catalog;

/// Coefficient de redondance (parité = coef×k), constante du protocole.
const COEF: usize = 3;
/// Délai d'un challenge ou d'une lecture de bloc.
const TIMEOUT_S: u64 = 10;
/// Premier audit après le démarrage (sans audit enregistré).
const FIRST_AFTER_S: u64 = 600;
/// Fichier de l'état de l'audit (dossier de l'identité).
const FILE: &str = "audit-dispersion.json";

// ------------------------------------------------------------- réglages

pub const CATALOG_EVERY_S: u64 = 86_400;
pub const FRAGMENTS_EVERY_S: u64 = 21_600;
pub const SAMPLE: usize = 8;
pub const TOLERANCE_S: u64 = 86_400;

/// Réglages de l'audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub catalog_every_s: u64,
    pub fragments_every_s: u64,
    pub sample: usize,
    pub tolerance_s: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            catalog_every_s: CATALOG_EVERY_S,
            fragments_every_s: FRAGMENTS_EVERY_S,
            sample: SAMPLE,
            tolerance_s: TOLERANCE_S,
        }
    }
}

/// Durée saisie (« 6h », « 30min », « 1d » ; nombre seul : heures).
pub fn parse_duration(s: &str) -> Option<u64> {
    let t = s.trim().to_lowercase().replace(',', ".");
    let split = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let (n, u) = t.split_at(split);
    let n: f64 = n.trim().parse().ok()?;
    let mult = match u.trim() {
        "" | "h" => 3_600.0,
        "s" | "sec" => 1.0,
        "min" | "m" => 60.0,
        "d" | "j" => 86_400.0,
        _ => return None,
    };
    (n.is_finite() && n >= 0.0).then(|| (n * mult).round() as u64)
}

/// Durée affichée dans la même forme.
pub fn format_duration(s: u64) -> String {
    match s {
        s if s > 0 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s > 0 && s % 3_600 == 0 => format!("{}h", s / 3_600),
        s if s > 0 && s % 60 == 0 => format!("{}min", s / 60),
        s => format!("{s}s"),
    }
}

// ------------------------------------------------------------- constats

/// Contrôle du catalogue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogReport {
    pub at: u64,
    /// Catalogue absent ou illisible.
    pub error: Option<String>,
    /// Catalogue au nom d'un autre Utilisateur ou d'un autre Nœud.
    pub wrong_ids: bool,
    pub stripes: usize,
    pub partners: usize,
    /// Stripes mal formés.
    pub malformed: usize,
    /// Couverture : `None` si aucune version assez ancienne n'est connue.
    pub coverage: Option<(usize, usize)>,
}

/// Issue d'un fragment contrôlé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Le partenaire a prouvé la possession.
    Proved,
    /// Hash recalculé ≠ hash du catalogue : catalogue faux.
    Fake,
    /// Réponse fausse au challenge.
    Fraud,
    /// `NotFound` ou `Unauthorized` : absent chez le partenaire indiqué.
    Absent,
    /// Partenaire injoignable : non concluant.
    Unreachable,
    /// Blocs de données illisibles : non vérifiable.
    Unverifiable,
}

/// Contrôle d'un échantillon de fragments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleReport {
    pub at: u64,
    pub proved: usize,
    pub fake: usize,
    pub fraud: usize,
    pub absent: usize,
    pub unreachable: usize,
    pub unverifiable: usize,
    /// Pas d'autorisation de secours : aucun challenge possible.
    pub no_grant: bool,
}

impl SampleReport {
    pub fn add(&mut self, o: Outcome) {
        match o {
            Outcome::Proved => self.proved += 1,
            Outcome::Fake => self.fake += 1,
            Outcome::Fraud => self.fraud += 1,
            Outcome::Absent => self.absent += 1,
            Outcome::Unreachable => self.unreachable += 1,
            Outcome::Unverifiable => self.unverifiable += 1,
        }
    }
}

/// État de l'audit, gardé sur disque.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub settings: Settings,
    pub catalog: Option<CatalogReport>,
    pub sample: Option<SampleReport>,
    /// Contrôles demandés depuis le tableau de bord, pas encore commencés.
    #[serde(skip)]
    pub forced: bool,
    /// Audit en cours (ou demandé) : instant du lancement.
    #[serde(skip)]
    pub started_at: Option<u64>,
    #[serde(skip)]
    pub running: bool,
}

/// Verdict présenté à l'Utilisateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Pending,
    Reliable,
    Watch,
    Unreliable,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Pending => "pas encore audité",
            Level::Reliable => "fiable",
            Level::Watch => "à surveiller",
            Level::Unreliable => "non fiable",
        }
    }
}

/// Verdict et constats (`securite.audit-dispersion#verdict`).
pub fn verdict(c: Option<&CatalogReport>, s: Option<&SampleReport>) -> (Level, Vec<String>) {
    if c.is_none() && s.is_none() {
        return (Level::Pending, Vec::new());
    }
    let mut bad = Vec::new();
    let mut watch = Vec::new();
    if let Some(c) = c {
        if let Some(e) = &c.error {
            watch.push(format!("catalogue de dispersion illisible : {e}"));
        }
        if c.wrong_ids {
            bad.push("catalogue au nom d'un autre Utilisateur ou d'un autre Nœud".to_string());
        }
        if c.malformed > 0 {
            bad.push(format!("{} stripe(s) mal formé(s) dans le catalogue", c.malformed));
        }
        if let Some((checked, missing)) = c.coverage {
            if missing > 0 {
                watch.push(format!("{missing} bloc(s) ancien(s) absent(s) du catalogue, sur {checked}"));
            }
        }
    }
    if let Some(s) = s {
        if s.fake > 0 {
            bad.push(format!(
                "le catalogue ne correspond pas à vos données : {} fragment(s) au hash faux",
                s.fake
            ));
        }
        if s.fraud > 0 {
            bad.push(format!("{} réponse(s) fausse(s) de partenaires à un challenge", s.fraud));
        }
        let concluded = s.proved + s.absent + s.fraud;
        if s.absent > 0 {
            let line = format!("{} fragment(s) absent(s) chez les partenaires indiqués, sur {concluded}", s.absent);
            if s.absent * 2 > concluded {
                bad.push(line);
            } else {
                watch.push(line);
            }
        }
        if s.unreachable > 0 {
            watch.push(format!("{} partenaire(s) injoignable(s) pendant le contrôle", s.unreachable));
        }
        if s.no_grant {
            watch.push("pas d'autorisation de secours : fragments non vérifiables".to_string());
        }
    }
    let level = if !bad.is_empty() {
        Level::Unreliable
    } else if !watch.is_empty() {
        Level::Watch
    } else {
        Level::Reliable
    };
    bad.extend(watch);
    (level, bad)
}

// ------------------------------------------------------------- contrôles

/// Stripes mal formés : nombre d'entrées, indices, parité confiée à des
/// partenaires distincts de la table.
pub fn malformed(stripes: &[StripeDesc], table: &[PartnerDesc]) -> usize {
    stripes
        .iter()
        .filter(|s| {
            let k = s.k as usize;
            let n = k * (1 + COEF);
            if k == 0 || s.blocks.len() != n {
                return true;
            }
            let idx: HashSet<u16> = s.blocks.iter().map(|b| b.index).collect();
            if idx.len() != n || idx.iter().any(|i| *i as usize >= n) {
                return true;
            }
            let ids: Vec<u16> = s
                .blocks
                .iter()
                .filter(|b| b.index as usize >= k)
                .map(|b| b.partner_id)
                .collect();
            ids.iter().any(|id| !table.iter().any(|p| p.partner_id == *id))
                || check_parity_placement(&ids, k, COEF).is_err()
        })
        .count()
}

/// Blocs de données du catalogue (hors comblement).
pub fn dispersed(stripes: &[StripeDesc]) -> HashSet<BlockHash> {
    stripes
        .iter()
        .flat_map(|s| {
            let k = s.k as usize;
            s.blocks
                .iter()
                .filter(move |b| (b.index as usize) < k && !b.is_padding)
                .map(|b| b.hash)
        })
        .collect()
}

/// Couverture : blocs atteints à la fois par la version ancienne et par la
/// version courante, `(vérifiés, absents du catalogue)`.
pub fn coverage(
    old: &HashSet<BlockHash>,
    current: &HashSet<BlockHash>,
    catalog: &HashSet<BlockHash>,
) -> (usize, usize) {
    let due: Vec<&BlockHash> = old.intersection(current).collect();
    let missing = due.iter().filter(|h| !catalog.contains(**h)).count();
    (due.len(), missing)
}

/// Version en vigueur à l'instant `t` : la courante si elle l'était déjà
/// (`latest_replaced` ≤ t), sinon la version passée qui couvrait `t` ;
/// `None` sans historique (rien d'assez ancien n'est connu).
pub fn version_at<'a, R>(
    t: u64,
    current: &'a R,
    versions: &'a [(u64, u64, Option<R>)],
) -> Option<&'a R> {
    let latest = versions.iter().map(|v| v.1).max()?;
    if latest <= t {
        return Some(current);
    }
    versions
        .iter()
        .find(|(from, replaced, _)| *from <= t && t < *replaced)
        .and_then(|(_, _, r)| r.as_ref())
}

/// Issue d'un challenge : `expected` = `SHA-256(fragment ‖ nonce)`.
pub fn judge(expected: &[u8; 32], answer: Result<Vec<u8>, ExchangeError>) -> Outcome {
    match answer {
        Ok(r) if r.as_slice() == expected => Outcome::Proved,
        Ok(_) => Outcome::Fraud,
        Err(ExchangeError::Refused(Refusal::NotFound | Refusal::Unauthorized)) => Outcome::Absent,
        Err(_) => Outcome::Unreachable,
    }
}

/// Réponse attendue à un challenge (`securite.pos-challenges`).
pub fn expected_answer(fragment: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    hash_sha256(&[fragment, &nonce[..]].concat())
}

/// Fragment de parité recalculé ; `Fake` si son hash n'est pas celui du
/// catalogue.
pub fn recompute(data: &[Vec<u8>], parity_index: usize, hash: &BlockHash) -> Result<Vec<u8>, Outcome> {
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let parity = encode_parity(&refs, COEF).map_err(|_| Outcome::Fake)?;
    let f = parity.get(parity_index).ok_or(Outcome::Fake)?;
    if hash_sha256(f) != *hash {
        return Err(Outcome::Fake);
    }
    Ok(f.clone())
}

/// `n` fragments de parité tirés au hasard : `(stripe, entrée)`.
pub fn pick(stripes: &[StripeDesc], n: usize) -> Vec<(usize, usize)> {
    let mut all: Vec<(usize, usize)> = stripes
        .iter()
        .enumerate()
        .flat_map(|(si, s)| {
            let k = s.k as usize;
            s.blocks
                .iter()
                .enumerate()
                .filter(move |(_, b)| b.index as usize >= k)
                .map(move |(bi, _)| (si, bi))
        })
        .collect();
    let n = n.min(all.len());
    for i in 0..n {
        let mut r = [0u8; 8];
        let _ = getrandom::getrandom(&mut r);
        let j = i + (u64::from_le_bytes(r) as usize) % (all.len() - i);
        all.swap(i, j);
    }
    all.truncate(n);
    all
}

// ------------------------------------------------------------- exécution

fn path(sh: &Shared) -> std::path::PathBuf {
    sh.config.data_dir.join(FILE)
}

/// État relu au démarrage (réglages de la configuration).
pub fn load(data_dir: &std::path::Path, settings: Settings) -> State {
    let mut st: State = std::fs::read(data_dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    st.settings = settings;
    st
}

fn save(sh: &Shared) {
    let st = sh.audit.lock().unwrap().clone();
    if let Ok(b) = serde_json::to_vec_pretty(&st) {
        let tmp = path(sh).with_extension("json.tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(tmp, path(sh));
        }
    }
}

/// Un tour de l'audit : contrôles arrivés à échéance (Nœud joignable).
pub async fn tick(sh: &Arc<Shared>, started: u64) {
    let now = (sh.clock)();
    let reachable = sh.health.lock().unwrap().reachable;
    if reachable != Some(true) {
        let mut st = sh.audit.lock().unwrap();
        if reachable == Some(false) && !st.running {
            // Demande restée sans suite : le Nœud ne répond plus.
            st.forced = false;
            st.started_at = None;
        }
        return;
    }
    let (catalog_due, sample_due) = {
        let mut st = sh.audit.lock().unwrap();
        if st.running {
            return;
        }
        let forced = std::mem::take(&mut st.forced);
        let first = started + FIRST_AFTER_S;
        let due = |at: Option<u64>, every: u64| match at {
            Some(at) => now >= at.saturating_add(every),
            None => now >= first,
        };
        let c = forced || due(st.catalog.as_ref().map(|c| c.at), st.settings.catalog_every_s);
        let s = forced || due(st.sample.as_ref().map(|s| s.at), st.settings.fragments_every_s);
        st.running = c || s;
        if st.running && !forced {
            st.started_at = Some(now);
        }
        (c, s)
    };
    if !catalog_due && !sample_due {
        return;
    }
    let catalog = sh.rescue.catalog(sh).await;
    if catalog_due {
        let r = check_catalog(sh, &catalog, now).await;
        sh.audit.lock().unwrap().catalog = Some(r);
    }
    if sample_due {
        let r = match &catalog {
            Ok(c) => check_sample(sh, c, now).await,
            Err(_) => None,
        };
        if let Some(r) = r {
            sh.audit.lock().unwrap().sample = Some(r);
        }
    }
    {
        let mut st = sh.audit.lock().unwrap();
        st.running = false;
        st.started_at = None;
    }
    save(sh);
}

async fn check_catalog(sh: &Arc<Shared>, catalog: &Result<Catalog, String>, now: u64) -> CatalogReport {
    let mut r = CatalogReport { at: now, ..Default::default() };
    let c = match catalog {
        Ok(c) => c,
        Err(e) => {
            r.error = Some(e.clone());
            return r;
        }
    };
    let node_id = hex::decode(&sh.config.node.node_id).ok();
    r.wrong_ids = c.user_id != sh.pub_user || node_id.as_deref() != Some(&c.node_id[..]);
    r.stripes = c.data_stripes.len() + c.index_stripes.len();
    r.partners = c.partners.len();
    r.malformed = malformed(&c.data_stripes, &c.partners) + malformed(&c.index_stripes, &c.partners);
    let tol = sh.audit.lock().unwrap().settings.tolerance_s;
    let listed = dispersed(&c.data_stripes);
    let s2 = sh.clone();
    let sets = tokio::task::spawn_blocking(move || coverage_sets(&s2, now.saturating_sub(tol)))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    match sets {
        Ok(Some((old, current))) => r.coverage = Some(coverage(&old, &current, &listed)),
        Ok(None) => {}
        Err(e) => r.error = Some(e),
    }
    r
}

/// Blocs de la version en vigueur à `t` et de la version courante.
type Sets = Option<(HashSet<BlockHash>, HashSet<BlockHash>)>;

fn coverage_sets(sh: &Shared, t: u64) -> Result<Sets, String> {
    let Some(d) = sh.drive.clone() else {
        return Ok(None);
    };
    let h = crate::daemon::read_versions(sh)?;
    let versions: Vec<(u64, u64, Option<crate::access::Root>)> = h
        .versions
        .iter()
        .map(|v| (v.valid_from, v.replaced_at, v.root.clone()))
        .collect();
    let mut drive = d.lock().unwrap();
    let current_root = drive.root();
    let Some(old_root) = version_at(t, &current_root, &versions).cloned() else {
        return Ok(None);
    };
    let unreadable = || "espace illisible pendant l'audit".to_string();
    let current = drive.reachable().ok_or_else(unreadable)?;
    let old = if old_root.fs_root_hash == current_root.fs_root_hash {
        current.clone()
    } else {
        drive.reachable_of(&old_root).ok_or_else(unreadable)?
    };
    Ok(Some((old, current)))
}

/// Bloc de données : cache local, sinon le Nœud (hash vérifié).
async fn data_block(sh: &Shared, hash: &BlockHash) -> Option<Vec<u8>> {
    let h = *hash;
    let cached = match &sh.drive {
        Some(d) => crate::daemon::with_drive(d, move |g| g.block_cache().get(&h)).await,
        None => None,
    };
    if let Some(b) = cached.filter(|b| hash_sha256(b) == *hash) {
        return Some(b);
    }
    let b = tokio::time::timeout(
        std::time::Duration::from_secs(TIMEOUT_S),
        sh.session.get_block(hash),
    )
    .await
    .ok()?
    .ok()?;
    (hash_sha256(&b) == *hash).then_some(b)
}

async fn check_sample(sh: &Arc<Shared>, c: &Catalog, now: u64) -> Option<SampleReport> {
    let n = sh.audit.lock().unwrap().settings.sample;
    let mut r = SampleReport { at: now, ..Default::default() };
    if sh.keeper.lock().await.grant.is_none() {
        r.no_grant = true;
        return Some(r);
    }
    for (si, bi) in pick(&c.data_stripes, n) {
        let s = &c.data_stripes[si];
        let entry = &s.blocks[bi];
        let k = s.k as usize;
        // k blocs de données, dans l'ordre des indices.
        let mut data = vec![None; k];
        for b in s.blocks.iter().filter(|b| (b.index as usize) < k) {
            data[b.index as usize] = if b.is_padding {
                Some(padding_block())
            } else {
                data_block(sh, &b.hash).await
            };
        }
        let Some(data) = data.into_iter().collect::<Option<Vec<_>>>() else {
            r.add(Outcome::Unverifiable);
            continue;
        };
        let fragment = match recompute(&data, entry.index as usize - k, &entry.hash) {
            Ok(f) => f,
            Err(o) => {
                r.add(o);
                continue;
            }
        };
        let Some(p) = c.partners.iter().find(|p| p.partner_id == entry.partner_id) else {
            r.add(Outcome::Absent);
            continue;
        };
        let Some(addr) = sh.rescue.addr(sh, p).await else {
            r.add(Outcome::Unreachable);
            continue;
        };
        let mut nonce = [0u8; 32];
        let _ = getrandom::getrandom(&mut nonce);
        let answer = {
            let keeper = sh.keeper.lock().await;
            tokio::time::timeout(
                std::time::Duration::from_secs(TIMEOUT_S),
                keeper.challenge_fragment(sh.session.client(), addr, &entry.hash, &nonce),
            )
            .await
            .unwrap_or_else(|_| Err(ExchangeError::Network("délai dépassé".into())))
        };
        r.add(judge(&expected_answer(&fragment, &nonce), answer));
    }
    Some(r)
}

// ------------------------------------------------------------- écran

const RUNNING: &str = "Audit en cours";
const NODE_DOWN: &str = "Votre Nœud est hors ligne : l'audit a besoin de lui.";

/// Section « audit de la dispersion » (écran Mon Nœud).
pub fn status(sh: &Shared) -> Value {
    let st = sh.audit.lock().unwrap().clone();
    let (level, findings) = verdict(st.catalog.as_ref(), st.sample.as_ref());
    let mut v = json!({
        "état": level.label(),
        "constats": if findings.is_empty() { json!("aucun") } else { json!(findings) },
    });
    if st.running {
        v["état"] = json!(format!("{} (contrôle en cours)", level.label()));
    }
    if let Some(c) = &st.catalog {
        v["dernier contrôle du catalogue"] = json!(format!("le {}", c.at));
        v["stripes"] = json!(c.stripes);
        v["partenaires du catalogue"] = json!(c.partners);
        if let Some((checked, missing)) = c.coverage {
            v["blocs anciens vérifiés"] = json!(checked);
            v["blocs anciens absents du catalogue"] = json!(missing);
        }
    }
    if let Some(s) = &st.sample {
        v["dernier contrôle des fragments"] = json!(format!("le {}", s.at));
        v["fragments prouvés"] = json!(s.proved);
        v["fragments absents"] = json!(s.absent);
        v["réponses fausses"] = json!(s.fraud);
        v["fragments au hash faux"] = json!(s.fake);
        v["partenaires injoignables"] = json!(s.unreachable);
        v["fragments non vérifiables"] = json!(s.unverifiable);
    }
    let mut f = json!({ "nom": "audit_now", "libellé": "Lancer l'audit maintenant", "style": "secondary", "champs": [] });
    if let Some(at) = st.started_at {
        // `depuis` : date du lancement et temps écoulé, tenus à jour par la page.
        f["désactivé"] = json!(RUNNING);
        f["depuis"] = json!(at);
    } else if let Some(why) = crate::daemon::shown_health(sh).1 {
        f["désactivé"] = json!(why);
    } else if sh.health.lock().unwrap().reachable == Some(false) {
        f["désactivé"] = json!(NODE_DOWN);
    }
    json!({ "_contenu": v, "_formulaires": [f] })
}

/// Alerte de l'audit (bandeau et notification) : `Some` si non fiable.
pub fn alert(sh: &Shared) -> Option<Vec<String>> {
    let st = sh.audit.lock().unwrap();
    let (level, findings) = verdict(st.catalog.as_ref(), st.sample.as_ref());
    (level == Level::Unreliable).then_some(findings)
}

/// Texte de la notification d'un audit non fiable.
pub const ALERT_TEXT: &str = "Votre Nœud ne disperse pas correctement vos fichiers : changez de Nœud (écran « Mon Nœud », audit de la dispersion).";

/// Réglages de la section « audit de la dispersion ».
pub fn form(sh: &Shared) -> Value {
    let s = sh.audit.lock().unwrap().settings;
    json!({ "nom": "set_audit", "section": "audit de la dispersion", "libellé": "Enregistrer l'audit",
        "champs": ["contrôle du catalogue tous les", "contrôle des fragments tous les", "fragments par contrôle", "délai de dispersion toléré"],
        "types": { "fragments par contrôle": "number" },
        "valeurs": {
            "contrôle du catalogue tous les": format_duration(s.catalog_every_s),
            "contrôle des fragments tous les": format_duration(s.fragments_every_s),
            "fragments par contrôle": s.sample,
            "délai de dispersion toléré": format_duration(s.tolerance_s),
        },
        "aide": {
            "contrôle du catalogue tous les": "Relecture complète du catalogue de dispersion publié par votre Nœud (1h au moins).",
            "contrôle des fragments tous les": "Challenge de fragments tirés au hasard chez les partenaires de votre Nœud (10min au moins).",
            "fragments par contrôle": "De 1 à 64 ; chaque fragment demande la lecture des blocs de son stripe.",
            "délai de dispersion toléré": "Un bloc plus ancien doit figurer dans le catalogue (1h au moins).",
        } })
}

/// Actions de l'audit ; `None` si l'action n'en est pas une.
pub fn action(sh: &Shared, name: &str, v: &Value) -> Option<Result<Value, String>> {
    Some(match name {
        "audit_now" => {
            if sh.health.lock().unwrap().reachable == Some(false) {
                return Some(Err(NODE_DOWN.into()));
            }
            {
                let mut st = sh.audit.lock().unwrap();
                if st.started_at.is_some() {
                    return Some(Err(RUNNING.into()));
                }
                st.forced = true;
                st.started_at = Some((sh.clock)());
            }
            sh.audit_wake.notify_one();
            Ok(json!({ "ok": true, "message": "Audit lancé : résultat dans quelques minutes" }))
        }
        "set_audit" => set_audit(sh, v),
        _ => return None,
    })
}

fn set_audit(sh: &Shared, v: &Value) -> Result<Value, String> {
    let text = |k: &str| match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(x) => x.to_string(),
        None => String::new(),
    };
    let catalog = parse_duration(&text("contrôle du catalogue tous les"))
        .filter(|s| *s >= 3_600)
        .ok_or("contrôle du catalogue : 1h au moins")?;
    let fragments = parse_duration(&text("contrôle des fragments tous les"))
        .filter(|s| *s >= 600)
        .ok_or("contrôle des fragments : 10min au moins")?;
    let sample = text("fragments par contrôle")
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=64).contains(n))
        .ok_or("fragments par contrôle : de 1 à 64")?;
    let tolerance = parse_duration(&text("délai de dispersion toléré"))
        .filter(|s| *s >= 3_600)
        .ok_or("délai de dispersion toléré : 1h au moins")?;
    let s = Settings {
        catalog_every_s: catalog,
        fragments_every_s: fragments,
        sample,
        tolerance_s: tolerance,
    };
    crate::daemon::write_config_key(sh, "audit", serde_json::to_value(s).map_err(|e| e.to_string())?)?;
    sh.audit.lock().unwrap().settings = s;
    save(sh);
    Ok(json!({ "ok": true, "message": "Réglages de l'audit enregistrés" }))
}
