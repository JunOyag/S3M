//! Usage de la machine du Nœud (`deploiement.monitoring`) : relevé toutes les
//! 5 s, historique de 24 h et seuils d'alerte.
//!
//! Les relevés sont datés par une horloge continue, veille comprise : une
//! correction de l'heure du système les décale tous ensemble, sans trou ni pic.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Pas du relevé (s).
pub const PERIOD_S: u64 = 5;
/// Historique gardé (s).
pub const KEEP_S: u64 = 86_400;
/// Écriture sur le disque (s).
pub const FLUSH_S: u64 = 300;
/// Taille totale des fichiers (octets).
pub const MAX_BYTES: u64 = 20 << 20;
/// Tranches proposées (s).
pub const STEPS: [u64; 5] = [5, 60, 300, 900, 3_600];
/// Tranches par réponse, au plus.
pub const MAX_SLOTS: u64 = 1_500;
/// Tranches visées quand l'opérateur ne choisit pas.
const AUTO_SLOTS: u64 = 400;
/// Intervalle au-delà duquel la machine a dormi : relevé sans signification.
const GAP_MS: u64 = 3 * PERIOD_S * 1_000;
/// Écart de l'horloge du système qui vaut une correction (s).
const CLOCK_STEP_S: u64 = 3;
/// Baisse sous le seuil qui met fin à l'alerte (points).
const HYSTERESIS: f64 = 5.0;
/// Relevés nécessaires à l'estimation du disque plein.
const FORECAST_MIN: usize = (6 * 3_600 / PERIOD_S) as usize;
const YEAR_S: f64 = 365.0 * 86_400.0;
const DIR: &str = "monitoring";

/// Relevé d'un disque ; volumes depuis le relevé précédent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskSample {
    pub id: String,
    pub used: u64,
    pub total: u64,
    pub read: u64,
    pub written: u64,
}

impl DiskSample {
    fn pct(&self) -> f64 {
        pct(self.used, self.total)
    }
}

/// Un relevé. `at` : instant Unix (s) ; `ms` : durée depuis le précédent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub at: u64,
    pub ms: u64,
    /// Toute la machine, 100 : tous les cœurs occupés.
    pub cpu: f32,
    pub cpu_s3m: f32,
    /// °C ; `None` : pas de capteur.
    pub temp: Option<f32>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub mem_s3m: u64,
    pub received: u64,
    pub sent: u64,
    pub disks: Vec<DiskSample>,
}

fn pct(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        100.0 * a as f64 / b as f64
    }
}

// ------------------------------------------------------------ seuils

/// Seuil d'une moyenne : plus de `pct` % pendant `minutes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub on: bool,
    pub pct: u8,
    pub minutes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLimit {
    pub on: bool,
    pub pct: u8,
}

/// Seuils valables sur toute machine (publiés avec la configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub cpu: Limit,
    pub memory: Limit,
    pub disk: DiskLimit,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            cpu: Limit { on: false, pct: 90, minutes: 15 },
            memory: Limit { on: false, pct: 90, minutes: 5 },
            disk: DiskLimit { on: true, pct: 90 },
        }
    }
}

/// Seuils propres à un disque : point de montage → réglage.
pub type DiskThresholds = BTreeMap<String, DiskLimit>;

/// Seuils du fichier ou de l'annuaire ; hors bornes : valeurs par défaut.
pub fn valid(t: Thresholds, disks: &DiskThresholds) -> (Thresholds, DiskThresholds) {
    if check(&t, disks).is_ok() {
        (t, disks.clone())
    } else {
        Default::default()
    }
}

/// Bornes de `#seuils`.
pub fn check(t: &Thresholds, disks: &DiskThresholds) -> Result<(), String> {
    let ok = |p: u8| (10..=99).contains(&p);
    if ![t.cpu.pct, t.memory.pct, t.disk.pct].into_iter().chain(disks.values().map(|d| d.pct)).all(ok) {
        return Err("seuil : de 10 à 99 %".into());
    }
    if ![t.cpu.minutes, t.memory.minutes].iter().all(|m| (1..=1_440).contains(m)) {
        return Err("durée du seuil : de 1 min à 24 h".into());
    }
    Ok(())
}

/// Dépassement en cours.
#[derive(Debug, Clone, PartialEq)]
pub enum Exceeded {
    Cpu { value: f64, limit: Limit },
    Memory { value: f64, limit: Limit },
    Disk { id: String, value: f64, limit: u8 },
}

impl Exceeded {
    pub fn key(&self) -> String {
        match self {
            Exceeded::Cpu { .. } => "seuil:processeur".into(),
            Exceeded::Memory { .. } => "seuil:memoire".into(),
            Exceeded::Disk { id, .. } => format!("seuil:disque:{id}"),
        }
    }

    /// Titre et texte ; `share` : octets occupés par S3m sur un disque.
    pub fn text(&self, share: impl Fn(&str) -> u64) -> (String, String) {
        match self {
            Exceeded::Cpu { value, limit } => (
                "Processeur très occupé".into(),
                format!("Processeur occupé à {value:.0} % en moyenne sur {} min (seuil : {} %).", limit.minutes, limit.pct),
            ),
            Exceeded::Memory { value, limit } => (
                "Mémoire presque pleine".into(),
                format!("Mémoire occupée à {value:.0} % en moyenne sur {} min (seuil : {} %).", limit.minutes, limit.pct),
            ),
            Exceeded::Disk { id, value, limit } => (
                "Disque presque plein".into(),
                format!(
                    "Disque {id} occupé à {value:.0} % (seuil : {limit} %).\nPart de S3m sur ce disque : {:.1} Gio.",
                    share(id) as f64 / (1u64 << 30) as f64
                ),
            ),
        }
    }
}

// ------------------------------------------------------------ historique

/// Disque suivi : ce qu'il porte, et s'il répond.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskInfo {
    pub paths: Vec<String>,
    pub volumes: Vec<u32>,
}

/// Historique, état des seuils et fichiers.
#[derive(Debug, Default)]
pub struct Monitor {
    dir: PathBuf,
    samples: VecDeque<Sample>,
    /// Premier relevé de ce démarrage : les précédents ne suivent pas une
    /// correction de l'horloge.
    run_from: u64,
    /// Relevés jusqu'à cet instant : déjà écrits.
    written_to: u64,
    /// Fin du dernier fichier incertaine (écriture interrompue).
    torn: bool,
    /// Historique incomplet : fichier illisible ou écriture impossible.
    pub incomplete: bool,
    pub disks: BTreeMap<String, DiskInfo>,
    pub thresholds: Thresholds,
    pub disk_thresholds: DiskThresholds,
    cpu_high: bool,
    memory_high: bool,
    disks_high: BTreeSet<String>,
    /// Dépassements en cours, d'après le dernier relevé.
    pub exceeded: Vec<Exceeded>,
}

fn hour_file(dir: &Path, hour: u64) -> PathBuf {
    dir.join(format!("{hour}.jsonl"))
}

/// Fichiers horaires présents : `(heure, taille)`, du plus ancien au plus récent.
fn hour_files(dir: &Path) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let e = e.ok()?;
            let hour = e.file_name().to_str()?.strip_suffix(".jsonl")?.parse().ok()?;
            Some((hour, e.metadata().ok()?.len()))
        })
        .collect();
    v.sort_unstable();
    v
}

impl Monitor {
    /// Relit les 24 dernières heures. Une ligne illisible est ignorée.
    pub fn open(data_dir: &Path, now: u64) -> Self {
        let mut m = Monitor { dir: data_dir.join(DIR), ..Default::default() };
        for (hour, _) in hour_files(&m.dir) {
            if (hour + 1) * 3_600 + KEEP_S < now {
                continue;
            }
            let Ok(raw) = std::fs::read(hour_file(&m.dir, hour)) else {
                m.incomplete = true;
                continue;
            };
            for l in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                match serde_json::from_slice::<Sample>(l) {
                    // Ordre strict ; rien dans le futur (horloge reculée).
                    Ok(s) if s.at <= now && m.samples.back().is_none_or(|b| s.at > b.at) => m.samples.push_back(s),
                    Ok(_) => {}
                    Err(_) => m.incomplete = true,
                }
            }
        }
        m.written_to = m.samples.back().map_or(0, |s| s.at);
        m.torn = true;
        m.run_from = u64::MAX;
        m.trim(now);
        m
    }

    fn trim(&mut self, now: u64) {
        while self.samples.front().is_some_and(|s| s.at + KEEP_S <= now) {
            self.samples.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn push(&mut self, s: Sample) {
        if self.run_from == u64::MAX {
            // Relevés d'un démarrage précédent datés après celui-ci : l'heure
            // était fausse.
            while self.samples.back().is_some_and(|b| b.at >= s.at) {
                self.samples.pop_back();
            }
            self.written_to = self.written_to.min(s.at.saturating_sub(1));
            self.run_from = s.at;
        }
        // Deux relevés dans la même seconde : le dernier (horloge arrondie).
        if self.samples.back().is_some_and(|b| b.at >= s.at) {
            return;
        }
        self.trim(s.at);
        self.samples.push_back(s);
        self.watch();
    }

    /// Horloge du système corrigée de `delta` secondes : les relevés de ce
    /// démarrage suivent, leurs fichiers sont refaits.
    pub fn shift(&mut self, delta: i64) {
        if delta == 0 || self.run_from == u64::MAX {
            return;
        }
        let from = self.run_from;
        let start = from.saturating_add_signed(delta);
        self.samples.retain_mut(|s| {
            if s.at < from {
                return s.at < start;
            }
            s.at = s.at.saturating_add_signed(delta);
            true
        });
        self.run_from = start;
        self.written_to = 0;
        for (h, _) in hour_files(&self.dir) {
            let _ = std::fs::remove_file(hour_file(&self.dir, h));
        }
        self.flush(self.samples.back().map_or(start, |s| s.at));
    }

    /// Écrit les nouveaux relevés, puis retire les heures trop anciennes.
    pub fn flush(&mut self, now: u64) {
        self.flush_within(now, MAX_BYTES);
    }

    pub fn flush_within(&mut self, now: u64, max_bytes: u64) {
        if let Err(e) = self.append() {
            // Rien n'est oublié : nouvel essai à la prochaine écriture.
            self.torn = true;
            self.incomplete = true;
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("enregistrement du monitoring : {e}")));
        }
        let files = hour_files(&self.dir);
        let mut total: u64 = files.iter().map(|f| f.1).sum();
        let last = files.last().map(|f| f.0);
        for (hour, size) in files {
            // Trop ancien, ou daté dans le futur par une heure fausse.
            let old = (hour + 1) * 3_600 + KEEP_S <= now || hour * 3_600 > now + 3_600;
            if (old || total > max_bytes) && Some(hour) != last && std::fs::remove_file(hour_file(&self.dir, hour)).is_ok() {
                total -= size;
            }
        }
    }

    fn append(&mut self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let mut by_hour: BTreeMap<u64, (Vec<u8>, u64)> = BTreeMap::new();
        for s in self.samples.iter().rev().take_while(|s| s.at > self.written_to).collect::<Vec<_>>().into_iter().rev() {
            let e = by_hour.entry(s.at / 3_600).or_default();
            // Ligne coupée par un arrêt brutal : la suite repart à la ligne.
            if self.torn {
                e.0.push(b'\n');
                self.torn = false;
            }
            e.0.extend(serde_json::to_vec(s)?);
            e.0.push(b'\n');
            e.1 = s.at;
        }
        for (hour, (body, last)) in by_hour {
            std::fs::OpenOptions::new().create(true).append(true).open(hour_file(&self.dir, hour))?.write_all(&body)?;
            self.written_to = last;
        }
        Ok(())
    }

    // -------------------------------------------------------- seuils

    pub fn disk_limit(&self, id: &str) -> DiskLimit {
        self.disk_thresholds.get(id).copied().unwrap_or(self.thresholds.disk)
    }

    /// Moyenne sur les dernières `minutes`, si 90 % des relevés existent.
    fn average(&self, minutes: u16, of: impl Fn(&Sample) -> f64) -> Option<f64> {
        let span = u64::from(minutes) * 60;
        let last = self.samples.back()?.at;
        let (mut n, mut sum) = (0u64, 0.0);
        for s in self.samples.iter().rev().take_while(|s| s.at + span > last) {
            n += 1;
            sum += of(s);
        }
        (n * 10 >= span / PERIOD_S * 9).then(|| sum / n as f64)
    }

    /// Réévalue les seuils (après un relevé ou un changement de réglage).
    pub fn watch(&mut self) {
        // Sans mesure suffisante, une alerte en cours le reste.
        let step = |high: bool, on: bool, value: Option<f64>, pct: u8| match value {
            _ if !on => false,
            Some(v) if v > f64::from(pct) => true,
            Some(v) => high && v >= f64::from(pct) - HYSTERESIS,
            None => high,
        };
        let t = self.thresholds;
        let cpu = self.average(t.cpu.minutes, |s| f64::from(s.cpu));
        let memory = self.average(t.memory.minutes, |s| pct(s.mem_used, s.mem_total));
        self.cpu_high = step(self.cpu_high, t.cpu.on, cpu, t.cpu.pct);
        self.memory_high = step(self.memory_high, t.memory.on, memory, t.memory.pct);
        let mut out = Vec::new();
        if let (true, Some(value)) = (self.cpu_high, cpu) {
            out.push(Exceeded::Cpu { value, limit: t.cpu });
        }
        if let (true, Some(value)) = (self.memory_high, memory) {
            out.push(Exceeded::Memory { value, limit: t.memory });
        }
        let disks = self.samples.back().map(|s| s.disks.clone()).unwrap_or_default();
        let mut high = BTreeSet::new();
        for d in disks {
            let l = self.disk_limit(&d.id);
            if step(self.disks_high.contains(&d.id), l.on, Some(d.pct()), l.pct) {
                out.push(Exceeded::Disk { value: d.pct(), limit: l.pct, id: d.id.clone() });
                high.insert(d.id);
            }
        }
        // Mesure manquante : l'alerte en cours garde sa dernière valeur.
        for e in &self.exceeded {
            let kept = match e {
                Exceeded::Cpu { .. } => self.cpu_high && cpu.is_none(),
                Exceeded::Memory { .. } => self.memory_high && memory.is_none(),
                Exceeded::Disk { id, .. } => {
                    self.disks.contains_key(id)
                        && self.disk_limit(id).on
                        && self.samples.back().is_some_and(|s| s.disks.iter().all(|d| d.id != *id))
                }
            };
            if kept {
                if let Exceeded::Disk { id, .. } = e {
                    high.insert(id.clone());
                }
                out.push(e.clone());
            }
        }
        self.disks_high = high;
        self.exceeded = out;
    }

    // -------------------------------------------------------- écran

    /// Instant où le disque sera plein, au rythme de l'historique : droite
    /// des moindres carrés. `Err(true)` : trop peu de relevés ; `Err(false)` :
    /// stable.
    fn full_at(&self, id: &str, now: u64) -> Result<u64, bool> {
        let pts: Vec<(f64, f64, f64)> = self
            .samples
            .iter()
            .filter_map(|s| {
                let d = s.disks.iter().find(|d| d.id == id)?;
                Some((s.at as f64 - now as f64, d.used as f64, d.total as f64))
            })
            .collect();
        if pts.len() < FORECAST_MIN {
            return Err(true);
        }
        let n = pts.len() as f64;
        let (mx, my) = (pts.iter().map(|p| p.0).sum::<f64>() / n, pts.iter().map(|p| p.1).sum::<f64>() / n);
        let sxx: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
        let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
        let last = pts[pts.len() - 1];
        let slope = sxy / sxx;
        let left = (last.2 - last.1) / slope;
        if !(slope > 0.0 && left.is_finite() && left < YEAR_S) {
            return Err(false);
        }
        Ok(now + left.max(0.0) as u64)
    }

    /// Réponse de l'action `monitoring` : `{ from, to, step }`, tous
    /// facultatifs ; une valeur par tranche, `null` sans relevé.
    pub fn view(&self, v: &Value, now: u64) -> Result<Value, String> {
        let oldest = now.saturating_sub(KEEP_S);
        let to = v["to"].as_u64().unwrap_or(now).clamp(oldest + PERIOD_S, now);
        let from = v["from"].as_u64().unwrap_or(oldest).clamp(oldest, to - PERIOD_S);
        let slots = |step: u64| to / step - from / step + 1;
        let step = match v["step"].as_u64() {
            Some(s) if STEPS.contains(&s) => s,
            Some(_) => return Err("tranche inconnue".into()),
            None => STEPS.into_iter().find(|s| slots(*s) <= AUTO_SLOTS + 1).unwrap_or(3_600),
        };
        let n = slots(step);
        if n > MAX_SLOTS + 1 {
            return Err("tranche trop fine pour cette période".into());
        }
        let first = from / step;
        let mut groups: Vec<Vec<&Sample>> = vec![Vec::new(); n as usize];
        for s in &self.samples {
            if let Some(g) = (s.at / step).checked_sub(first).and_then(|i| groups.get_mut(i as usize)) {
                g.push(s);
            }
        }
        let mut disks = Vec::new();
        for (id, info) in &self.disks {
            let last = self.samples.back().and_then(|s| s.disks.iter().find(|d| d.id == *id));
            let limit = self.disk_limit(id);
            let forecast = self.full_at(id, now);
            disks.push(json!({
                "id": id, "paths": info.paths, "volumes": info.volumes,
                "available": last.is_some(), "total": last.map(|d| d.total),
                "limit": limit, "own_limit": self.disk_thresholds.contains_key(id),
                "full_at": forecast.ok(), "forecast": match forecast { Ok(_) => "eta", Err(true) => "short", Err(false) => "flat" },
                "series": disk_series(&groups, id),
            }));
        }
        let last = self.samples.back();
        Ok(json!({
            "now": now, "from": first * step, "to": to, "step": step, "slots": n,
            "steps": STEPS.iter().filter(|s| slots(**s) <= MAX_SLOTS + 1).collect::<Vec<_>>(),
            "incomplete": self.incomplete,
            "temperature": last.is_none_or(|s| s.temp.is_some()),
            "mem_total": last.map(|s| s.mem_total),
            "thresholds": self.thresholds,
            "exceeded": self.exceeded.iter().map(Exceeded::key).collect::<Vec<_>>(),
            "series": machine_series(&groups),
            "disks": disks,
        }))
    }
}

/// Une décimale suffit à l'écran et garde la réponse courte.
fn round(x: f64) -> Value {
    json!((x * 10.0).round() / 10.0)
}

fn column(groups: &[Vec<&Sample>], f: impl Fn(&[&Sample]) -> Option<Value>) -> Value {
    Value::Array(groups.iter().map(|g| if g.is_empty() { Value::Null } else { f(g).unwrap_or(Value::Null) }).collect())
}

fn mean(it: impl Iterator<Item = f64>) -> Option<f64> {
    let (n, sum) = it.fold((0u32, 0.0), |(n, s), x| (n + 1, s + x));
    (n > 0).then(|| sum / f64::from(n))
}

/// Débit moyen (total sur durée) et maximal d'un relevé, en octets/s.
fn rates(g: &[&Sample], bytes: impl Fn(&Sample) -> Option<u64>) -> Option<(u64, u64)> {
    let (mut sum, mut ms, mut max) = (0u64, 0u64, 0u64);
    for s in g {
        let Some(b) = bytes(s) else { continue };
        let d = s.ms.max(1);
        sum += b;
        ms += d;
        max = max.max(b.saturating_mul(1_000) / d);
    }
    (ms > 0).then(|| (sum.saturating_mul(1_000) / ms, max))
}

fn machine_series(g: &[Vec<&Sample>]) -> Value {
    let mut o = Map::new();
    let mut avg_max = |name: &str, f: &dyn Fn(&Sample) -> Option<f64>| {
        o.insert(name.into(), column(g, |g| mean(g.iter().filter_map(|s| f(s))).map(round)));
        o.insert(format!("{name}_max"), column(g, |g| g.iter().filter_map(|s| f(s)).reduce(f64::max).map(round)));
    };
    avg_max("cpu", &|s| Some(f64::from(s.cpu)));
    avg_max("cpu_s3m", &|s| Some(f64::from(s.cpu_s3m)));
    avg_max("temp", &|s| s.temp.map(f64::from));
    avg_max("mem_pct", &|s| Some(pct(s.mem_used, s.mem_total)));
    let mut last = |name: &str, f: &dyn Fn(&Sample) -> u64| {
        o.insert(name.into(), column(g, |g| g.last().map(|s| json!(f(s)))));
    };
    last("mem", &|s| s.mem_used);
    last("mem_s3m", &|s| s.mem_s3m);
    for (name, f) in [("rx", (|s| Some(s.received)) as fn(&Sample) -> Option<u64>), ("tx", |s| Some(s.sent))] {
        o.insert(name.into(), column(g, |g| rates(g, f).map(|r| json!(r.0))));
        o.insert(format!("{name}_max"), column(g, |g| rates(g, f).map(|r| json!(r.1))));
    }
    Value::Object(o)
}

fn disk_series(g: &[Vec<&Sample>], id: &str) -> Value {
    fn of<'a>(s: &'a Sample, id: &str) -> Option<&'a DiskSample> {
        s.disks.iter().find(|d| d.id == id)
    }
    let last = |g: &[&Sample]| g.iter().rev().find_map(|s| of(s, id).cloned());
    let mut o = Map::new();
    o.insert("used".into(), column(g, |g| last(g).map(|d| json!(d.used))));
    o.insert("pct".into(), column(g, |g| last(g).map(|d| round(d.pct()))));
    for (name, f) in [("read", (|d| d.read) as fn(&DiskSample) -> u64), ("write", |d| d.written)] {
        let bytes = |s: &Sample| of(s, id).map(f);
        o.insert(name.into(), column(g, |g| rates(g, bytes).map(|r| json!(r.0))));
        o.insert(format!("{name}_max"), column(g, |g| rates(g, bytes).map(|r| json!(r.1))));
        o.insert(format!("{name}_bytes"), column(g, |g| rates(g, bytes).map(|_| json!(g.iter().filter_map(|s| bytes(s)).sum::<u64>()))));
    }
    Value::Object(o)
}

// ------------------------------------------------------------ relevé

/// Horloge continue, veille comprise (ms).
fn uptime_ms() -> u64 {
    #[cfg(unix)]
    {
        // `Instant` s'arrête pendant la veille sous Linux et macOS.
        #[cfg(target_os = "linux")]
        const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
        #[cfg(not(target_os = "linux"))]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `t` est une structure valide, écrite par l'appel.
        if unsafe { libc::clock_gettime(CLOCK, &mut t) } == 0 {
            return t.tv_sec as u64 * 1_000 + t.tv_nsec as u64 / 1_000_000;
        }
    }
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// Chemin comparable aux points de montage.
fn comparable(p: &Path) -> String {
    let p = p.canonicalize().or_else(|_| std::path::absolute(p)).unwrap_or_else(|_| p.to_path_buf());
    let s = p.display().to_string();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

/// Point de montage qui contient `path` : le plus long préfixe entier.
pub fn mount_of(path: &str, mounts: &[String]) -> Option<usize> {
    let inside = |m: &str| {
        path.strip_prefix(m)
            .is_some_and(|r| r.is_empty() || m.ends_with(['/', '\\']) || r.starts_with(['/', '\\']))
    };
    (0..mounts.len()).filter(|i| inside(&mounts[*i])).max_by_key(|i| mounts[*i].len())
}

/// Capteur du processeur parmi les libellés connus (Linux, macOS, Windows).
pub fn is_cpu_sensor(label: &str) -> bool {
    let l = label.to_lowercase();
    ["package id", "tctl", "tdie", "tccd", "cpu", "coretemp", "k10temp", "computer"].iter().any(|k| l.contains(k))
        && !l.contains("gpu")
}

/// Lecture de la machine.
struct Probe {
    sys: sysinfo::System,
    disks: Option<sysinfo::Disks>,
    networks: Option<sysinfo::Networks>,
    sensors: Option<sysinfo::Components>,
    pid: Option<sysinfo::Pid>,
    /// Chemins suivis : `(chemin comparable, chemin affiché, volume)`.
    paths: Vec<(String, String, Option<u32>)>,
    /// Compteurs cumulés du relevé précédent, par disque.
    io: BTreeMap<String, (u64, u64)>,
}

impl Probe {
    fn new() -> Result<Self, sysinfo::Error> {
        Ok(Probe {
            sys: sysinfo::System::new()?,
            disks: sysinfo::Disks::new().ok(),
            networks: sysinfo::Networks::new_with_refreshed_list().ok(),
            sensors: sysinfo::Components::new_with_refreshed_list().ok(),
            pid: sysinfo::get_current_pid().ok(),
            paths: Vec::new(),
            io: BTreeMap::new(),
        })
    }

    fn follow(&mut self, paths: &[(PathBuf, Option<u32>)]) {
        self.paths = paths.iter().map(|(p, v)| (comparable(p), p.display().to_string(), *v)).collect();
    }

    fn read_disks(&mut self) -> (BTreeMap<String, DiskInfo>, Vec<DiskSample>) {
        let mut infos: BTreeMap<String, DiskInfo> = BTreeMap::new();
        let mut out = Vec::new();
        let Some(disks) = self.disks.as_mut() else { return (infos, out) };
        disks.refresh_specifics(true, sysinfo::DiskRefreshKind::nothing().with_storage().with_io_usage());
        let list: Vec<&sysinfo::Disk> = disks.iter().collect();
        let mounts: Vec<String> = list
            .iter()
            .map(|d| {
                let m = d.mount_point().display().to_string();
                if cfg!(windows) { m.to_lowercase() } else { m }
            })
            .collect();
        // Même disque monté deux fois (conteneurs) : une seule ligne.
        let mut by_device: BTreeMap<u64, String> = BTreeMap::new();
        for (path, shown, volume) in &self.paths {
            let Some(d) = mount_of(path, &mounts).map(|i| list[i]) else { continue };
            let mount = d.mount_point().display().to_string();
            let id = match d.id() {
                Some(dev) => by_device.entry(dev).or_insert(mount).clone(),
                None => mount,
            };
            if !infos.contains_key(&id) {
                let u = d.usage();
                let total = (u.total_read_bytes, u.total_written_bytes);
                let before = self.io.insert(id.clone(), total).unwrap_or(total);
                out.push(DiskSample {
                    id: id.clone(),
                    used: d.total_space().saturating_sub(d.available_space()),
                    total: d.total_space(),
                    read: total.0.saturating_sub(before.0),
                    written: total.1.saturating_sub(before.1),
                });
            }
            let i = infos.entry(id).or_default();
            i.paths.push(shown.clone());
            i.volumes.extend(*volume);
        }
        (infos, out)
    }

    fn read(&mut self, at: u64, ms: u64) -> (Sample, BTreeMap<String, DiskInfo>) {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let cores = self.sys.cpus().len().max(1) as f32;
        let (mut cpu_s3m, mut mem_s3m) = (0.0, 0);
        if let Some(pid) = self.pid {
            self.sys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[pid]),
                true,
                sysinfo::ProcessRefreshKind::nothing().with_cpu().with_memory(),
            );
            if let Some(p) = self.sys.process(pid) {
                (cpu_s3m, mem_s3m) = (p.cpu_usage() / cores, p.memory());
            }
        }
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let (mut mem_used, mut mem_total) = (self.sys.used_memory(), self.sys.total_memory());
        // Conteneur : sa limite, si elle est plus basse que la machine.
        #[cfg(target_os = "linux")]
        if let Some(c) = self.sys.cgroup_limits().filter(|c| c.total_memory > 0 && c.total_memory < mem_total) {
            (mem_used, mem_total) = (c.rss, c.total_memory);
        }
        let (mut received, mut sent) = (0, 0);
        if let Some(n) = self.networks.as_mut() {
            n.refresh(true);
            // Boucle locale : ne sort pas de la machine.
            for (_, d) in n.iter().filter(|(k, _)| *k != "lo" && *k != "lo0") {
                received += d.received();
                sent += d.transmitted();
            }
        }
        let temp = self.sensors.as_mut().and_then(|c| {
            c.refresh(false);
            c.iter().filter(|c| is_cpu_sensor(c.label())).filter_map(|c| c.temperature()).filter(|t| t.is_finite() && *t > 0.0).reduce(f32::max)
        });
        let (infos, disks) = self.read_disks();
        let r = |x: f32| ((x.clamp(0.0, 100.0)) * 10.0).round() / 10.0;
        let s = Sample {
            at,
            ms,
            cpu: r(self.sys.global_cpu_usage()),
            cpu_s3m: r(cpu_s3m),
            temp: temp.map(|t| (t * 10.0).round() / 10.0),
            mem_used,
            mem_total,
            mem_s3m,
            received,
            sent,
            disks,
        };
        (s, infos)
    }
}

/// Chemins à suivre : répertoire de données et volumes.
pub type Paths = Arc<dyn Fn() -> Vec<(PathBuf, Option<u32>)> + Send + Sync>;

/// Relevé dans son propre fil : un disque lent ne retarde pas le Nœud.
/// S'arrête quand `m` n'est plus utilisé ailleurs.
pub fn start(m: &Arc<Mutex<Monitor>>, paths: Paths) {
    let weak = Arc::downgrade(m);
    let wall = || {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    };
    std::thread::spawn(move || {
        let mut probe = match Probe::new() {
            Ok(p) => p,
            Err(e) => return eprintln!("{}", s3m_protocol::i18n::tr(&format!("monitoring indisponible : {e}"))),
        };
        probe.follow(&paths());
        // Premier relevé : point de départ des compteurs, non gardé.
        let mut last = uptime_ms();
        let (_, disks) = probe.read(0, 0);
        match weak.upgrade() {
            Some(m) => m.lock().unwrap().disks = disks,
            None => return,
        }
        let mut anchor = wall().saturating_sub(last / 1_000);
        let mut flushed = last;
        loop {
            // Instants réguliers : chaque tranche de 5 s reçoit un relevé.
            let now_ms = uptime_ms();
            let period = PERIOD_S * 1_000;
            std::thread::sleep(Duration::from_millis((now_ms / period + 1) * period - now_ms));
            let Some(m) = weak.upgrade() else { return };
            let up = uptime_ms();
            let ms = up - last;
            last = up;
            probe.follow(&paths());
            let (now, expected) = (wall(), anchor + up / 1_000);
            if now.abs_diff(expected) > CLOCK_STEP_S {
                let delta = now as i64 - expected as i64;
                anchor = anchor.saturating_add_signed(delta);
                m.lock().unwrap().shift(delta);
            }
            let (s, disks) = probe.read(anchor + up / 1_000, ms);
            let mut m = m.lock().unwrap();
            m.disks = disks;
            if ms <= GAP_MS {
                m.push(s);
            }
            if up - flushed >= FLUSH_S * 1_000 {
                flushed = up;
                m.flush(now);
            }
        }
    });
}
