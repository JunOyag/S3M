//! Historique sur le disque : lignes scellées et enchaînées.

use std::path::{Path, PathBuf};

use s3m_core::k_self::phrase_history_seal;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{merge, Event, Kind};

/// État de la phrase, avec sa date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    ToVerify,
    Verified(u64),
    Doubted(u64),
    Lost(u64),
}

#[derive(Serialize, Deserialize)]
struct Line {
    le: u64,
    quoi: u8,
    appareil: String,
    sceau: String,
}

#[derive(Serialize, Deserialize)]
struct File {
    v: u32,
    lignes: Vec<Line>,
    /// Sceau du nombre de lignes : des lignes retirées à la fin se voient.
    fin: String,
    /// Rappel annuel de la vérification (simple réglage, sans sceau).
    #[serde(default = "yes")]
    rappel: bool,
}

fn yes() -> bool {
    true
}

/// Fichier de l'historique de la phrase gardée dans `seed`.
pub fn path_of(seed: &Path) -> PathBuf {
    let mut p = seed.as_os_str().to_owned();
    p.push(".historique");
    p.into()
}

/// Historique d'une phrase, sur le disque à chaque changement.
pub struct History {
    path: PathBuf,
    /// Clé privée de l'identité que la phrase redonne.
    private: Zeroizing<[u8; 32]>,
    device: [u8; 16],
    events: Vec<Event>,
    remind: bool,
}

impl History {
    fn empty(path: &Path, private: &[u8; 32], device: [u8; 16]) -> Self {
        Self { path: path.into(), private: Zeroizing::new(*private), device, events: Vec::new(), remind: true }
    }

    /// Nouvelle phrase : `first` est [`Kind::Created`] ou [`Kind::Typed`]. Un
    /// historique précédent est remplacé.
    pub fn start(path: &Path, private: &[u8; 32], device: [u8; 16], first: Kind, now: u64) -> std::io::Result<Self> {
        let mut h = Self::empty(path, private, device);
        h.save(vec![Event { at: now, kind: first, device }])?;
        Ok(h)
    }

    /// Relit l'historique. Absent ou altéré : les lignes encore valables sont
    /// gardées et [`Kind::Lost`] est inscrit.
    pub fn open(path: &Path, private: &[u8; 32], device: [u8; 16], now: u64) -> Self {
        let mut h = Self::empty(path, private, device);
        let (events, whole) = h.read();
        h.events = events;
        if !whole {
            let all = merge(&h.events, &[Event { at: h.decision_date(now), kind: Kind::Lost, device }]);
            // Disque en lecture seule : l'état reste « perdu » en mémoire.
            if h.save(all.clone()).is_err() {
                h.events = all;
            }
        }
        h
    }

    /// Lignes dont les sceaux se suivent, et si tout le fichier est valable.
    fn read(&mut self) -> (Vec<Event>, bool) {
        let Some(f) = std::fs::read(&self.path).ok().and_then(|b| serde_json::from_slice::<File>(&b).ok()) else {
            return (Vec::new(), false);
        };
        self.remind = f.rappel;
        let mut prev = [0u8; 32];
        let mut out = Vec::new();
        for l in &f.lignes {
            let device = hex::decode(&l.appareil).ok().and_then(|b| b.try_into().ok());
            let (Some(kind), Some(device)) = (Kind::from_code(l.quoi), device) else { return (out, false) };
            let e = Event { at: l.le, kind, device };
            let seal = self.seal(&prev, &e.bytes());
            if hex::encode(seal) != l.sceau {
                return (out, false);
            }
            prev = seal;
            out.push(e);
        }
        let whole = !out.is_empty() && hex::encode(self.end(&prev, out.len())) == f.fin;
        (out, whole)
    }

    fn seal(&self, prev: &[u8; 32], line: &[u8]) -> [u8; 32] {
        phrase_history_seal(&self.private, prev, line).expect("32 o demandés")
    }

    fn end(&self, prev: &[u8; 32], count: usize) -> [u8; 32] {
        self.seal(prev, &(count as u32).to_be_bytes())
    }

    /// Écrit `events`, puis les retient.
    fn save(&mut self, events: Vec<Event>) -> std::io::Result<()> {
        let mut prev = [0u8; 32];
        let lignes = events
            .iter()
            .map(|e| {
                prev = self.seal(&prev, &e.bytes());
                Line { le: e.at, quoi: e.kind as u8, appareil: hex::encode(e.device), sceau: hex::encode(prev) }
            })
            .collect();
        let f = File { v: 1, lignes, fin: hex::encode(self.end(&prev, events.len())), rappel: self.remind };
        crate::vault::write_private(&self.path, &serde_json::to_vec_pretty(&f)?)?;
        self.events = events;
        Ok(())
    }

    /// Date d'une décision : après la précédente, même dans la même seconde ou
    /// si l'horloge a reculé.
    fn decision_date(&self, now: u64) -> u64 {
        let last = self.events.iter().filter(|e| e.kind.decides()).map(|e| e.at + 1).max();
        now.max(last.unwrap_or(0))
    }

    /// Inscrit une ligne ; refusée si elle ne peut pas être écrite.
    pub fn add(&mut self, kind: Kind, now: u64) -> std::io::Result<()> {
        let at = if kind.decides() { self.decision_date(now) } else { now };
        self.save(merge(&self.events, &[Event { at, kind, device: self.device }]))
    }

    /// Reprend les lignes des autres appareils ; vrai si quelque chose a changé.
    pub fn adopt(&mut self, published: &[Event]) -> std::io::Result<bool> {
        let all = merge(&self.events, published);
        if all == self.events {
            return Ok(false);
        }
        self.save(all)?;
        Ok(true)
    }

    /// Rappel annuel de la vérification.
    pub fn remind(&self) -> bool {
        self.remind
    }

    pub fn set_remind(&mut self, on: bool) -> std::io::Result<()> {
        let before = std::mem::replace(&mut self.remind, on);
        let r = self.save(self.events.clone());
        if r.is_err() {
            self.remind = before;
        }
        r
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn shown(&self) -> impl Iterator<Item = &Event> {
        self.events.iter().filter(|e| e.kind == Kind::Shown)
    }

    /// La phrase peut-elle encore être affichée ?
    pub fn can_show(&self) -> bool {
        self.status() == Status::ToVerify
    }

    pub fn status(&self) -> Status {
        match self.events.iter().rfind(|e| e.kind.decides()) {
            None => Status::ToVerify,
            Some(e) => match e.kind {
                Kind::Doubted => Status::Doubted(e.at),
                Kind::Lost => Status::Lost(e.at),
                _ => Status::Verified(e.at),
            },
        }
    }
}
