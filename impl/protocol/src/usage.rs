//! Mesures de flux et d'espace (`protocols.mesures-flux`) : séries de
//! 288 tranches de 5 min, débits sur 10 s et latence lissée, partagés par le
//! Nœud et le Connecteur. Sans I/O : la persistance est celle de l'appelant
//! (`serde`).

use serde::{Deserialize, Serialize};

/// Durée d'une tranche (s) ; chaque tranche finit sur un multiple de 300 s.
pub const SLOT_SECONDS: u64 = 300;
/// Tranches gardées : 24 h glissantes.
pub const SLOTS: usize = 288;
/// Fenêtre de la moyenne glissante des débits (s).
pub const RATE_WINDOW_SECONDS: u64 = 10;
/// Intervalle minimal entre deux requêtes avec historique d'un Utilisateur.
pub const HISTORY_MIN_INTERVAL_SECONDS: u64 = 5;
/// Rythme des requêtes `GetUsage` sans historique.
pub const POLL_SECONDS: u64 = 30;
/// Effacement des séries d'un appareil resté sans requête.
pub const DEVICE_RETENTION_SECONDS: u64 = 86_400;

/// Fin de la tranche qui contient `now`.
pub fn slot_end(now: u64) -> u64 {
    (now / SLOT_SECONDS + 1) * SLOT_SECONDS
}

/// Ce que garde une tranche.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Kind {
    /// Somme des octets de la tranche ; 0 quand rien n'a tourné.
    #[default]
    Volume,
    /// Valeur en fin de tranche ; une tranche sans mesure reprend la
    /// dernière valeur connue.
    Capacity,
}

/// 288 tranches, la plus ancienne d'abord ; la dernière est la tranche en
/// cours, qui finit à `end_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Series {
    pub kind: Kind,
    pub end_at: u64,
    pub values: Vec<u64>,
}

impl Series {
    pub fn new(kind: Kind) -> Self {
        Series { kind, end_at: 0, values: vec![0; SLOTS] }
    }

    pub fn volume() -> Self {
        Self::new(Kind::Volume)
    }

    pub fn capacity() -> Self {
        Self::new(Kind::Capacity)
    }

    /// Fait glisser la fenêtre jusqu'à la tranche de `now`. Un instant
    /// antérieur (horloge reculée) ne déplace rien.
    pub fn advance(&mut self, now: u64) {
        if self.values.len() != SLOTS {
            self.values.resize(SLOTS, 0);
        }
        let end = slot_end(now);
        if self.end_at == 0 {
            self.end_at = end;
            return;
        }
        if end <= self.end_at {
            return;
        }
        let shift = ((end - self.end_at) / SLOT_SECONDS) as usize;
        let fill = match self.kind {
            Kind::Volume => 0,
            Kind::Capacity => *self.values.last().unwrap_or(&0),
        };
        if shift >= SLOTS {
            self.values.iter_mut().for_each(|v| *v = fill);
        } else {
            self.values.drain(..shift);
            self.values.extend(std::iter::repeat_n(fill, shift));
        }
        self.end_at = end;
    }

    /// Volume : ajoute `n` à la tranche en cours.
    pub fn add(&mut self, now: u64, n: u64) {
        self.advance(now);
        if let Some(v) = self.values.last_mut() {
            *v = v.saturating_add(n);
        }
    }

    /// Capacité : valeur courante, gardée en fin de tranche.
    pub fn set(&mut self, now: u64, value: u64) {
        self.advance(now);
        if let Some(v) = self.values.last_mut() {
            *v = value;
        }
    }

    /// Copie alignée sur `now`, prête à transmettre.
    pub fn at(&self, now: u64) -> Series {
        let mut s = self.clone();
        s.advance(now);
        s
    }

    /// Somme des 288 tranches (volume sur 24 h).
    pub fn total(&self, now: u64) -> u64 {
        self.at(now).values.iter().fold(0u64, |a, v| a.saturating_add(*v))
    }

    /// Dernière valeur (capacité courante).
    pub fn last(&self) -> u64 {
        *self.values.last().unwrap_or(&0)
    }

    /// Toutes les tranches nulles à `now`.
    pub fn is_zero(&self, now: u64) -> bool {
        self.at(now).values.iter().all(|v| *v == 0)
    }

    /// Somme tranche par tranche de séries de même nature (total du Nœud).
    pub fn sum<'a>(kind: Kind, now: u64, items: impl IntoIterator<Item = &'a Series>) -> Series {
        let mut out = Series::new(kind);
        out.advance(now);
        for s in items {
            let s = s.at(now);
            for (o, v) in out.values.iter_mut().zip(s.values.iter()) {
                *o = o.saturating_add(*v);
            }
        }
        out
    }
}

/// Débit en o/s, moyenne glissante sur [`RATE_WINDOW_SECONDS`]. Non
/// persisté : un redémarrage repart de 0.
#[derive(Debug, Clone, Default)]
pub struct Rate {
    at: u64,
    secs: [u64; RATE_WINDOW_SECONDS as usize],
}

impl Rate {
    fn advance(&mut self, now: u64) {
        if now <= self.at {
            return;
        }
        let gap = now - self.at;
        if gap >= RATE_WINDOW_SECONDS {
            self.secs = [0; RATE_WINDOW_SECONDS as usize];
        } else {
            for s in self.at + 1..=now {
                self.secs[(s % RATE_WINDOW_SECONDS) as usize] = 0;
            }
        }
        self.at = now;
    }

    pub fn add(&mut self, now: u64, n: u64) {
        self.advance(now);
        let i = (now % RATE_WINDOW_SECONDS) as usize;
        self.secs[i] = self.secs[i].saturating_add(n);
    }

    pub fn get(&self, now: u64) -> u64 {
        let mut r = self.clone();
        r.advance(now);
        r.secs.iter().sum::<u64>() / RATE_WINDOW_SECONDS
    }
}

/// Latence lissée : moyenne glissante de poids 1/8 ; 0 tant qu'aucune
/// mesure n'existe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Latency {
    pub ms: u32,
    /// Date de la dernière mesure (s Unix), 0 si jamais mesurée.
    pub at: u64,
}

impl Latency {
    pub fn observe(&mut self, now: u64, ms: u32) {
        let ms = ms.max(1);
        self.ms = if self.ms == 0 {
            ms
        } else {
            let a = i64::from(self.ms);
            (a + (i64::from(ms) - a) / 8).max(1) as u32
        };
        self.at = now;
    }
}

/// Flux dans les deux sens : séries 24 h et débits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub up: Series,
    pub down: Series,
    #[serde(skip)]
    pub rate_up: Rate,
    #[serde(skip)]
    pub rate_down: Rate,
}

impl Default for Flow {
    fn default() -> Self {
        Flow { up: Series::volume(), down: Series::volume(), rate_up: Rate::default(), rate_down: Rate::default() }
    }
}

impl Flow {
    /// `up` : vers le pair ; `down` : depuis le pair.
    pub fn record(&mut self, now: u64, up: u64, down: u64) {
        if up > 0 {
            self.up.add(now, up);
            self.rate_up.add(now, up);
        }
        if down > 0 {
            self.down.add(now, down);
            self.rate_down.add(now, down);
        }
        self.up.advance(now);
        self.down.advance(now);
    }

    pub fn is_zero(&self, now: u64) -> bool {
        self.up.is_zero(now) && self.down.is_zero(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_align_on_300_seconds() {
        assert_eq!(slot_end(0), 300);
        assert_eq!(slot_end(299), 300);
        assert_eq!(slot_end(300), 600);
        let mut s = Series::volume();
        s.add(1_000, 5);
        assert_eq!(s.end_at, 1_200);
        assert_eq!(s.values.len(), SLOTS);
        assert_eq!(s.last(), 5);
    }

    #[test]
    fn volume_sums_within_slot_and_zero_fills_gaps() {
        let mut s = Series::volume();
        s.add(1_000, 5);
        s.add(1_100, 7);
        assert_eq!(s.last(), 12);
        // Trois tranches plus tard, sans rien entre deux : 0.
        s.add(1_000 + 3 * SLOT_SECONDS, 1);
        let n = s.values.len();
        assert_eq!(&s.values[n - 4..], &[12, 0, 0, 1]);
        assert_eq!(s.total(1_000 + 3 * SLOT_SECONDS), 13);
    }

    #[test]
    fn capacity_keeps_last_value_across_gaps() {
        let mut s = Series::capacity();
        s.set(1_000, 40);
        s.set(1_010, 50);
        let later = s.at(1_000 + 2 * SLOT_SECONDS);
        let n = later.values.len();
        assert_eq!(&later.values[n - 3..], &[50, 50, 50]);
    }

    #[test]
    fn window_holds_24_hours() {
        let mut s = Series::volume();
        s.add(0, 9);
        assert_eq!(s.total(SLOT_SECONDS * (SLOTS as u64 - 1)), 9);
        assert_eq!(s.total(SLOT_SECONDS * SLOTS as u64), 0);
        let mut c = Series::capacity();
        c.set(0, 3);
        assert!(c.at(10 * 86_400).values.iter().all(|v| *v == 3));
    }

    #[test]
    fn clock_going_back_does_not_shift() {
        let mut s = Series::volume();
        s.add(10_000, 1);
        s.add(9_000, 2);
        assert_eq!(s.end_at, slot_end(10_000));
        assert_eq!(s.last(), 3);
    }

    #[test]
    fn sum_adds_slot_by_slot() {
        let mut a = Series::volume();
        let mut b = Series::volume();
        a.add(1_000, 2);
        b.add(1_000 + SLOT_SECONDS, 3);
        let t = Series::sum(Kind::Volume, 1_000 + SLOT_SECONDS, [&a, &b]);
        let n = t.values.len();
        assert_eq!(&t.values[n - 2..], &[2, 3]);
    }

    #[test]
    fn rate_is_ten_second_average() {
        let mut r = Rate::default();
        r.add(100, 1_000);
        r.add(105, 1_000);
        assert_eq!(r.get(105), 200);
        assert_eq!(r.get(109), 200);
        assert_eq!(r.get(110), 100);
        assert_eq!(r.get(120), 0);
    }

    #[test]
    fn latency_is_one_eighth_moving_average() {
        let mut l = Latency::default();
        l.observe(1, 80);
        assert_eq!(l.ms, 80);
        l.observe(2, 160);
        assert_eq!(l.ms, 90);
        assert_eq!(l.at, 2);
    }

    #[test]
    fn series_survive_serde() {
        let mut f = Flow::default();
        f.record(1_000, 10, 20);
        let s = serde_json::to_string(&f).unwrap();
        let g: Flow = serde_json::from_str(&s).unwrap();
        assert_eq!(g.up, f.up);
        assert_eq!(g.down.total(1_000), 20);
    }
}
