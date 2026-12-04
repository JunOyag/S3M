//! Verrou de l'état du Nœud ([`crate::exchange::NodeService`]), chronométré.
//!
//! Même usage qu'un `std::sync::Mutex` (`lock().unwrap()`), mais chaque prise
//! retient l'endroit du code qui l'a demandée : une détention d'au moins
//! [`SLOW_HOLD`] est signalée au journal du Nœud, avec cet endroit. Tant que
//! le verrou est gardé, aucune requête ne peut être servie : c'est ce qui
//! rend le Nœud lent ou muet pour les Connecteurs.

use std::ops::{Deref, DerefMut};
use std::panic::Location;
use std::sync::{LockResult, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Détention à partir de laquelle la prise est signalée.
pub const SLOW_HOLD: Duration = Duration::from_secs(1);

type Report = Box<dyn Fn(String) + Send + Sync>;
static REPORT: OnceLock<Report> = OnceLock::new();

/// Destination des signalements (le journal du Nœud) ; la première
/// installée vaut pour tout le processus. Sans elle : sortie d'erreur.
pub fn set_report(f: impl Fn(String) + Send + Sync + 'static) {
    let _ = REPORT.set(Box::new(f));
}

pub(crate) fn report(msg: String) {
    match REPORT.get() {
        Some(f) => f(msg),
        None => eprintln!("{}", s3m_protocol::i18n::english(&msg)),
    }
}

/// Durée lisible au dixième de seconde.
pub(crate) fn secs(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64())
}

/// Verrou chronométré (voir le module).
#[derive(Debug, Default)]
pub struct ServiceLock<T>(std::sync::Mutex<T>);

impl<T> ServiceLock<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }

    /// Prend le verrou ; l'appelant est retenu pour le signalement.
    #[track_caller]
    pub fn lock(&self) -> LockResult<ServiceGuard<'_, T>> {
        let at = Location::caller();
        let wrap = |g| ServiceGuard { g: Some(g), at, since: Instant::now() };
        match self.0.lock() {
            Ok(g) => Ok(wrap(g)),
            Err(e) => Err(PoisonError::new(wrap(e.into_inner()))),
        }
    }

    pub fn into_inner(self) -> LockResult<T> {
        self.0.into_inner()
    }
}

/// Garde du verrou ; signale une détention longue en le rendant.
pub struct ServiceGuard<'a, T> {
    g: Option<MutexGuard<'a, T>>,
    at: &'static Location<'static>,
    since: Instant,
}

impl<T> Deref for ServiceGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.g.as_ref().expect("garde présente")
    }
}

impl<T> DerefMut for ServiceGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.g.as_mut().expect("garde présente")
    }
}

impl<T> Drop for ServiceGuard<'_, T> {
    fn drop(&mut self) {
        let held = self.since.elapsed();
        // Verrou rendu avant d'écrire au journal.
        self.g.take();
        if held >= SLOW_HOLD {
            let place = format!("{}:{}", self.at.file(), self.at.line());
            report(format!("verrou du Nœud gardé {} s ({place})", secs(held)));
        }
    }
}
