//! Coût du contrôle des preuves VDF — id `network.vdf-identity`.
//! Réf. spec : docs/01-network-dht/vdf-identity.md#cout-du-controle.
//!
//! Contrôler une preuve prend de l'ordre de 20 ms, en fabriquer une fausse
//! rien du tout. Une preuve reconnue n'est donc contrôlée qu'une fois, et une
//! origine qui en envoie de fausses n'en fait plus contrôler avant la minute
//! suivante.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use s3m_core::symmetric_suite::hash_sha256;

use crate::dht_directory::SharedVdfVerifier;
use crate::dht_guard::is_shared;

/// Preuves reconnues retenues.
pub const KNOWN: usize = 4096;
/// Preuves fausses contrôlées par minute et par origine.
pub const FAILURES: u32 = 8;
/// Idem pour une origine commune à beaucoup de monde.
pub const FAILURES_SHARED: u32 = 64;

/// Le même vérificateur, qui retient les preuves reconnues.
pub fn remembering(vdf: SharedVdfVerifier) -> SharedVdfVerifier {
    let known: Mutex<VecDeque<[u8; 32]>> = Mutex::default();
    Arc::new(move |id, p| {
        // Longueurs comprises : deux preuves découpées autrement diffèrent.
        let lens = [(p.y.len() as u64).to_be_bytes(), (p.pi.len() as u64).to_be_bytes()].concat();
        let key = hash_sha256(&[&id[..], &lens, &p.y, &p.pi].concat());
        if known.lock().unwrap().contains(&key) {
            return Ok(true);
        }
        let ok = vdf(id, p)?;
        if ok {
            let mut k = known.lock().unwrap();
            if k.len() >= KNOWN {
                k.pop_front();
            }
            k.push_back(key);
        }
        Ok(ok)
    })
}

/// Preuves fausses reçues, par origine ([`crate::dht_guard::source_of`]).
#[derive(Default)]
pub struct Failures {
    minute: u64,
    by: HashMap<String, u32>,
}

impl Failures {
    /// Une preuve de `source` peut-elle encore être contrôlée ?
    pub fn allowed(&mut self, source: &str, now: u64) -> bool {
        if self.minute != now / 60 {
            self.minute = now / 60;
            self.by.clear();
        }
        let most = if is_shared(source) { FAILURES_SHARED } else { FAILURES };
        self.by.get(source).is_none_or(|n| *n < most)
    }

    pub fn failed(&mut self, source: &str) {
        *self.by.entry(source.to_string()).or_default() += 1;
    }
}
