//! Réparation des copies du Nœud (`securite.integrite-autoreparation`) et
//! fichiers illisibles (`protocols.integrite-lecture`) : un bloc altéré ou
//! absent chez le Nœud, reconstruit en lecture depuis la parité, lui est
//! signalé puis renvoyé ; un bloc irrécupérable est annoncé avec le nom du
//! fichier.

use std::collections::BTreeMap;
use std::sync::Arc;

use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::exchange::Refusal;
use serde_json::{json, Value};

use crate::daemon::{local_date, with_drive, Shared, RESCUE_TIMEOUT};
use crate::exchange::ExchangeError;
use crate::fs::BlockHash;
use crate::integrity::RepairRequest;

/// Nouvelle vérification d'un bloc illisible : le Nœud a pu le reconstruire.
const RECHECK_S: u64 = 600;

#[derive(Debug, Clone, Default)]
pub struct State {
    /// Blocs renvoyés au Nœud depuis le démarrage, et le dernier envoi.
    pub repaired: usize,
    pub last_repair: u64,
    /// Fichiers dont un bloc est confirmé illisible : bloc, vérifié le.
    pub damaged: BTreeMap<String, (BlockHash, u64)>,
}

impl State {
    pub fn count(&self) -> usize {
        self.repaired + self.damaged.len()
    }

    /// Erreur critique, avec le nom du fichier.
    pub fn alert(&self) -> Option<String> {
        let first = self.damaged.keys().next()?;
        Some(match self.damaged.len() {
            1 => format!("Fichier endommagé : {first}. Votre Nœud et ses partenaires ne peuvent plus le reconstituer ; remplacez-le depuis un autre appareil ou une version passée."),
            n => format!("Fichiers endommagés : {n}, dont {first}. Votre Nœud et ses partenaires ne peuvent plus les reconstituer ; remplacez-les depuis un autre appareil ou une version passée."),
        })
    }
}

/// Un tour, Nœud joignable.
pub async fn tick(sh: &Arc<Shared>) {
    let Some(d) = &sh.drive else { return };
    let (repairs, damaged) = with_drive(d, |g| (std::mem::take(&mut g.repairs), g.still_damaged())).await;
    let now = (sh.clock)();
    let mut left = Vec::new();
    for r in repairs {
        // Signalé d'abord : le Nœud constate l'altération avant qu'elle soit
        // réparée, et prévient son opérateur.
        let _ = sh.session.report_incident(&r.block_hash).await;
        match sh.session.put_block(r.block.clone()).await {
            Ok(h) if h == r.block_hash => {
                let mut s = sh.integrity.lock().unwrap();
                s.repaired += 1;
                s.last_repair = now;
                eprintln!("{}", s3m_protocol::i18n::tr("bloc altéré chez le Nœud : version reconstruite renvoyée"));
            }
            Err(ExchangeError::Network(_)) => left.push(r),
            // Refusé (quota, maintenance) : le Nœud le reconstruit lui-même, ou
            // la prochaine lecture recommence.
            _ => {}
        }
    }
    if !left.is_empty() {
        with_drive(d, move |g| g.repairs.extend(left)).await;
    }

    let known = std::mem::take(&mut sh.integrity.lock().unwrap().damaged);
    let mut confirmed = BTreeMap::new();
    let mut healed = Vec::new();
    for (path, block) in damaged {
        if let Some(k) = known.get(&path).filter(|k| k.0 == block && now < k.1.saturating_add(RECHECK_S)) {
            confirmed.insert(path, *k);
            continue;
        }
        match sh.session.get_block(&block).await {
            Ok(b) if hash_sha256(&b) == block => healed.push(path),
            // Altéré ou absent alors que le Nœud répond : dernier essai depuis
            // la parité, la lecture ayant pu échouer sur une panne passagère.
            Ok(_) | Err(ExchangeError::Refused(Refusal::NotFound)) => {
                match tokio::time::timeout(RESCUE_TIMEOUT, sh.rescue.get(&block)).await.ok().flatten() {
                    Some(b) if hash_sha256(&b) == block => {
                        with_drive(d, move |g| g.repairs.push(RepairRequest { block_hash: block, block: b })).await;
                        healed.push(path);
                    }
                    _ => {
                        confirmed.insert(path, (block, now));
                    }
                }
            }
            Err(_) => {
                if let Some(k) = known.get(&path) {
                    confirmed.insert(path, *k);
                }
            }
        }
    }
    sh.integrity.lock().unwrap().damaged = confirmed;
    if !healed.is_empty() {
        with_drive(d, move |g| g.damaged.retain(|p, _| !healed.contains(p))).await;
    }
}

/// Section « incidents d'intégrité » de « État de santé ».
pub fn status(sh: &Shared) -> Value {
    let s = sh.integrity.lock().unwrap();
    if s.count() == 0 {
        return json!([]);
    }
    let mut v = json!({});
    if s.repaired > 0 {
        v["blocs réparés chez le Nœud"] = json!(s.repaired);
        v["dernière réparation"] = json!(local_date(s.last_repair));
    }
    if !s.damaged.is_empty() {
        v["fichiers endommagés"] = json!(s.damaged.keys().collect::<Vec<_>>());
    }
    v
}
