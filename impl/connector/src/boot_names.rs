//! Résolution des Nœuds d'amorçage désignés par un nom — id
//! `network.bootstrap`, component `connector`.
//! Réf. spec : docs/01-network-dht/bootstrap.md#noms.
//!
//! S3m résout le nom par le résolveur du système et ne donne à libp2p que
//! des adresses `/ip4/…`. Le transport DNS de libp2p n'est jamais activé :
//! un nom reçu d'un pair n'est donc jamais résolu.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use libp2p::Multiaddr;
use s3m_protocol::boot_names::BootName;

use crate::dht_directory::DhtClient;

/// Nouvel essai tant qu'aucun pair de l'annuaire n'est connecté.
pub const RETRY: Duration = Duration::from_secs(300);
/// Attente maximale d'une réponse du résolveur.
const TIMEOUT: Duration = Duration::from_secs(10);

type Resolved = Pin<Box<dyn Future<Output = Result<Vec<Ipv4Addr>, String>> + Send>>;
/// Résolveur : nom → adresses IPv4 (remplacé dans les tests).
pub type Resolver = Arc<dyn Fn(String) -> Resolved + Send + Sync>;

/// Résolveur du système d'exploitation.
pub fn system_resolver() -> Resolver {
    Arc::new(|host| {
        Box::pin(async move {
            let found = tokio::time::timeout(TIMEOUT, tokio::net::lookup_host((host, 0)))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| e.to_string())?;
            Ok(found
                .filter_map(|a| match a.ip() {
                    IpAddr::V4(v) => Some(v),
                    IpAddr::V6(_) => None,
                })
                .collect())
        })
    })
}

/// Adresses `/ip4/…` de `n`, ou la cause de l'échec.
async fn addresses(n: &BootName, resolve: &Resolver, allow_private: bool) -> Result<Vec<Multiaddr>, String> {
    let ips = resolve(n.host.clone()).await?;
    let a = n.addresses(&ips, allow_private);
    if a.is_empty() {
        return Err("no public IPv4 address".into());
    }
    Ok(a.iter().filter_map(|a| a.parse().ok()).collect())
}

/// Un seul passage, sans reprise : client de courte durée (assistant de
/// premier lancement), dont les requêtes suivent aussitôt.
pub async fn resolve_once(dht: &DhtClient, names: &[BootName], resolve: Resolver, allow_private: bool) {
    for n in names {
        if let Ok(a) = addresses(n, &resolve, allow_private).await {
            let _ = dht.add_peers(a).await;
        }
    }
}

/// Résout les noms au démarrage, puis toutes les `period` tant qu'aucun pair
/// de l'annuaire n'est connecté. Un échec ne fait qu'une ligne au journal
/// (`log`), répétée seulement si sa cause change.
pub async fn run(
    dht: DhtClient,
    names: Vec<BootName>,
    resolve: Resolver,
    period: Duration,
    allow_private: bool,
    log: impl Fn(String),
) {
    let mut last: HashMap<String, String> = HashMap::new();
    loop {
        match dht.connected_peers().await {
            Err(_) => return,
            Ok(0) => {
                for n in &names {
                    match addresses(n, &resolve, allow_private).await {
                        Ok(a) => {
                            last.remove(&n.host);
                            if dht.add_peers(a).await.is_err() {
                                return;
                            }
                        }
                        Err(e) if last.get(&n.host) != Some(&e) => {
                            log(format!("Nœud d'amorçage {} non résolu : {e}", n.host));
                            last.insert(n.host.clone(), e);
                        }
                        Err(_) => {}
                    }
                }
            }
            Ok(_) => {}
        }
        tokio::time::sleep(period).await;
    }
}
