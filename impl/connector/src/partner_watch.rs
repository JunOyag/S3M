//! Joignabilité des partenaires pendant l'absence du Nœud hôte
//! (`protocols.mesures-flux#joignabilite`) : son dernier rapport ne dit plus
//! rien de leur état présent. Le Connecteur les interroge alors lui-même
//! (`Probe`, sans identité) ; au retour du Nœud, son rapport fait foi.

use std::collections::BTreeMap;
use std::sync::Mutex;

use libp2p::Multiaddr;

use crate::dht_directory::DhtClient;
use crate::exchange::BlockClient;

/// Partenaire interrogé : adresses connues et dernière issue.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub addrs: Vec<Multiaddr>,
    pub ok: bool,
}

/// Par `node_id` ; vide tant que le Nœud hôte répond.
pub type Watch = Mutex<BTreeMap<[u8; 32], Seen>>;

/// Interroge chaque partenaire, en parallèle. Les adresses viennent de
/// l'annuaire, relues quand aucune ne répond. Un partenaire sans adresse
/// connue n'est pas noté : le dernier rapport du Nœud reste affiché.
pub async fn probe_all(client: &BlockClient, dht: Option<&DhtClient>, partners: &[[u8; 32]], watch: &Watch) {
    let mut set = tokio::task::JoinSet::new();
    for id in partners {
        let (id, client, dht) = (*id, client.clone(), dht.cloned());
        let before = watch.lock().unwrap().get(&id).cloned().unwrap_or_default();
        set.spawn(async move {
            let mut addrs = before.addrs;
            if !before.ok {
                if let Some(d) = &dht {
                    let fresh = crate::emergency::node_addrs(d, &id).await.1;
                    if !fresh.is_empty() {
                        addrs = fresh;
                    }
                }
            }
            let ok = crate::discovery::answers(&client, &addrs).await;
            (id, Seen { addrs, ok })
        });
    }
    while let Some(r) = set.join_next().await {
        if let Ok((id, seen)) = r {
            if !seen.addrs.is_empty() {
                watch.lock().unwrap().insert(id, seen);
            }
        }
    }
    watch.lock().unwrap().retain(|id, _| partners.contains(id));
}

/// État affiché : la réponse obtenue par cet appareil, sinon celui du
/// rapport du Nœud.
pub fn reachable(watch: &Watch, id: &[u8; 32], reported: bool) -> bool {
    watch.lock().unwrap().get(id).map_or(reported, |s| s.ok)
}
