//! Joignabilité des partenaires pendant l'absence du Nœud hôte
//! (`protocols.mesures-flux#joignabilite`) : son dernier rapport ne dit plus
//! rien de leur état présent. Le Connecteur les interroge alors lui-même
//! (`Probe`, sans identité) ; au retour du Nœud, son rapport fait foi.

use std::collections::BTreeMap;
use std::sync::Mutex;

use libp2p::Multiaddr;

use crate::dht_directory::DhtClient;
use crate::exchange::BlockClient;

/// Attente de l'annuaire : sans Nœud d'amorçage en ligne, une recherche
/// dure jusqu'à 60 s avant d'échouer.
const DIRECTORY_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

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
/// connue est noté injoignable : cet appareil ne peut pas l'atteindre
/// (annuaire muet, par exemple quand aucun Nœud n'est en ligne).
pub async fn probe_all(client: &BlockClient, dht: Option<&DhtClient>, partners: &[[u8; 32]], watch: &Watch) {
    let mut set = tokio::task::JoinSet::new();
    for id in partners {
        let (id, client, dht) = (*id, client.clone(), dht.cloned());
        let before = watch.lock().unwrap().get(&id).cloned().unwrap_or_default();
        set.spawn(async move {
            let mut addrs = before.addrs;
            if !before.ok {
                if let Some(d) = &dht {
                    let found = tokio::time::timeout(DIRECTORY_WAIT, crate::emergency::node_addrs(d, &id)).await;
                    let fresh = found.map(|x| x.1).unwrap_or_default();
                    if !fresh.is_empty() {
                        addrs = fresh;
                    }
                }
            }
            let ok = !addrs.is_empty() && crate::discovery::answers(&client, &addrs).await;
            (id, Seen { addrs, ok })
        });
    }
    while let Some(r) = set.join_next().await {
        if let Ok((id, seen)) = r {
            watch.lock().unwrap().insert(id, seen);
        }
    }
    watch.lock().unwrap().retain(|id, _| partners.contains(id));
}

/// Joignable d'après cet appareil ; `None` : pas encore interrogé. L'état du
/// dernier rapport du Nœud absent n'est jamais repris : il est périmé.
pub fn reachable(watch: &Watch, id: &[u8; 32]) -> Option<bool> {
    watch.lock().unwrap().get(id).map(|s| s.ok)
}
