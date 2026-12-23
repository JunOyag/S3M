//! Nœuds d'amorçage de confiance du réseau **mainnet** — id
//! `network.reseaux` § Amorçage. Inscrits dans le code : les adresses
//! `bootstrap` de la configuration s'y ajoutent.

/// Multiaddrs `/ip4/…/tcp/…/p2p/<PeerId>` ; un Nœud peut aussi avoir un nom
/// (`/dns4/…`, `network.bootstrap#noms`), en plus de son adresse `/ip4`.
pub const TRUSTED: &[&str] = &[
    "/ip4/82.236.27.159/tcp/24500/p2p/12D3KooWEZBK2i3RmuB4RnbVxz6mHYVNcXNjMVDdavUqSpbxVY8D",
    "/dns4/tse.freeboxos.fr/tcp/24500/p2p/12D3KooWEZBK2i3RmuB4RnbVxz6mHYVNcXNjMVDdavUqSpbxVY8D",
];
