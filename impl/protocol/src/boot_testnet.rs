//! Nœuds d'amorçage de confiance du réseau **testnet** — id
//! `network.reseaux` § Amorçage. Inscrits dans le code : les adresses
//! `bootstrap` de la configuration s'y ajoutent.
//!
//! `PeerId` à corriger une fois le Nœud d'amorçage relancé sur testnet
//! (identité distincte par réseau, `impl/SPEC_GAPS.md`).

/// Multiaddrs `/ip4/…/tcp/…/p2p/<PeerId>`.
pub const TRUSTED: &[&str] = &[
    "/ip4/82.236.27.159/tcp/20885/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d",
];
