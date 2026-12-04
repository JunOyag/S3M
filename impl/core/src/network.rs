//! Réseau courant (mainnet ou testnet) — id `network.reseaux`.
//! Réf. spec : docs/01-network-dht/reseaux.md.
//!
//! L'identité du réseau est liée cryptographiquement à chaque couche :
//! indice de réseau dans le chemin de dérivation
//! (`m/0x703270'/<n>'/<role>'/<index>'`) et préfixe de réseau sur toute
//! chaîne de séparation de domaines `s3m/…` (KDF, étiquettes de signature,
//! AAD, hachages) : `s3m/<chemin>` devient `s3m/<réseau>/<chemin>`.
//!
//! Le réseau est choisi une fois au lancement ([`set_current`], option
//! `--net` des exécutables), mainnet par défaut. Pour les tests, [`with`]
//! le surcharge sur le thread courant, ce qui permet de faire cohabiter les
//! deux réseaux dans un même processus.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

/// Réseau S3m. Les deux réseaux sont hermétiques.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Network {
    /// Réseau de production (par défaut).
    #[default]
    Mainnet,
    /// Réseau d'essais.
    Testnet,
}

impl Network {
    /// Les deux réseaux.
    pub const ALL: [Network; 2] = [Network::Mainnet, Network::Testnet];

    /// Nom (`<réseau>`) : `mainnet` ou `testnet`.
    pub fn name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
        }
    }

    /// Indice de réseau du chemin de dérivation (avant durcissement) :
    /// mainnet `1'`, testnet `2'`.
    pub fn derivation_index(self) -> u32 {
        match self {
            Network::Mainnet => 1,
            Network::Testnet => 2,
        }
    }

    /// Réseau d'après son nom (`mainnet`, `testnet`, casse indifférente).
    pub fn parse(s: &str) -> Option<Network> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mainnet" => Some(Network::Mainnet),
            "testnet" => Some(Network::Testnet),
            _ => None,
        }
    }

    /// Chaîne de séparation de domaines de ce réseau : `s3m/<chemin>` devient
    /// `s3m/<réseau>/<chemin>` ; une chaîne qui ne commence pas par `s3m/`
    /// est rendue telle quelle.
    pub fn tag(self, label: &str) -> String {
        match label.strip_prefix("s3m/") {
            Some(rest) => format!("s3m/{}/{rest}", self.name()),
            None => label.to_string(),
        }
    }

    /// [`Network::tag`] sur des octets.
    pub fn tag_bytes(self, label: &[u8]) -> Vec<u8> {
        match label.strip_prefix(b"s3m/") {
            Some(rest) => {
                let mut v = format!("s3m/{}/", self.name()).into_bytes();
                v.extend_from_slice(rest);
                v
            }
            None => label.to_vec(),
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Network {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Network::parse(s).ok_or_else(|| format!("réseau inconnu : {s} (mainnet ou testnet)"))
    }
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    static OVERRIDE: Cell<Option<Network>> = const { Cell::new(None) };
}

fn to_u8(n: Network) -> u8 {
    match n {
        Network::Mainnet => 0,
        Network::Testnet => 1,
    }
}

/// Fixe le réseau du processus (au lancement, avant toute dérivation).
pub fn set_current(n: Network) {
    GLOBAL.store(to_u8(n), Ordering::SeqCst);
}

/// Réseau courant : surcharge du thread ([`with`]), sinon celui du processus.
pub fn current() -> Network {
    OVERRIDE.with(|o| o.get()).unwrap_or_else(|| match GLOBAL.load(Ordering::SeqCst) {
        1 => Network::Testnet,
        _ => Network::Mainnet,
    })
}

/// Exécute `f` avec `n` pour réseau courant sur ce thread (tests).
pub fn with<R>(n: Network, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Network>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OVERRIDE.with(|o| o.set(self.0));
        }
    }
    let _restore = Restore(OVERRIDE.with(|o| o.replace(Some(n))));
    f()
}

/// [`Network::tag`] sous le réseau courant.
pub fn tag(label: &str) -> String {
    current().tag(label)
}

/// [`Network::tag_bytes`] sous le réseau courant.
pub fn tag_bytes(label: &[u8]) -> Vec<u8> {
    current().tag_bytes(label)
}
