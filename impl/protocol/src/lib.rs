//! s3m-protocol — logique protocolaire commune au Nœud et au
//! Connecteur (spec V3, `impl/TECH_STACK.md`). Aucune I/O.
//!
//! - [`fb`] : types FlatBuffers générés par `flatc` depuis `schemas/**/*.fbs`
//!   (Phase 1). **Ne pas éditer** `src/generated/` : régénérer avec
//!   `bash impl/protocol/gen.sh`.
//! - [`dht`] : enveloppes DHT signées et règles de vérification
//!   (`network.dht-directory`, partie commune).
//! - [`layout`] : capacités de bloc mesurées sur les types générés.

#[allow(
    clippy::all,
    clippy::pedantic,
    dead_code,
    unused_imports,
    non_snake_case,
    non_camel_case_types,
    unsafe_op_in_unsafe_fn,
    mismatched_lifetime_syntaxes
)]
#[rustfmt::skip]
mod generated;

/// Espaces de noms FlatBuffers (`S3m.Dispersal`, `.Emergency`,
/// `.FS`, `.Node`, `.Dht`).
pub use generated::s3m as fb;

pub mod admin;
pub mod boot_mainnet;
pub mod build_info;
pub mod boot_names;
pub mod boot_testnet;
pub mod code_2fa;
pub mod contact_card;
pub mod dht;
pub mod dispersal;
pub mod emergency;
pub mod entries;
pub mod exchange;
pub mod i18n;
pub mod key_upgrade;
mod i18n_catalog;
pub mod index;
pub mod layout;
pub mod local_api;
pub mod local_fs;
pub mod message;
pub mod mfa;
pub mod migration;
pub mod network;
pub mod node_config;
#[cfg(feature = "vault")]
pub mod phrase_backup;
pub mod phrase_history;
pub mod phrase_proof;
#[cfg(feature = "vault")]
pub mod presence;
pub mod pseudo;
pub mod rotation;
pub mod share;
pub mod snapshot;
pub mod usage;
#[cfg(feature = "webauthn")]
pub mod webauthn;
#[cfg(feature = "vault")]
pub mod vault;
#[cfg(all(feature = "secret-service", target_os = "linux"))]
mod secret_service;
