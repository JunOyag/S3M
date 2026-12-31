//! s3m-connector — moteur du Connecteur (binaire Rust natif, spec
//! V3, `impl/TECH_STACK.md`). Lie `impl/core` et `impl/protocol`.
//!
//! Un module = un id `component: connector` de `impl/layers.yml`.

/// Version et date de compilation (`deploiement.packaging#version`).
pub const BUILD: s3m_protocol::build_info::BuildInfo = s3m_protocol::build_info!();

pub mod access;
pub mod app_lang;
pub mod audit;
pub mod block_cache;
pub mod admin_client;
pub mod boot_names;
pub mod bootstrap;
pub mod channel;
pub mod cli;
#[cfg(all(windows, feature = "folder"))]
pub mod cloud_folder;
pub mod contact_keys;
pub mod contacts;
pub mod daemon;
#[cfg(all(target_os = "linux", feature = "tray"))]
pub mod desktop;
pub mod dht_directory;
pub mod discovery;
pub mod drive;
pub mod emergency;
pub mod exchange;
pub mod explorer;
pub mod find_node;
pub mod folder_sync;
pub mod fs;
#[cfg(all(target_os = "linux", feature = "mount"))]
pub mod fuse_backend;
pub mod identities;
pub mod keychain;
pub mod integrity;
pub mod lan;
pub mod local_storage;
pub mod local_http;
pub mod mass_change;
pub mod mfa;
pub mod migration;
pub mod salt_rotation;
pub mod old_keys;
pub mod partner_watch;
pub mod publish;
pub mod remote;
pub mod repairs;
pub mod rescue;
pub mod rotation;
pub mod mount_errors;
pub mod setup;
pub mod s3_api;
pub mod s3_store;
pub mod s3_tls;
pub mod share_ops;
pub mod shares;
pub mod unsent;
pub mod uploads;
pub mod usage;
#[cfg(all(windows, feature = "mount"))]
pub mod winfsp_backend;
pub mod windows_names;
pub mod write_back;
pub mod write_queue;
