//! Configuration du Nœud publiée dans l'annuaire et reprise à la restauration
//! (`deploiement.configuration-noeud#publication`, `#restauration`).

use s3m_protocol::node_config::NodeConfig;
use serde_json::{Map, Value};

use crate::alerts::AlertConfig;
use crate::daemon::Config;
use crate::exchange::AttachPolicy;
use crate::node2fa;

/// Réglages de `node.json` publiés.
pub const PUBLISHED: &[&str] = &[
    "bootstrap",
    "trusted_bootstrap",
    "dispersal",
    "upkeep",
    "partnering",
    "partner_policy",
    "attach",
    "record_user_ips",
    "history_days",
    "journal_days",
    "store_check",
    "monitoring",
    "upnp",
    "ipv6",
    "relay_server",
    "relay_limits",
    "relays",
    "force_relay",
    "mdns",
    "remote_admin",
];

/// Réglages propres à la machine, jamais publiés.
pub const MACHINE: &[&str] = &[
    "seed_file",
    "identity_index",
    "data_dir",
    "volumes",
    "listen",
    "dht_listen",
    "blocks_listen",
    "api_port",
    "admin_listen",
    "public_ip",
    "public_ip6",
    "public_port",
    "disk_thresholds",
];

/// Section des alertes : dans les secrets sur le disque, publiée avec le reste.
const ALERTS: &str = "alerts";

/// Attente après le dernier changement, et au plus après le premier.
pub const QUIET_S: u64 = 60;
pub const MAX_WAIT_S: u64 = 600;

/// Contenu à publier, sans date.
pub fn collect(config: &Config, alerts: &AlertConfig, attach: AttachPolicy, operator: &node2fa::State) -> NodeConfig {
    let mut all = match serde_json::to_value(config) {
        Ok(Value::Object(o)) => o,
        _ => Map::new(),
    };
    all.insert("attach".into(), serde_json::to_value(attach).unwrap_or(Value::Null));
    let mut out = Map::new();
    for k in PUBLISHED {
        if let Some(v) = all.remove(*k) {
            out.insert((*k).into(), v);
        }
    }
    out.insert(ALERTS.into(), serde_json::to_value(alerts).unwrap_or(Value::Null));
    NodeConfig {
        settings_json: Value::Object(out).to_string(),
        updated_at: 0,
        totp_disabled: operator.totp_disabled,
        // Compteur de signatures : trop changeant pour être publié.
        security_keys: operator.keys.iter().cloned().map(|mut k| {
            k.sign_count = 0;
            k
        }).collect(),
    }
}

fn same(a: &NodeConfig, b: &NodeConfig) -> bool {
    a.settings_json == b.settings_json && a.totp_disabled == b.totp_disabled && a.security_keys == b.security_keys
}

/// Regroupe les changements rapprochés.
#[derive(Debug, Default)]
pub struct Debounce {
    waiting: Option<(NodeConfig, u64, u64)>,
    /// Configuration au-delà de la limite publiable.
    pub too_large: bool,
}

impl Debounce {
    /// Configuration à publier maintenant ; `None` : garder `last`.
    pub fn next(&mut self, current: NodeConfig, last: Option<&NodeConfig>, now: u64) -> Option<NodeConfig> {
        if last.is_some_and(|l| same(l, &current)) {
            self.waiting = None;
            self.too_large = false;
            return None;
        }
        let (first, changed) = match &self.waiting {
            Some((c, first, changed)) if same(c, &current) => (*first, *changed),
            Some((_, first, _)) => (*first, now),
            None => (now, now),
        };
        self.waiting = Some((current.clone(), first, changed));
        // Première publication : sans attendre.
        if last.is_some() && now < changed + QUIET_S && now < first + MAX_WAIT_S {
            return None;
        }
        let c = NodeConfig { updated_at: changed, ..current };
        self.too_large = s3m_protocol::node_config::encode(&c).is_none();
        if self.too_large {
            return None;
        }
        self.waiting = None;
        Some(c)
    }
}

/// Réglages publiés, prêts à être appliqués.
#[derive(Debug, Default)]
pub struct Restored {
    /// `node.json` complété.
    pub file: Value,
    pub alerts: Option<AlertConfig>,
    pub attach: Option<AttachPolicy>,
    /// Réglages inconnus ou invalides, ignorés.
    pub ignored: Vec<String>,
}

/// Fusionne les réglages publiés dans `file`, un par un : un réglage refusé
/// n'empêche pas les autres.
pub fn merge(file: Value, published: &str) -> Restored {
    let mut out = Restored { file, ..Default::default() };
    let Ok(Value::Object(settings)) = serde_json::from_str::<Value>(published) else {
        out.ignored.push("settings_json".into());
        return out;
    };
    // Groupe absent du fichier : complété par ses valeurs actuelles, car un
    // groupe incomplet serait refusé en entier.
    let current = serde_json::from_value::<Config>(out.file.clone()).ok().and_then(|c| serde_json::to_value(c).ok());
    for (k, v) in settings {
        if let (true, Some(group)) = (v.is_object(), current.as_ref().and_then(|c| c.get(&k))) {
            out.file[&k] = group.clone();
        }
        if k == ALERTS {
            match serde_json::from_value(v) {
                Ok(a) => out.alerts = Some(a),
                Err(_) => out.ignored.push(k),
            }
        } else if PUBLISHED.contains(&k.as_str()) {
            put(&mut out, &[k], v);
        } else {
            out.ignored.push(k);
        }
    }
    out.attach = out.file.get("attach").and_then(|a| serde_json::from_value(a.clone()).ok());
    out
}

fn put(out: &mut Restored, path: &[String], v: Value) {
    if let Value::Object(o) = v {
        for (k, v) in o {
            put(out, &[path, &[k]].concat(), v);
        }
        return;
    }
    let mut next = out.file.clone();
    let mut cur = &mut next;
    for k in path {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        cur = cur.as_object_mut().expect("objet").entry(k.clone()).or_insert(Value::Null);
    }
    *cur = v;
    if serde_json::from_value::<Config>(next.clone()).is_ok() {
        out.file = next;
    } else {
        out.ignored.push(path.join("."));
    }
}
