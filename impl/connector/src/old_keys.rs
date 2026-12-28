//! Trousseau des anciennes clés après une rotation d'identité
//! (`securite.incidents-compromissions#trousseau`) : recréé dans l'espace tant
//! que des éléments en dépendent, supprimé quand plus rien n'en dépend.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::daemon::{known_versions, local_date, read_versions, with_drive, Shared};
use crate::fs::BlockHash;
use crate::keychain::{Keychain, FILE, TREE_DIR, TREE_PATH};

pub const SECTION: &str = "anciennes clés";
pub const DISMISS: &str = "dismiss_old_keys";
const STATE_FILE: &str = "anciennes-cles.json";
/// Écart admis entre l'horloge de l'appareil et celle du Nœud.
const MARGIN_S: u64 = 86_400;
/// Nouveau comptage d'une racine changée, au plus.
const RECOUNT_S: u64 = 600;
/// Éléments comptés au plus : au-delà, le trousseau est gardé.
pub const MAX_ITEMS: usize = 1_000_000;

/// Dernier comptage : racine, éléments à l'ancienne clé (`None` : inconnu).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    pub root: BlockHash,
    pub items: Option<usize>,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    /// Plus aucun élément à l'ancienne clé depuis (0 : il en reste). Une
    /// version remplacée avant peut encore en contenir.
    clean_since: u64,
    /// Trousseau supprimé, message pas encore lu.
    removed_at: u64,
}

impl State {
    fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(self, dir: &Path) {
        let _ = std::fs::write(dir.join(STATE_FILE), serde_json::to_vec(&self).expect("sérialisable"));
    }
}

/// Nouvelle rotation : tout est à recompter.
pub fn forget(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(STATE_FILE));
}

/// Un tour ; `now_please` : compte sans attendre [`RECOUNT_S`].
pub async fn tick(sh: &Arc<Shared>, now_please: bool) {
    let Some(d) = &sh.drive else { return };
    let dir = &sh.config.data_dir;
    let Some(kc) = Keychain::load(dir).filter(|k| !k.chain.is_empty()) else { return };
    let now = (sh.clock)();
    let last = *sh.old_items.lock().unwrap();
    let version = kc.version;
    let seen = with_drive(d, move |g| {
        if g.pending() > 0 || g.key_version() < version {
            return None;
        }
        let present = match g.stat(TREE_PATH) {
            Ok(m) => m.is_some(),
            Err(_) => return None,
        };
        let root = g.root_hash();
        let c = match last {
            Some(c) if c.root == root => c,
            // Racine changée depuis peu : rien de pressé si le trousseau est là.
            Some(c) if present && !now_please && now < c.at.saturating_add(RECOUNT_S) => return None,
            _ => Counted { root, items: g.old_key_items(MAX_ITEMS), at: now },
        };
        Some((present, c))
    });
    let Some((present, c)) = seen.await else { return };
    *sh.old_items.lock().unwrap() = Some(c);
    let mut st = State::load(dir);
    if c.items != Some(0) {
        if st.clean_since != 0 {
            st.clean_since = 0;
            st.save(dir);
        }
        if !present && is_node_root(sh, &c.root).await {
            write(sh, kc).await;
        }
        return;
    }
    if st.clean_since == 0 {
        st.clean_since = now.max(1);
        st.save(dir);
    }
    if !history_free(sh, st.clean_since) || !is_node_root(sh, &c.root).await {
        return;
    }
    // Deux temps : retiré de l'espace, puis, une fois ce retrait validé et
    // tout recompté, oublié par cet appareil.
    if present {
        let gone = with_drive(d, move |g| g.root_hash() == c.root && g.pending() == 0 && g.remove(TREE_PATH).is_ok()).await;
        if gone {
            sh.wake.notify_one();
        }
        return;
    }
    if (Keychain { version, chain: Vec::new() }).save(dir).is_err() {
        return;
    }
    with_drive(d, move |g| {
        if let Some(k) = g.keys().get(&version).copied() {
            g.set_keys([(version, k)].into(), version);
        }
    })
    .await;
    st.removed_at = now.max(1);
    st.save(dir);
    eprintln!("{}", s3m_protocol::i18n::tr("anciennes clés supprimées : plus aucun élément n'en dépend"));
}

/// Plus aucune version gardée d'avant le rechiffrement complet ? D'après les
/// versions connues, puis confirmé par le Nœud.
fn history_free(sh: &Shared, clean_since: u64) -> bool {
    let free = |h: &crate::daemon::HistoryView| h.versions.iter().all(|v| v.valid_from > clean_since.saturating_add(MARGIN_S));
    if known_versions(sh).is_some_and(|h| !free(&h)) {
        return false;
    }
    tokio::task::block_in_place(|| read_versions(sh)).is_ok_and(|h| free(&h))
}

/// Espace local identique à celui du Nœud : écrit plus tôt, le trousseau
/// ferait une copie de conflit avec celui d'un autre appareil.
async fn is_node_root(sh: &Shared, ours: &BlockHash) -> bool {
    let read = sh.session.commit_root(&[0u8; 32], &[0u8; 32]);
    matches!(tokio::time::timeout(Duration::from_secs(10), read).await, Ok(Ok((_, cur))) if cur == *ours)
}

/// Trousseau absent de l'espace alors que des éléments en dépendent : réécrit
/// (rotation différée, ou fichier supprimé).
async fn write(sh: &Shared, kc: Keychain) {
    let Some(d) = &sh.drive else { return };
    let ok = with_drive(d, move |g| {
        if !matches!(g.stat(TREE_PATH), Ok(None)) {
            return false;
        }
        if g.stat(TREE_DIR).ok().flatten().is_none() && g.create(TREE_DIR, true).is_err() {
            return false;
        }
        g.create(TREE_PATH, false).is_ok() && g.write(TREE_PATH, 0, &kc.encode()).is_ok()
    })
    .await;
    if ok {
        eprintln!("{}", s3m_protocol::i18n::tr("trousseau réécrit dans l'espace"));
    }
}

/// Section « anciennes clés » de « Mon compte ».
pub fn status(sh: &Shared, v: &mut Value) {
    let dir = &sh.config.data_dir;
    if !dir.join(FILE).exists() {
        return;
    }
    let st = State::load(dir);
    if st.removed_at > 0 {
        v[SECTION] = json!({
            "_contenu": { "état": format!("Supprimées le {} : plus aucun élément n'en dépend.", local_date(st.removed_at)) },
            "_formulaires": [ { "nom": DISMISS, "libellé": "J'ai compris", "champs": [] } ],
        });
        return;
    }
    if Keychain::load(dir).is_none_or(|k| k.chain.is_empty()) {
        return;
    }
    let (state, note) = match sh.old_items.lock().unwrap().and_then(|c| c.items) {
        Some(0) => (
            "Conservées : tout est rechiffré, mais des versions passées en dépendent encore.".to_string(),
            "S3m les supprimera seul quand ces versions auront expiré, ou une fois l'historique purgé.",
        ),
        Some(1) => ("Conservées : nécessaires tant qu'un élément n'est pas rechiffré.".to_string(), REENCRYPT),
        Some(n) => (format!("Conservées : nécessaires tant que {n} éléments ne sont pas rechiffrés."), REENCRYPT),
        None => ("Conservées : vérification en cours.".to_string(), REENCRYPT),
    };
    v[SECTION] = json!({ "_contenu": { "état": state, "_note": note } });
}

const REENCRYPT: &str = "Clés d'avant votre changement d'identité, elles-mêmes chiffrées avec la nouvelle. Pour ne plus en dépendre : page Mes fichiers, « Tout rechiffrer ici ».";

pub fn dismiss(sh: &Shared) -> Result<Value, String> {
    let dir = &sh.config.data_dir;
    State { removed_at: 0, ..State::load(dir) }.save(dir);
    Ok(json!({ "ok": true, "message": "Message effacé" }))
}
