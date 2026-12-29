//! Clés des contacts, avec lesquelles on les invite à un partage
//! (`deploiement.contacts#cles`) : codes de contact vérifiés, gardés sur
//! l'appareil et dans l'espace de l'Utilisateur ([`TREE_PATH`], masqué) pour
//! ses autres appareils. L'entrée User n'a pas la place de les porter.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use s3m_protocol::contact_card::{self, Card};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::daemon::{with_drive, Shared};
use crate::drive::Drive;
use crate::fs::BlockHash;
use crate::keychain::TREE_DIR;

pub const FILE: &str = "cles-contacts.json";
pub const TREE_PATH: &str = "/.s3m/cles-contacts.json";
/// Codes gardés au plus (contacts et propriétaires de partages reçus).
const MAX_CARDS: usize = 1_000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactKeys {
    /// Identifiant (hex) → code de contact (`S3MC1:…`).
    cards: BTreeMap<String, String>,
    /// Version de clé maîtresse sous laquelle la copie de l'espace a été
    /// écrite : à réécrire après une rotation d'identité.
    #[serde(default)]
    key_version: u16,
    /// Racine déjà comparée à cette liste.
    #[serde(skip)]
    checked: Option<BlockHash>,
}

fn read(text: &str) -> Option<Card> {
    contact_card::open(&contact_card::from_text(text)?.ok()?)
}

impl ContactKeys {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(FILE)).ok().and_then(|b| Self::decode(&b)).unwrap_or_default()
    }

    /// Lit une liste ; un code illisible, ou rangé sous un autre identifiant,
    /// est écarté.
    fn decode(b: &[u8]) -> Option<Self> {
        let mut s: Self = serde_json::from_slice(b).ok()?;
        s.cards.retain(|id, t| read(t).is_some_and(|c| hex::encode(c.user_id) == *id));
        Some(s)
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let p = dir.join(FILE);
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).expect("sérialisable"))?;
        std::fs::rename(tmp, p)
    }

    /// Le code peut-il être retenu ? Une clé déjà connue n'est jamais
    /// remplacée par une autre du même algorithme : qui casserait Ed25519
    /// pourrait signer un code, pas prendre la place d'un contact connu.
    pub fn check(&self, card: &[u8]) -> Result<Card, String> {
        let new = contact_card::open(card).ok_or("code de contact incomplet ou altéré : copiez-le de nouveau en entier")?;
        let known = self.cards.get(&hex::encode(new.user_id)).and_then(|t| read(t));
        if known.is_some_and(|k| k.conflicts(&new)) {
            return Err("ce code de contact ne correspond pas à celui déjà enregistré pour cette personne : vérifiez-le avec elle".into());
        }
        Ok(new)
    }

    /// Retient un code ; vrai s'il apporte une clé.
    pub fn learn(&mut self, card: &[u8]) -> Result<bool, String> {
        let new = self.check(card)?;
        let id = hex::encode(new.user_id);
        let known = self.cards.get(&id).and_then(|t| read(t)).map_or(0, |k| {
            new.keys.iter().filter(|(a, _)| k.keys.iter().any(|(b, _)| a == b)).count()
        });
        // Rien de neuf, ou liste pleine d'autres personnes.
        if known == new.keys.len() || (self.cards.len() >= MAX_CARDS && !self.cards.contains_key(&id)) {
            return Ok(false);
        }
        self.cards.insert(id, contact_card::text(card));
        self.checked = None;
        Ok(true)
    }

    pub fn forget(&mut self, user_id: &str) {
        if self.cards.remove(&user_id.trim().to_lowercase()).is_some() {
            self.checked = None;
        }
    }

    pub fn code_of(&self, user_id: &str) -> Option<&str> {
        self.cards.get(user_id).map(String::as_str)
    }

    /// Clé ML-KEM du destinataire `user_id` ; `Ok(None)` : code pas encore reçu.
    pub fn kem_of(&self, user_id: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        match self.cards.get(&hex::encode(user_id)).and_then(|t| read(t)) {
            Some(c) => c.kem().map(|k| Some(k.to_vec())),
            None => Ok(None),
        }
    }

    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("sérialisable")
    }

    /// Un tour de synchronisation avec la copie de l'espace, écrite seulement
    /// si l'espace est à `node_root`, la racine du Nœud. Rend `(liste changée, copie
    /// écrite)`. Les codes s'ajoutent d'un appareil à l'autre ; `deleted` :
    /// contacts supprimés, dont le code s'oublie partout.
    pub fn sync(&mut self, d: &mut Drive, deleted: &[String], node_root: Option<&BlockHash>) -> (bool, bool) {
        let before = (self.cards.clone(), self.key_version);
        let changed = |k: &Self| k.cards != before.0 || (k.key_version != before.1 && !k.cards.is_empty());
        deleted.iter().for_each(|id| self.forget(id));
        let (root, version) = (d.root_hash(), d.key_version());
        if d.pending() > 0 || (self.checked == Some(root) && self.key_version == version) {
            return (changed(self), false);
        }
        let there = match d.stat(TREE_PATH) {
            Ok(None) => None,
            Ok(Some(_)) => match d.read(TREE_PATH, 0, usize::MAX) {
                Ok(b) => Some(Self::decode(&b).unwrap_or_default()),
                // Illisible : ancienne clé déjà supprimée, sinon Nœud muet.
                Err(_) if self.key_version < version => Some(Self::default()),
                Err(_) => return (changed(self), false),
            },
            Err(_) => return (changed(self), false),
        };
        for (id, t) in there.iter().flat_map(|k| &k.cards) {
            if !deleted.contains(id) {
                if let Some(Ok(b)) = contact_card::from_text(t) {
                    let _ = self.learn(&b);
                }
            }
        }
        let same = there.as_ref().map_or(self.cards.is_empty(), |k| k.cards == self.cards);
        // Écrite sous l'ancienne clé, ou origine inconnue (appareil neuf).
        let fresh = there.is_none() || there.as_ref().is_some_and(|k| k.key_version == version);
        if same && fresh {
            self.key_version = version;
            self.checked = Some(root);
            return (changed(self), false);
        }
        // Copie écrite seulement sur la racine du Nœud : sinon elle ferait un
        // conflit avec celle d'un autre appareil.
        if node_root != Some(&root) {
            return (changed(self), false);
        }
        self.key_version = version;
        let bytes = self.encode();
        let wrote = (|| {
            if d.stat(TREE_DIR)?.is_none() {
                d.create(TREE_DIR, true)?;
            }
            if d.stat(TREE_PATH)?.is_none() {
                d.create(TREE_PATH, false)?;
            }
            d.set_size(TREE_PATH, 0)?;
            d.write(TREE_PATH, 0, &bytes)?;
            Ok::<(), crate::drive::DriveError>(())
        })();
        (changed(self), wrote.is_ok())
    }
}

/// Un tour, Nœud joignable. Sa racine n'est demandée que s'il reste une copie
/// à écrire.
pub async fn tick(sh: &Arc<Shared>) {
    if sh.drive.is_none() || step(sh, None).await {
        return;
    }
    let read = sh.session.commit_root(&[0u8; 32], &[0u8; 32]);
    let Ok(Ok((_, root))) = tokio::time::timeout(std::time::Duration::from_secs(10), read).await else { return };
    let Ok(root) = BlockHash::try_from(root.as_slice()) else { return };
    step(sh, Some(root)).await;
}

/// Rend vrai s'il ne reste rien à faire pour ce tour.
async fn step(sh: &Arc<Shared>, node_root: Option<BlockHash>) -> bool {
    let Some(d) = &sh.drive else { return true };
    let s = sh.clone();
    let (wrote, settled) = with_drive(d, move |g| {
        let deleted: Vec<String> = s.contacts.lock().unwrap().marks.iter().map(|m| m.user_id.clone()).collect();
        let mut keys = s.contact_keys.lock().unwrap();
        let (changed, wrote) = keys.sync(g, &deleted, node_root.as_ref());
        if changed || wrote {
            if let Err(e) = keys.save(&s.config.data_dir) {
                eprintln!("{FILE} : {e}");
            }
        }
        (wrote, g.pending() > 0 || keys.checked == Some(g.root_hash()))
    })
    .await;
    if wrote {
        sh.wake.notify_one();
    }
    settled
}

/// Retient et enregistre un code.
pub fn learn(sh: &Shared, card: &[u8]) -> Result<(), String> {
    let mut k = sh.contact_keys.lock().unwrap();
    if k.learn(card)? {
        k.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Code lu dans le partage reçu de `owner` (`protocols.partage#code-de-contact`).
pub fn learn_from_share(sh: &Shared, owner: &[u8; 32], card: &[u8]) {
    let deleted = sh.contacts.lock().unwrap().marks.iter().any(|m| m.user_id == hex::encode(owner));
    if !deleted && contact_card::open(card).is_some_and(|c| c.user_id == *owner) {
        if let Err(e) = learn(sh, card) {
            eprintln!("{}", s3m_protocol::i18n::tr(&e));
        }
    }
}

/// Identifiant saisi, ou code de contact : `(identifiant hex, code)`.
pub fn read_input(s: &str) -> Result<(String, Option<Vec<u8>>), String> {
    match contact_card::from_text(s) {
        Some(b) => {
            let b = b?;
            let id = contact_card::open(&b).map(|c| hex::encode(c.user_id)).unwrap_or_default();
            Ok((id, Some(b)))
        }
        None => Ok((s.trim().to_string(), None)),
    }
}

/// Codes d'un export de contacts (champ `code` de chaque contact).
pub fn codes_in(export: &str) -> Vec<Vec<u8>> {
    let v: Value = serde_json::from_str(export).unwrap_or_default();
    let list = v.get("list").unwrap_or(&v).as_array().cloned().unwrap_or_default();
    list.iter().filter_map(|c| contact_card::from_text(c.get("code")?.as_str()?)?.ok()).collect()
}
