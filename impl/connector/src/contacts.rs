//! Contacts du Connecteur : identifiants S3m d'autres utilisateurs et
//! pseudo choisi localement, conservés dans `contacts.json` (données de
//! l'identité). Les partages acceptent le pseudo d'un contact à la place de
//! son identifiant ; les écrans l'affichent au lieu de l'empreinte.
//! Synchronisés entre appareils par l'entrée User (`deploiement.contacts`) :
//! [`Contacts::records`] à publier, [`Contacts::adopt`] à la lecture.

use std::path::Path;

use s3m_protocol::entries::{merge_contacts, ContactRec, MAX_CONTACTS};
use serde::{Deserialize, Serialize};

pub const CONTACTS_FILE: &str = "contacts.json";

/// Un contact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// Pseudo choisi par l'utilisateur (vide : aucun).
    pub pseudo: String,
    /// Identifiant S3m (`user_id`, hex).
    pub user_id: String,
    /// Dernière modification : la plus récente l'emporte entre appareils.
    #[serde(default)]
    pub updated_at: u64,
}

/// Contact supprimé, gardé pour qu'un autre appareil ne le ramène pas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    pub user_id: String,
    pub updated_at: u64,
}

/// Carnet de contacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contacts {
    pub list: Vec<Contact>,
    /// Marques de suppression.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<Mark>,
    /// Identifiant de l'identité elle-même (hex) : jamais un contact
    /// (`deploiement.contacts#fusion`, `deploiement.packaging#contacts`).
    #[serde(skip)]
    pub own: Option<String>,
}

/// Identifiant S3m saisi : 64 caractères hexadécimaux.
pub fn parse_user_id(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| "identifiant : 64 caractères hexadécimaux attendus".to_string())
}

impl Contacts {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(CONTACTS_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Carnet de l'identité `pub_user` : son propre identifiant en est
    /// retiré et sera refusé ensuite.
    pub fn for_identity(mut self, pub_user: &[u8; 32]) -> Self {
        let id = hex::encode(pub_user);
        self.list.retain(|c| c.user_id != id);
        self.own = Some(id);
        self
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let p = dir.join(CONTACTS_FILE);
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).expect("sérialisable"))?;
        std::fs::rename(tmp, p)
    }

    /// Ajoute, ou modifie le contact `previous` (identifiant hex). Changer
    /// l'identifiant supprime l'ancien contact et en crée un nouveau.
    pub fn upsert(
        &mut self,
        previous: Option<&str>,
        pseudo: &str,
        user_id: &str,
        now: u64,
    ) -> Result<(), String> {
        let pseudo = s3m_protocol::pseudo::sanitize(pseudo.trim());
        let id = hex::encode(parse_user_id(user_id)?);
        if self.own.as_deref() == Some(id.as_str()) {
            return Err("c'est votre propre identifiant".into());
        }
        let prev = previous.map(|p| p.trim().to_lowercase());
        let other = |c: &Contact| prev.as_deref() != Some(c.user_id.as_str());
        if self.list.iter().any(|c| other(c) && c.user_id == id) {
            return Err("cet identifiant est déjà dans vos contacts".into());
        }
        if !pseudo.is_empty()
            && self
                .list
                .iter()
                .any(|c| other(c) && c.pseudo.to_lowercase() == pseudo.to_lowercase())
        {
            return Err(format!("le pseudo « {pseudo} » est déjà pris"));
        }
        if pseudo.len() == 64 && parse_user_id(&pseudo).is_ok() {
            return Err("un pseudo ne peut pas être un identifiant".into());
        }
        let current = prev.and_then(|p| self.list.iter().position(|x| x.user_id == p));
        match current {
            Some(i) if self.list[i].user_id == id => {
                let c = &mut self.list[i];
                if c.pseudo != pseudo {
                    c.pseudo = pseudo;
                    c.updated_at = now.max(c.updated_at + 1);
                }
            }
            _ => {
                if current.is_none() && self.list.len() >= MAX_CONTACTS {
                    return Err("carnet plein : 200 contacts au plus".into());
                }
                if let Some(i) = current {
                    let old = self.list[i].user_id.clone();
                    self.remove(&old, now);
                }
                // Recréé après une suppression : plus récent que la marque.
                let at = self.marks.iter().find(|m| m.user_id == id).map_or(0, |m| m.updated_at + 1);
                self.marks.retain(|m| m.user_id != id);
                self.list.push(Contact { pseudo, user_id: id, updated_at: now.max(at) });
            }
        }
        self.tidy();
        Ok(())
    }

    /// Supprime un contact ; une marque le retient pour les autres appareils.
    pub fn remove(&mut self, user_id: &str, now: u64) -> bool {
        let id = user_id.trim().to_lowercase();
        let Some(i) = self.list.iter().position(|c| c.user_id == id) else {
            return false;
        };
        let c = self.list.remove(i);
        self.marks.push(Mark { user_id: id, updated_at: now.max(c.updated_at + 1) });
        self.tidy();
        true
    }

    /// Trie, et retire les marques les plus anciennes au-delà de 200 entrées.
    fn tidy(&mut self) {
        self.list.sort_by(|a, b| {
            (a.pseudo.is_empty(), a.pseudo.to_lowercase(), &a.user_id)
                .cmp(&(b.pseudo.is_empty(), b.pseudo.to_lowercase(), &b.user_id))
        });
        self.marks.sort_by(|a, b| (b.updated_at, &a.user_id).cmp(&(a.updated_at, &b.user_id)));
        self.marks.truncate(MAX_CONTACTS.saturating_sub(self.list.len()));
    }

    /// Contacts et marques, au format de l'entrée User.
    pub fn records(&self) -> Vec<ContactRec> {
        let rec = |id: &str, pseudo: &str, updated_at, deleted| {
            Some(ContactRec { user_id: parse_user_id(id).ok()?, pseudo: pseudo.to_string(), updated_at, deleted })
        };
        let live = self.list.iter().filter_map(|c| rec(&c.user_id, &c.pseudo, c.updated_at, false));
        live.chain(self.marks.iter().filter_map(|m| rec(&m.user_id, "", m.updated_at, true))).collect()
    }

    /// Fusionne les contacts publiés par les autres appareils
    /// (`deploiement.contacts#fusion`). Rend vrai si le carnet a changé.
    pub fn adopt(&mut self, published: &[ContactRec], now: u64) -> bool {
        // Sans identité connue, rien à exclure : aucun compte n'a cette clé.
        let own = self.own.as_deref().and_then(|o| parse_user_id(o).ok()).unwrap_or_default();
        let before = self.clone();
        let (dead, live): (Vec<_>, Vec<_>) = merge_contacts(&self.records(), published, &own, now).into_iter().partition(|c| c.deleted);
        self.list = live
            .into_iter()
            .map(|c| Contact { pseudo: c.pseudo, user_id: hex::encode(c.user_id), updated_at: c.updated_at })
            .collect();
        self.marks = dead.into_iter().map(|c| Mark { user_id: hex::encode(c.user_id), updated_at: c.updated_at }).collect();
        self.tidy();
        *self != before
    }

    /// Le contact `old` a renouvelé son identité, prouvé par son Nœud
    /// (`protocols.partage#apres-rotation`) : il garde son pseudo sous `new`.
    pub fn follow(&mut self, old: &str, new: &str, now: u64) -> bool {
        let Some(c) = self.list.iter().find(|c| c.user_id == old).cloned() else {
            return false;
        };
        if old == new || self.own.as_deref() == Some(new) {
            return false;
        }
        match self.list.iter().find(|c| c.user_id == new).map(|n| n.pseudo.clone()) {
            // Nouvel identifiant déjà ajouté à la main : un seul contact reste.
            Some(kept) => {
                self.remove(old, now);
                let name = if kept.is_empty() { &c.pseudo } else { &kept };
                self.upsert(Some(new), name, new, now).is_ok()
            }
            None => self.upsert(Some(old), &c.pseudo, new, now).is_ok(),
        }
    }

    /// Destinataire saisi : vide (aucun), identifiant, ou pseudo d'un contact.
    pub fn resolve(&self, input: &str) -> Result<Option<[u8; 32]>, String> {
        let s = input.trim();
        if s.is_empty() {
            return Ok(None);
        }
        if let Ok(id) = parse_user_id(s) {
            return Ok(Some(id));
        }
        match self.list.iter().find(|c| c.pseudo.to_lowercase() == s.to_lowercase()) {
            Some(c) => parse_user_id(&c.user_id).map(Some),
            None => Err(format!(
                "« {s} » : ni pseudo d'un contact, ni code de contact"
            )),
        }
    }

    /// Pseudo du contact `user_id` (hex), s'il en a un.
    pub fn pseudo_of(&self, user_id: &str) -> Option<String> {
        let id = user_id.trim().to_lowercase();
        self.list
            .iter()
            .find(|c| c.user_id == id && !c.pseudo.is_empty())
            .map(|c| c.pseudo.clone())
    }

    /// Affichage d'un utilisateur : pseudo du contact, sinon empreinte.
    pub fn display(&self, user_id: &str) -> String {
        self.pseudo_of(user_id).unwrap_or_else(|| {
            hex::decode(user_id)
                .map(|b| s3m_protocol::pseudo::fingerprint(&b))
                .unwrap_or_default()
        })
    }

    /// Fusionne des contacts importés : identifiants absents ajoutés (pseudo
    /// abandonné s'il est déjà pris), présents et son propre identifiant
    /// ignorés. Rend
    /// `(ajoutés, ignorés)`.
    pub fn merge(&mut self, other: &Contacts, now: u64) -> (usize, usize) {
        let (mut added, mut skipped) = (0, 0);
        for c in &other.list {
            let ok = self.upsert(None, &c.pseudo, &c.user_id, now).is_ok()
                || self.upsert(None, "", &c.user_id, now).is_ok();
            if ok {
                added += 1;
            } else {
                skipped += 1;
            }
        }
        (added, skipped)
    }

    /// Export : pseudos, identifiants et codes de contact connus, sans date ni
    /// marque.
    pub fn export(&self, keys: &crate::contact_keys::ContactKeys) -> String {
        let list: Vec<_> = self
            .list
            .iter()
            .map(|c| serde_json::json!({ "pseudo": c.pseudo, "user_id": c.user_id, "code": keys.code_of(&c.user_id) }))
            .collect();
        serde_json::to_string_pretty(&serde_json::json!({ "list": list })).expect("sérialisable")
    }

    /// Contacts lus depuis un export (`{ "list": [...] }` ou une liste).
    pub fn parse(text: &str) -> Result<Contacts, String> {
        serde_json::from_str::<Contacts>(text)
            .or_else(|_| serde_json::from_str::<Vec<Contact>>(text).map(|list| Contacts { list, ..Default::default() }))
            .map_err(|_| "contenu non reconnu : export de contacts S3m attendu".to_string())
    }

    /// Pseudos, pour les suggestions des champs « destinataire ».
    pub fn pseudos(&self) -> Vec<String> {
        self.list
            .iter()
            .filter(|c| !c.pseudo.is_empty())
            .map(|c| c.pseudo.clone())
            .collect()
    }
}
