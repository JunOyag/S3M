//! Blocage de l'espace après une modification massive — id
//! `protocols.historique-versions` (§ Modification massive). Réf. spec :
//! docs/04-protocols/historique-versions.md#blocage.
//!
//! Un blocage est rare et doit survivre à un arrêt brutal : l'état de tous
//! les Utilisateurs est réécrit sur disque (`space_guards.json`) avant
//! chaque réponse qui le change.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use s3m_protocol::exchange::MassChangeAlert;

const FILE: &str = "space_guards.json";

/// État du blocage d'un Utilisateur.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guard {
    /// Blocage en cours ; `None` : espace libre.
    #[serde(default)]
    pub alert: Option<MassChangeAlert>,
    /// Dernière racine massive acceptée par l'Utilisateur.
    #[serde(default)]
    pub approved_root: Vec<u8>,
    /// Modification retenue acceptée : la prochaine racine validée par cet
    /// appareil (`PeerId`) devient `approved_root`.
    #[serde(default)]
    pub approve_next: Vec<u8>,
}

impl Guard {
    pub fn is_idle(&self) -> bool {
        self.alert.is_none() && self.approved_root.is_empty() && self.approve_next.is_empty()
    }
}

/// Texte de l'`Info` adressé à l'Utilisateur au blocage ; l'empreinte de
/// l'appareil est remplacée par son nom chez le Connecteur.
pub fn freeze_notice(a: &MassChangeAlert) -> String {
    let tag = s3m_protocol::pseudo::fingerprint(&a.origin_peer_id);
    if a.suspect_root.is_empty() {
        format!(
            "Modification massive retenue : {} fichier(s) modifié(s) ou supprimé(s) d'un coup sur l'appareil {tag}. Votre espace est bloqué sur tous vos appareils. Si c'est normal, validez ; sinon gardez le blocage le temps de vérifier cet appareil.",
            a.changed
        )
    } else {
        format!(
            "Modification massive : {} fichier(s) modifié(s) ou supprimé(s) d'un coup depuis l'appareil {tag}. Votre espace est bloqué sur tous vos appareils. Si c'est normal, validez ; sinon gardez le blocage, restaurez une version antérieure (Explorateur, Versions) et nettoyez cet appareil.",
            a.changed
        )
    }
}

/// Texte de l'`Info` à la levée du blocage.
pub fn unfreeze_notice(approved: bool) -> String {
    if approved {
        "Blocage de l'espace levé : la modification massive a été validée.".into()
    } else {
        "Blocage de l'espace levé.".into()
    }
}

/// Écrit l'état de tous les Utilisateurs (clé : `pub_user` hex), puis le
/// synchronise sur disque.
pub fn save(dir: &Path, guards: &HashMap<[u8; 32], Guard>) -> std::io::Result<()> {
    let map: HashMap<String, &Guard> = guards
        .iter()
        .filter(|(_, g)| !g.is_idle())
        .map(|(u, g)| (hex::encode(u), g))
        .collect();
    let tmp = dir.join(format!("{FILE}.tmp"));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&map).expect("sérialisable"))?;
        f.sync_all()?;
    }
    std::fs::rename(tmp, dir.join(FILE))
}

/// Relit l'état écrit par `save` (absent ou illisible : aucun blocage).
pub fn load(dir: &Path) -> HashMap<[u8; 32], Guard> {
    let Ok(data) = std::fs::read(dir.join(FILE)) else {
        return HashMap::new();
    };
    let map: HashMap<String, Guard> = serde_json::from_slice(&data).unwrap_or_default();
    map.into_iter()
        .filter_map(|(k, g)| Some((<[u8; 32]>::try_from(hex::decode(k).ok()?).ok()?, g)))
        .collect()
}
