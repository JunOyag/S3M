//! Autres appareils après une rotation d'identité
//! (`securite.incidents-compromissions#autres-appareils`) : enveloppes
//! scellées pour les appareils cochés, réception et application sur place,
//! saisie de la nouvelle phrase quand il n'y a pas d'enveloppe.

use std::path::PathBuf;
use std::sync::atomic::Ordering::SeqCst;

use s3m_protocol::exchange::{decode_response, encode_response, Refusal, Response};
use s3m_protocol::rotation::{self as envelope, Device, NewIdentity, RotationEnvelope};
use s3m_protocol::phrase_history::Kind;
use serde_json::{json, Value};

use crate::daemon::{apply_rotation, device_key, network_seed, rotated_phrase_history, user_keys, Shared};
use crate::exchange::{ExchangeError, NodeSession};

/// Sections du tableau de bord, en tête de l'accueil.
pub const SECTIONS: [&str; 2] = ["identité renouvelée", "identité remplacée"];
pub const ACTIONS: &[&str] = &["enter_new_phrase", "dismiss_renewed"];
/// Enveloppe reçue (chiffrée), gardée jusqu'à la fin de l'opération : le
/// Nœud l'efface dès qu'il l'a remise.
const RECEIVED_FILE: &str = "rotation-recue.bin";
/// Identité remplacée ailleurs, sans enveloppe : la phrase est demandée.
pub const REPLACED_FILE: &str = "identite-remplacee";
/// Identité renouvelée sans saisie : nom de l'appareil d'origine.
pub const RENEWED_FILE: &str = "identite-renouvelee.txt";
/// Champ d'un appareil dans la fenêtre du changement d'identité.
const FIELD: &str = "appareil:";

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn file(sh: &Shared, name: &str) -> PathBuf {
    sh.config.data_dir.join(name)
}

/// Autre appareil de l'identité, proposé dans la fenêtre du changement.
pub struct Other {
    pub peer_id: Vec<u8>,
    pub label: String,
    /// Coché d'office : nommé, et jamais annoncé par un message « nouvel
    /// appareil » du Nœud (celui d'un voleur l'a forcément été).
    pub checked: bool,
    pub last_at: Option<u64>,
}

/// Appareils connus de l'identité, puis ceux que seul le Nœud a vus.
pub fn others(sh: &Shared) -> Vec<Other> {
    let list = sh.devices.lock().unwrap().clone();
    let seen = sh.device_seen.lock().unwrap().clone();
    let me = sh.session.client().peer_id().to_bytes();
    let announced: Vec<String> = sh.channel.lock().unwrap().received.iter().map(|m| m.text.clone()).collect();
    let mut out: Vec<Other> = list
        .iter()
        .filter(|d| !d.deleted && d.device_id != sh.device_id && d.peer_id != me)
        .map(|d| {
            let fp = s3m_protocol::pseudo::fingerprint(&d.peer_id);
            Other {
                label: if d.name.is_empty() { fp.clone() } else { format!("{} ({fp})", d.name) },
                checked: !d.name.is_empty() && !announced.iter().any(|t| t.contains(&fp)),
                last_at: seen.get(&d.peer_id).map(|s| s.last_at),
                peer_id: d.peer_id.clone(),
            }
        })
        .collect();
    let mut unknown: Vec<Other> = seen
        .values()
        .filter(|s| s.peer_id != me && !out.iter().any(|o| o.peer_id == s.peer_id))
        .map(|s| Other {
            label: s3m_protocol::pseudo::fingerprint(&s.peer_id),
            checked: false,
            last_at: Some(s.last_at),
            peer_id: s.peer_id.clone(),
        })
        .collect();
    unknown.sort_by_key(|o| std::cmp::Reverse(o.last_at));
    out.extend(unknown);
    // Identité réseau Ed25519 seulement : l'enveloppe est scellée pour elle.
    out.retain(|o| device_public(&o.peer_id).is_some());
    out.truncate(envelope::MAX_ENVELOPES);
    out
}

fn device_public(peer_id: &[u8]) -> Option<[u8; 32]> {
    crate::usage::node_id_of(&libp2p::PeerId::from_bytes(peer_id).ok()?)
}

/// Ajoute au formulaire `f` du changement d'identité une case par appareil.
pub fn add_devices(sh: &Shared, f: &mut Value) {
    let list = others(sh);
    if list.is_empty() {
        return;
    }
    for o in &list {
        let k = format!("{FIELD}{}", hex::encode(&o.peer_id));
        if let Some(c) = f["champs"].as_array_mut() {
            c.push(json!(k));
        }
        f["types"][&k] = json!("bool");
        f["valeurs"][&k] = json!(o.checked);
        f["libellés"][&k] = json!(o.label);
        f["aide"][&k] = json!(match o.last_at {
            Some(t) => format!("Dernière connexion : {}", crate::daemon::local_date(t)),
            None => "Dernière connexion inconnue".to_string(),
        });
    }
    let note = json!("Vos appareils cochés passeront seuls à la nouvelle identité, sans rien saisir. Ne cochez que ceux que vous reconnaissez : un appareil coché reçoit la nouvelle identité. Un appareil annoncé par un message « nouvel appareil » n'est pas coché d'office ; il pourra aussi continuer avec la nouvelle phrase.");
    f["texte"] = json!([f["texte"].clone(), note]);
}

/// Enveloppes des appareils cochés dans `v`.
pub fn envelopes(sh: &Shared, v: &Value, words: &str, new_user: &[u8; 32], salt: &[u8; 16]) -> Result<Vec<RotationEnvelope>, String> {
    let entropy: [u8; 32] = bip39::Mnemonic::parse_normalized(words)
        .map_err(|e| e.to_string())?
        .to_entropy()
        .try_into()
        .map_err(|_| "phrase de 24 mots attendue".to_string())?;
    let identity = NewIdentity { entropy, salt: *salt, from_device: sh.device_id };
    let on = |k: &str| v.get(k).is_some_and(|x| x.as_bool() == Some(true) || x.as_str() == Some("true"));
    others(sh)
        .iter()
        .filter(|o| on(&format!("{FIELD}{}", hex::encode(&o.peer_id))))
        .map(|o| {
            let public = device_public(&o.peer_id).ok_or("appareil inconnu")?;
            envelope::seal(&sh.priv_user, new_user, &identity, &Device { public: &public, peer_id: &o.peer_id }, &random()?, &random()?)
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// Ancienne identité refusée par le Nœud : remplacée depuis un autre
/// appareil ? Vrai si oui (l'identité redémarre, ou attend sa phrase).
pub async fn replaced_tick(sh: &Shared) -> bool {
    // Changement programmé depuis cet appareil : `daemon::rotation_tick`.
    if file(sh, crate::daemon::PENDING_ROTATION_FILE).exists() {
        return false;
    }
    if sh.restart_identity.load(SeqCst) {
        return true;
    }
    let kept = std::fs::read(file(sh, RECEIVED_FILE)).ok().and_then(|b| match decode_response(&b) {
        Ok(Response::RotationEnvelope(e)) => Some(e),
        _ => None,
    });
    let env = match kept {
        Some(e) => Some(e),
        None => match sh.session.fetch_rotation().await {
            Ok(Some(e)) => {
                let _ = std::fs::write(file(sh, RECEIVED_FILE), encode_response(&Response::RotationEnvelope(e.clone())));
                Some(e)
            }
            Ok(None) => None,
            // Pas remplacée, ou Nœud muet : rien de nouveau.
            Err(_) => return file(sh, REPLACED_FILE).exists(),
        },
    };
    if let Some(e) = env {
        match tokio::task::block_in_place(|| open(sh, &e)) {
            // Forgée ou illisible : ignorée, la phrase est demandée.
            Err(e) => {
                eprintln!("{}", s3m_protocol::i18n::tr(&format!("changement d'identité : {e}")));
                let _ = std::fs::remove_file(file(sh, RECEIVED_FILE));
            }
            Ok((words, id)) => {
                // Enveloppe gardée : Nœud muet, nouvel essai au tour suivant.
                let Ok(succession) = sh.session.fetch_succession().await else { return true };
                if !carry_root(sh, &words, &id.salt).await {
                    return true;
                }
                let r = tokio::task::block_in_place(|| {
                    apply_rotation(sh, &words, &id.salt, None, None, &succession)?;
                    rotated_phrase_history(sh, &words, Kind::Created, None);
                    Ok::<(), String>(())
                });
                if let Err(e) = r {
                    // Enveloppe gardée : nouvel essai au tour suivant.
                    eprintln!("{}", s3m_protocol::i18n::tr(&format!("changement d'identité : {e}")));
                    return true;
                }
                let from = sh.devices.lock().unwrap().iter().find(|d| d.device_id == id.from_device).map(|d| d.name.clone());
                let _ = std::fs::write(file(sh, RENEWED_FILE), from.unwrap_or_default());
                done(sh);
                return true;
            }
        }
    }
    let _ = std::fs::write(file(sh, REPLACED_FILE), "1");
    true
}

/// Phrase et sel de l'enveloppe, signée par l'identité que cet appareil
/// connaît.
fn open(sh: &Shared, e: &RotationEnvelope) -> Result<(String, NewIdentity), String> {
    let device = device_key(&sh.config.data_dir).map_err(|e| e.to_string())?;
    let peer = sh.session.client().peer_id().to_bytes();
    let phrase = |entropy: &[u8; 32]| bip39::Mnemonic::from_entropy(entropy).ok().map(|m| m.to_string());
    let id = envelope::open(&network_seed(&device, &sh.pub_node), &peer, &sh.priv_user, e, |x| Some(user_keys(&phrase(x)?, 0).ok()?.1))
        .map_err(|e| e.to_string())?;
    Ok((phrase(&id.entropy).ok_or("phrase illisible")?, id))
}

fn done(sh: &Shared) {
    let _ = std::fs::remove_file(file(sh, RECEIVED_FILE));
    let _ = std::fs::remove_file(file(sh, REPLACED_FILE));
    sh.restart_identity.store(true, SeqCst);
}

/// Sections « identité remplacée » et « identité renouvelée ».
pub fn status(sh: &Shared, v: &mut Value) {
    if let Some(f) = v["actions"].as_array_mut().and_then(|a| a.iter_mut().find(|a| a["nom"] == "rotate_identity")) {
        add_devices(sh, f);
    }
    if file(sh, REPLACED_FILE).exists() {
        v[SECTIONS[1]] = json!({
            "_contenu": { "_note": "Identité remplacée sur un autre appareil : saisissez la nouvelle phrase. Vos fichiers et vos modifications pas encore envoyées restent sur cet appareil ; elles partiront ensuite. Si ce n'est pas vous qui avez changé d'identité, contactez l'opérateur de votre Nœud." },
            "_formulaires": [
                { "nom": "enter_new_phrase", "libellé": "Continuer avec la nouvelle identité", "champs": ["phrase de récupération"],
                  "types": { "phrase de récupération": "secret" } }
            ],
        });
    }
    if let Ok(from) = std::fs::read_to_string(file(sh, RENEWED_FILE)) {
        let text = match from.is_empty() {
            true => "Identité renouvelée depuis un autre appareil.".to_string(),
            false => format!("Identité renouvelée depuis « {from} »."),
        };
        v[SECTIONS[0]] = json!({
            "_contenu": { "état": text, "_note": "Vous n'avez rien à faire sur cet appareil : la nouvelle phrase a été affichée sur l'autre." },
            "_formulaires": [ { "nom": "dismiss_renewed", "libellé": "J'ai compris", "champs": [] } ],
        });
    }
}

pub fn action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    if name == "dismiss_renewed" {
        let _ = std::fs::remove_file(file(sh, RENEWED_FILE));
        return Ok(json!({ "ok": true, "message": "Message effacé" }));
    }
    if !file(sh, REPLACED_FILE).exists() {
        return Err("cette identité n'a pas été remplacée".into());
    }
    let text = v.get("phrase de récupération").and_then(|x| x.as_str()).unwrap_or_default();
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let words = bip39::Mnemonic::parse_normalized(&words).map_err(|_| "phrase de récupération invalide : vérifiez les mots")?.to_string();
    let (priv_user, pub_user) = user_keys(&words, 0).map_err(|e| e.to_string())?;
    if pub_user == sh.pub_user {
        return Err("c'est l'ancienne phrase : saisissez la nouvelle, affichée sur l'appareil qui a changé l'identité".into());
    }
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let (salt, version) = rt.block_on(attachment(sh, &priv_user, &pub_user))?;
    let succession = rt.block_on(sh.session.fetch_succession()).map_err(|e| e.to_string())?;
    if !rt.block_on(carry_root(sh, &words, &salt)) {
        return Err("Nœud injoignable : réessayez plus tard".into());
    }
    apply_rotation(sh, &words, &salt, None, version, &succession)?;
    rotated_phrase_history(sh, &words, Kind::Typed, None);
    done(sh);
    Ok(json!({ "ok": true, "message": "Nouvelle identité en place : cet appareil redémarre avec elle" }))
}

/// Racine courante rendue lisible à la nouvelle identité
/// ([`NodeSession::carry_root`]), avant [`apply_rotation`]. Faux : Nœud muet,
/// à refaire.
pub(crate) async fn carry_root(sh: &Shared, words: &str, salt: &[u8; 16]) -> bool {
    let Ok((priv_user, pub_user)) = user_keys(words, 0) else { return true };
    let Ok(s) = NodeSession::new(sh.session.client().clone(), sh.session.node_addr(), &priv_user, &pub_user, &sh.pub_node, salt) else {
        return true;
    };
    !matches!(s.with_keys_of(&sh.session).carry_root(&sh.session).await, Err(ExchangeError::Network(_)))
}

/// Attachement de la nouvelle identité, rendu par le Nœud qui la connaît
/// (`protocols.partenariat-automatique#sel-retrouve`), et version de sa clé
/// maîtresse d'après la racine courante.
async fn attachment(sh: &Shared, priv_user: &[u8; 32], pub_user: &[u8; 32]) -> Result<([u8; 16], Option<u16>), String> {
    let session = |salt: &[u8]| {
        NodeSession::new(sh.session.client().clone(), sh.session.node_addr(), priv_user, pub_user, &sh.pub_node, salt)
            .map(|s| s.with_keys_of(&sh.session))
            .map_err(|e| e.to_string())
    };
    // Aucune preuve d'identité jointe : le Nœud ne répond que s'il connaît
    // déjà cette identité.
    let guess: [u8; 16] = random()?;
    let (_, salt) = session(&guess)?.attach_known().await.map_err(|e| match e {
        ExchangeError::Refused(Refusal::Unauthorized) => "votre Nœud ne connaît pas cette phrase : ce n'est pas celle de la nouvelle identité".to_string(),
        e => e.to_string(),
    })?;
    let salt: [u8; 16] = salt.try_into().map_err(|_| "réponse inattendue".to_string())?;
    let s = session(&salt)?;
    let version = match s.commit_root(&[0; 32], &[0; 32]).await {
        Ok((_, cur)) => <[u8; 32]>::try_from(cur.as_slice()).ok().and_then(|r| s.root_from_node(&r)).map(|(_, v)| v),
        Err(_) => None,
    };
    Ok((salt, version))
}
