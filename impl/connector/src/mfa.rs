//! Clés de sécurité de l'Utilisateur (`securite.mfa#utilisateur`). Le Nœud
//! vérifie ; le Connecteur présente ses défis à la page et transmet les
//! réponses.

use std::sync::Mutex;

use s3m_protocol::exchange::Refusal;
use s3m_protocol::mfa::{self, Assertion, MfaOperation, CODE_FIELD, KEY_NAME_FIELD, MAX_KEYS};
use serde_json::{json, Value};

use crate::daemon::{security_refresh, twofa_flag, Shared};
use crate::exchange::ExchangeError;

/// Facteur présenté pour une opération : code (application ou secours),
/// réponse d'une clé, ou rien.
#[derive(Debug, Clone, Default)]
pub struct Factor {
    pub code: String,
    pub assertion: Option<Assertion>,
}

impl Factor {
    /// Lit les champs du formulaire. Une saisie qui ne peut pas être un code
    /// est refusée sans être envoyée.
    pub fn of(v: &Value) -> Result<Self, String> {
        use s3m_protocol::code_2fa::{any, ANY_EXPECTED};
        let assertion = mfa::assertion_of(v)?;
        let code = match v.get(CODE_FIELD).and_then(Value::as_str).unwrap_or("").trim() {
            _ if assertion.is_some() => String::new(),
            "" => String::new(),
            t => any(t).ok_or(ANY_EXPECTED)?,
        };
        Ok(Self { code, assertion })
    }

    pub fn is_empty(&self) -> bool {
        self.code.is_empty() && self.assertion.is_none()
    }

    /// Refus du Nœud, expliqué.
    pub fn refused(&self, e: ExchangeError) -> String {
        match e {
            ExchangeError::Refused(Refusal::RateLimited) => LOCKED.into(),
            ExchangeError::Refused(Refusal::Unauthorized) if self.assertion.is_some() => "clé de sécurité refusée : recommencez".into(),
            ExchangeError::Refused(Refusal::Unauthorized) if !self.code.is_empty() => "code 2FA refusé".into(),
            ExchangeError::Refused(Refusal::Unauthorized) => {
                "le 2FA est actif : saisissez un code (application ou secours) ou utilisez votre clé de sécurité".into()
            }
            e => format!("Nœud : {e}"),
        }
    }
}

/// Codes 2FA bloqués par le Nœud (`securite.incidents-compromissions#2fa`).
const LOCKED: &str = "trop de codes 2FA faux : les codes de l'application sont refusés pendant 15 min ; un code de secours reste accepté";
const NO_KEY: &str = "Aucune clé de sécurité n'est enregistrée sur votre compte. Ajoutez-en une ici ; une clé enregistrée sur le tableau de bord du Nœud ne sert qu'à administrer le Nœud.";
const UNREACHABLE: &str = "Nœud injoignable : réessayez plus tard";
const TOO_OLD: &str = "Votre Nœud n'est pas à jour : il n'accepte pas encore les clés de sécurité.";

/// Codes de secours : 10, affichés une fois ; le Nœud n'en garde que
/// l'empreinte.
pub fn recovery_codes() -> Result<Vec<String>, String> {
    let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    (0..10)
        .map(|_| {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
            let c: String = b.iter().map(|x| alphabet[(*x as usize) % alphabet.len()] as char).collect();
            Ok(format!("{}-{}", &c[..4], &c[4..]))
        })
        .collect()
}

/// Empreintes à confier au Nœud.
pub fn recovery_hashes(codes: &[String]) -> Vec<u8> {
    codes
        .iter()
        .flat_map(|c| {
            let norm: String = c.chars().filter(|x| x.is_ascii_alphanumeric()).flat_map(char::to_uppercase).collect();
            s3m_core::symmetric_suite::hash_sha256(norm.as_bytes())
        })
        .collect()
}

/// État gardé entre un défi et la réponse de la clé.
#[derive(Default)]
pub struct Pending {
    /// Enregistrement du premier facteur dont la phrase a été prouvée.
    proven: Mutex<Option<Vec<u8>>>,
    /// Nouvelle identité couverte par le défi d'une rotation.
    rotation: Mutex<Option<Rotation>>,
    /// Client du canal d'administration qui a demandé un défi de connexion.
    login: Mutex<Option<Login>>,
}

#[derive(Clone)]
pub struct Rotation {
    nonce: Vec<u8>,
    pub words: String,
    pub salt: [u8; 16],
}

struct Login {
    nonce: Vec<u8>,
    client: crate::admin_client::AdminClient,
}

impl Rotation {
    fn new(nonce: Vec<u8>) -> Result<Self, String> {
        let words = crate::daemon::generate_mnemonic().map_err(|e| e.to_string())?;
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
        Ok(Self { nonce, words, salt })
    }
}

impl Pending {
    /// Nouvelle identité d'une rotation : celle du défi signé, ou une neuve.
    pub fn rotation(&self, f: &Factor) -> Result<Rotation, String> {
        match &f.assertion {
            None => Rotation::new(Vec::new()),
            Some(a) => self.rotation.lock().unwrap().take().filter(|r| r.nonce == a.nonce).ok_or_else(|| "clé de sécurité refusée : recommencez".into()),
        }
    }

    /// Client qui a demandé le défi `nonce` : le Nœud lie l'un à l'autre.
    pub fn login(&self, nonce: &[u8]) -> Option<crate::admin_client::AdminClient> {
        self.login.lock().unwrap().take().filter(|l| l.nonce == nonce).map(|l| l.client)
    }
}

/// Actions traitées ici.
pub const ACTIONS: &[&str] = &["mfa_challenge", "key_challenge", mfa::ADD_KEY_ACTION, "remove_security_key"];

pub fn action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let state = sh.security.lock().unwrap().clone();
    let active = state.as_ref().is_some_and(|s| s.active);
    match name {
        "mfa_challenge" => {
            let (action, values) = (v["action"].as_str().unwrap_or(""), &v["valeurs"]);
            if action == "admin_node" {
                return rt.block_on(login_challenge(sh, values));
            }
            let keys: Vec<Vec<u8>> = state.iter().flat_map(|s| &s.keys).map(|k| k.credential_id.clone()).collect();
            if let Some(why) = no_key(sh) {
                return Err(why.into());
            }
            let mut rotation = None;
            let (op, params) = match action {
                "purge_versions" => (MfaOperation::Purge, crate::daemon::purge_before(values).to_be_bytes().to_vec()),
                "rotate_identity" => {
                    crate::daemon::rotation_confirmed(values)?;
                    let r = Rotation::new(Vec::new())?;
                    let (_, new_pub) = crate::daemon::user_keys(&r.words, 0).map_err(|e| e.to_string())?;
                    let params = [&new_pub[..], &r.salt[..]].concat();
                    rotation = Some(r);
                    (MfaOperation::Rotate, params)
                }
                "confirm_2fa" => {
                    let setup = sh.twofa_setup.lock().unwrap().clone().ok_or("aucune activation en cours")?;
                    (MfaOperation::SetTotp, setup.0)
                }
                "remove_2fa" => (MfaOperation::RemoveMfa, vec![u8::from(app_only(values))]),
                "remove_security_key" => (MfaOperation::RemoveKey, key_id(values)?),
                mfa::ADD_KEY_ACTION => (MfaOperation::AddKey, mfa::key_name(values)?.into_bytes()),
                _ => return Err("action sans clé de sécurité".into()),
            };
            let (nonce, page) = rt.block_on(challenge(sh, op, &params, &keys))?;
            if let Some(mut r) = rotation {
                r.nonce = nonce;
                *sh.mfa.rotation.lock().unwrap() = Some(r);
            }
            Ok(page)
        }
        "key_challenge" => {
            let state = state.ok_or("Nœud injoignable : réessayez plus tard")?;
            let name = mfa::key_name(v)?;
            if !active {
                crate::daemon::verify_phrase_proof(sh, v)?;
            }
            let known: Vec<Vec<u8>> = state.keys.iter().map(|k| k.credential_id.clone()).collect();
            let (nonce, page) = rt.block_on(challenge(sh, MfaOperation::AddKey, name.as_bytes(), &known))?;
            *sh.mfa.proven.lock().unwrap() = (!active).then_some(nonce);
            Ok(page)
        }
        mfa::ADD_KEY_ACTION => {
            let (reg, name) = mfa::Registration::of(v)?;
            if !active && sh.mfa.proven.lock().unwrap().take().as_ref() != Some(&reg.nonce) {
                return Err("prouvez d'abord que vous détenez votre phrase de récupération".into());
            }
            let factor = Factor::of(v)?;
            // Codes de secours : créés avec le premier facteur.
            let codes = if active { Vec::new() } else { recovery_codes()? };
            rt.block_on(sh.session.add_security_key(reg, &name, recovery_hashes(&codes), &factor)).map_err(|e| match e {
                ExchangeError::Refused(Refusal::QuotaExceeded) => format!("cette clé est déjà enregistrée, ou vous en avez déjà {MAX_KEYS}"),
                ExchangeError::Refused(Refusal::Malformed) => "réponse de la clé de sécurité illisible".into(),
                e => factor.refused(e),
            })?;
            twofa_flag(sh, true);
            security_refresh(sh, &rt);
            let mut r = json!({ "ok": true, "message": "Clé de sécurité enregistrée" });
            if !codes.is_empty() {
                r["révéler"] = json!({
                    "titre": "Codes de secours",
                    "texte": ["Chaque code ne sert qu'une fois, si vous perdez votre clé de sécurité. Notez-les sur papier, hors de cet ordinateur : ils ne seront plus affichés."],
                    "à copier": codes.join("\n"), "fermer": "J'ai noté mes codes de secours",
                });
            }
            Ok(r)
        }
        _ => {
            let factor = Factor::of(v)?;
            rt.block_on(sh.session.remove_security_key(&key_id(v)?, &factor)).map_err(|e| match e {
                ExchangeError::Refused(Refusal::NotFound) => "clé de sécurité inconnue".into(),
                e => factor.refused(e),
            })?;
            security_refresh(sh, &rt);
            let left = sh.security.lock().unwrap().as_ref().is_none_or(|s| s.active);
            twofa_flag(sh, left);
            Ok(json!({ "ok": true, "message": if left { "Clé de sécurité retirée" } else { "Dernière clé de sécurité retirée : votre compte n'est plus protégé par le 2FA" } }))
        }
    }
}

/// Retrait de l'application seule, les clés restant actives.
pub fn app_only(v: &Value) -> bool {
    v.get("application seule").and_then(Value::as_str) == Some("oui")
}

fn key_id(v: &Value) -> Result<Vec<u8>, String> {
    v["clé"].as_str().and_then(|s| hex::decode(s).ok()).ok_or_else(|| "clé de sécurité inconnue".into())
}

/// Défi du Nœud, prêt pour la page : `(nonce, réponse de l'action)`.
async fn challenge(sh: &Shared, op: MfaOperation, params: &[u8], keys: &[Vec<u8>]) -> Result<(Vec<u8>, Value), String> {
    let binding = mfa::binding(params);
    let nonce = sh.session.mfa_challenge(op, binding).await.map_err(|e| match e {
        ExchangeError::Refused(Refusal::Malformed) => TOO_OLD.to_string(),
        e => format!("Nœud : {e}"),
    })?;
    let node = hex::decode(&sh.config.node.node_id).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("identifiant du Nœud inconnu")?;
    let c = mfa::challenge(&node, &sh.pub_user, op.name(), &binding, &nonce);
    let page = json!({ "ok": true, "données": mfa::browser_challenge(&c, &nonce, keys) });
    Ok((nonce, page))
}

/// Défi de connexion au Nœud administré à distance (`securite.mfa#noeud`).
async fn login_challenge(sh: &Shared, v: &Value) -> Result<Value, String> {
    let addr = crate::daemon::admin_addr(&sh.config.node.addr, v)?;
    let client = crate::admin_client::AdminClient::start()?;
    let (nonce, page) = client.mfa_challenge(&addr, mfa::LOGIN, mfa::binding(&[])).await?;
    *sh.mfa.login.lock().unwrap() = Some(Login { nonce, client });
    Ok(json!({ "ok": true, "données": page }))
}

/// Formulaires où une clé remplace le code.
const WITH_KEY: &[&str] = &["purge_versions", "rotate_identity", "remove_2fa", "confirm_2fa", "remove_security_key", mfa::ADD_KEY_ACTION];

/// Aucune clé utilisable sur ce compte : pourquoi.
pub fn no_key(sh: &Shared) -> Option<&'static str> {
    match sh.security.lock().unwrap().as_ref() {
        Some(s) if !s.keys.is_empty() => None,
        None => Some(crate::daemon::shown_health(sh).1.unwrap_or(UNREACHABLE)),
        _ if sh.session.keys_supported() == Some(false) => Some(TOO_OLD),
        _ => Some(NO_KEY),
    }
}

/// Bouton « clé de sécurité » sur les formulaires de [`WITH_KEY`], partout
/// dans l'état présenté. `none` : aucune clé utilisable ; le bouton reste
/// montré là où un code est demandé, et dit pourquoi (`mfa.absente`).
pub fn offer_key(v: &mut Value, none: Option<&str>) {
    match v {
        Value::Object(m) => {
            let is_form = m.get("nom").and_then(Value::as_str).is_some_and(|n| WITH_KEY.contains(&n))
                && !m.contains_key("panneau")
                && !m.contains_key("désactivé");
            // Sans clé : ni l'ajout d'une clé, ni un formulaire sans code.
            let asks_code = m.get("nom").and_then(Value::as_str) != Some(mfa::ADD_KEY_ACTION)
                && m.get("champs").and_then(Value::as_array).is_some_and(|c| c.iter().any(|x| x == CODE_FIELD));
            match none {
                None if is_form => {
                    m.insert("mfa".into(), json!({ "key": true }));
                }
                Some(why) if is_form && asks_code => {
                    let mut k = json!({ "key": true, "absente": why });
                    if why == NO_KEY {
                        k["page"] = json!("securite");
                        k["page simple"] = json!("compte");
                        k["montrer"] = json!("mes clés de sécurité");
                    }
                    m.insert("mfa".into(), k);
                }
                _ => {}
            }
            m.values_mut().for_each(|x| offer_key(x, none));
        }
        Value::Array(a) => a.iter_mut().for_each(|x| offer_key(x, none)),
        _ => {}
    }
}

/// Section « mes clés de sécurité ».
pub fn status(sh: &Shared) -> Value {
    let state = sh.security.lock().unwrap().clone();
    let supported = sh.session.keys_supported();
    let (active, keys) = state.as_ref().map(|s| (s.active, s.keys.clone())).unwrap_or_default();
    let code = json!({ CODE_FIELD: s3m_protocol::code_2fa::format(true, true) });
    let help = json!({ CODE_FIELD: "Code de votre application, ou code de secours" });
    let rows: Vec<Value> = keys
        .iter()
        .map(|k| {
            json!({ "nom": k.name, "ajoutée le": k.added_at,
                "_actions": [{ "nom": "remove_security_key", "libellé": "Retirer", "style": "danger", "panneau": {
                    "titre": format!("Retirer la clé de sécurité « {} »", k.name),
                    "formulaires": [{ "nom": "remove_security_key", "libellé": "Retirer cette clé", "style": "danger",
                        "champs": [CODE_FIELD], "formats": code, "aide": help, "fixes": { "clé": hex::encode(&k.credential_id) } }] } }] })
        })
        .collect();
    let mut form = json!({ "nom": mfa::ADD_KEY_ACTION, "libellé": "Ajouter une clé de sécurité", "style": "secondary",
        "register": true, "champs": [KEY_NAME_FIELD], "formats": { KEY_NAME_FIELD: mfa::key_name_format() } });
    if active {
        form["champs"] = json!([KEY_NAME_FIELD, CODE_FIELD]);
        form["formats"][CODE_FIELD] = code[CODE_FIELD].clone();
        form["aide"] = help;
    }
    // Les deux boutons de l'ajout, dès qu'une clé est enregistrée.
    if !keys.is_empty() {
        form["texte"] = json!([
            "« Ajouter une clé de sécurité » : enregistre une nouvelle clé, avec un code de votre application ou un code de secours.",
            "« Utiliser une clé de sécurité » : fait le même ajout, sans code. Présentez d'abord la nouvelle clé, puis une clé déjà enregistrée, qui l'autorise.",
        ]);
    }
    let blocked = match (&state, supported) {
        (None, _) => Some(crate::daemon::shown_health(sh).1.unwrap_or(UNREACHABLE)),
        (_, Some(false)) => Some(TOO_OLD),
        _ => None,
    };
    if let Some(why) = blocked {
        form = json!({ "nom": mfa::ADD_KEY_ACTION, "libellé": "Ajouter une clé de sécurité", "style": "secondary", "champs": [], "désactivé": why });
    }
    json!({ "_contenu": rows, "_formulaires": [form],
        "_note": "Une clé USB FIDO2, ou la clé intégrée à cet ordinateur (Windows Hello, Touch ID), remplace le code de l'application. Une clé intégrée ne fonctionne que sur cet ordinateur : pour vos autres appareils, enregistrez une clé USB. Deux clés sont conseillées, l'une gardée en lieu sûr." })
}
