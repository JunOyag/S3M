//! Partages côté Connecteur : publication des pointeurs, retraits,
//! relecture des partages reçus, page « Partages » du tableau de bord
//! (`protocols.partage#connecteur`).

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::daemon::Shared;
use crate::drive::SHARED_DIR;
use crate::shares::{
    CachedPointer, Fetch, FetchError, GivenShare, ReceivedShare, ReceivedTree, ShareStore,
};
use s3m_protocol::exchange::{Body, Credential, Refusal, Request, Response};
use s3m_protocol::share::{
    open_share_entry, share_entry_envelope, sign_grant, InviteRandom, ShareGrant, SharePointer, ShareToken,
};

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("CSPRNG du système");
    b
}

fn wait<F: std::future::Future>(rt: &tokio::runtime::Handle, f: F) -> F::Output {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| rt.block_on(f))
    } else {
        rt.block_on(f)
    }
}

fn save(sh: &Shared, store: &ShareStore) {
    let _ = store.save(&sh.config.data_dir);
}

/// Monte « .shared » dans le lecteur : blocs lus chez le Nœud
/// du propriétaire avec son autorisation.
pub fn install_tree(sh: &Arc<Shared>) {
    let Some(drive) = sh.drive.clone() else {
        return;
    };
    let rt = tokio::runtime::Handle::current();
    let client = sh.share_client.clone();
    let fetch: Fetch = Arc::new(move |addrs, grant, sig, hash| {
        let client = client.as_ref().ok_or(FetchError::Unavailable)?;
        for a in addrs {
            let Ok(addr) = a.parse() else { continue };
            let req = Request {
                credential: Some(Credential::Share {
                    grant: grant.to_vec(),
                    signature: sig.to_vec(),
                }),
                body: Body::GetBlock {
                    hash: hash.to_vec(),
                },
            };
            match wait(&rt, client.request(addr, req)) {
                Ok(Response::BlockData(d)) => return Ok(d),
                Ok(Response::Failure(Refusal::Unauthorized))
                | Err(crate::exchange::ExchangeError::Refused(Refusal::Unauthorized)) => {
                    return Err(FetchError::Denied)
                }
                _ => {}
            }
        }
        Err(FetchError::Unavailable)
    });
    drive.lock().unwrap().shared = Some(Arc::new(ReceivedTree::new(sh.shares.clone(), fetch)));
}

/// Un tour : publie les pointeurs dus, transmet les retraits, relit les
/// partages reçus.
pub async fn tick(sh: &Arc<Shared>) {
    let Some(dht) = sh.dht.get() else { return };
    let _turn = sh.share_turn.lock().await;
    let now = (sh.clock)();
    let given = {
        let s = sh.shares.lock().unwrap();
        // Identité remplacée : republiés après le redémarrage, sous la nouvelle.
        if s.owned_by(&sh.pub_user) { s.given.clone() } else { Vec::new() }
    };
    let here = format!("{} {}", hex::encode(sh.pub_node), sh.config.node.addr);
    let put_back = |g: &GivenShare| {
        if let Some(x) = sh.shares.lock().unwrap().given.iter_mut().find(|x| x.id == g.id) {
            x.published(g);
        }
    };
    for mut g in given {
        if g.revoke_done {
            continue;
        }
        let (Some(token), Some(seed)) = (g.token(&sh.priv_user), g.seed(&sh.priv_user)) else {
            continue;
        };
        if g.expires_at != 0 && now >= g.expires_at {
            g.revoked = true;
        }
        let element = match (g.revoked, sh.drive.clone()) {
            (false, Some(d)) => {
                let path = g.path.clone();
                tokio::task::spawn_blocking(move || d.lock().unwrap().shared_element(&path))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten()
            }
            _ => None,
        };
        if element.is_none() && !g.revoked {
            // Élément supprimé de l'espace : le partage s'arrête.
            g.revoked = true;
        }
        // Autre Nœud ou autre adresse : les destinataires lisent là-bas.
        let moved = g.published_from != here;
        if !moved && !g.publish_due(element.as_ref().map(|e| &e.first_block_hash), now) {
            continue;
        }
        let share_id = token.share_id();
        if g.revoked && sh.session.revoke_share(&share_id).await.is_err() {
            g.last_error = Some("retrait pas encore transmis au Nœud (injoignable ?)".into());
            put_back(&g);
            continue;
        }
        let grant = sign_grant(
            &sh.priv_user,
            &ShareGrant {
                owner_user_id: sh.pub_user,
                node_id: sh.pub_node,
                share_id,
                expires_at: g.expires_at,
            },
        );
        let e = element.clone().unwrap_or(crate::drive::SharedElement {
            is_dir: g.is_dir,
            name: String::new(),
            size_bytes: 0,
            modified_at: 0,
            first_block_hash: [0; 32],
            element_key: [0; 32],
        });
        let pointer = SharePointer {
            share_id,
            is_dir: e.is_dir,
            name: e.name,
            size_bytes: e.size_bytes,
            modified_at: e.modified_at,
            first_block_hash: e.first_block_hash,
            element_key: e.element_key,
            node_id: sh.pub_node,
            node_addrs: vec![sh.config.node.addr.clone()],
            owner_label: sh.names.lock().unwrap().pseudo.clone(),
            grant,
            revoked: g.revoked,
            owner_successions: g.successions.iter().filter_map(|s| hex::decode(s).ok()).collect(),
            owner_card: s3m_protocol::contact_card::own_card(&sh.priv_user).unwrap_or_default(),
        };
        // Au-dessus de la version en place : qui détient l'ancienne phrase a pu
        // en poser une plus récente, et l'annuaire ignore sans le dire une
        // version dépassée.
        let theirs = match dht.get(token.dht_key().to_vec()).await {
            Ok(Some(env)) => open_share_entry(&env, &token, now).map_or(0, |(s, _)| s),
            _ => 0,
        };
        let seq = g.seq.max(theirs).saturating_add(1);
        let result =
            match share_entry_envelope(&seed, &token, &pointer, seq, now, &random()) {
                Ok(env) => dht
                    .put(token.dht_key().to_vec(), env)
                    .await
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
        match result {
            Ok(()) => {
                g.seq = seq;
                g.published_at = now;
                g.published_from = here.clone();
                g.published_first = hex::encode(pointer.first_block_hash);
                g.revoke_done = g.revoked;
                g.last_error = None;
            }
            Err(e) => g.last_error = Some(e),
        }
        put_back(&g);
    }
    let received = sh.shares.lock().unwrap().received.clone();
    for mut r in received {
        if now < r.refreshed_at.saturating_add(crate::shares::REFRESH_S) {
            continue;
        }
        let Some(token) = r.token() else { continue };
        r.refreshed_at = now;
        match dht.get(token.dht_key().to_vec()).await {
            Ok(Some(env)) => match open_share_entry(&env, &token, now) {
                Ok((seq, p)) => {
                    if r.pointer.as_ref().is_none_or(|c| seq >= c.seq) {
                        match verify_sender(sh, &r, &token.share_id(), &p).await {
                            Ok((owner, node)) => {
                                let c = CachedPointer::of(seq, &p);
                                if r.folder.is_empty() {
                                    r.folder = crate::shares::folder_name(&c);
                                }
                                // Expéditeur passé à une nouvelle identité : le contact suit.
                                let old = if r.owner.is_empty() { r.pointer.as_ref().and_then(CachedPointer::owner).unwrap_or_default() } else { r.owner.clone() };
                                follow_contact(sh, &old, &hex::encode(owner), now);
                                crate::contact_keys::learn_from_share(sh, &owner, &p.owner_card);
                                r.pointer = Some(c);
                                (r.owner, r.node) = (hex::encode(owner), hex::encode(node));
                                r.warning = None;
                            }
                            Err(w) => r.warning = Some(w.into()),
                        }
                    }
                    r.last_error = None;
                }
                Err(e) => r.last_error = Some(e.to_string()),
            },
            Ok(None) => {
                r.last_error =
                    Some("partage introuvable dans l'annuaire (pas encore publié ?)".into())
            }
            Err(e) => r.last_error = Some(e.to_string()),
        }
        if let Some(slot) = sh.shares.lock().unwrap().received.iter_mut().find(|x| x.id == r.id) {
            *slot = r;
        }
    }
    let store = sh.shares.lock().unwrap().clone();
    save(sh, &store);
}

/// Le contact qui a renouvelé son identité (succession signée par son Nœud)
/// garde son pseudo sous son nouvel identifiant (`deploiement.contacts#rotation`).
fn follow_contact(sh: &Shared, old: &str, new: &str, now: u64) {
    let mut c = sh.contacts.lock().unwrap();
    if c.follow(old, new, now) {
        if let Err(e) = c.save(&sh.config.data_dir) {
            eprintln!("contacts.json : {e}");
        }
    }
}

/// Pointeur ignoré : ni le propriétaire retenu, ni un successeur attesté.
const SUSPECT: &str = "partage modifié par un tiers ? Dernière mise à jour ignorée. Demandez confirmation au propriétaire ; s'il confirme, retirez ce partage puis ajoutez-le de nouveau.";
/// Changement de Nœud pas encore confirmé par l'ancien.
const UNCONFIRMED: &str = "le propriétaire a changé de Nœud, mais l'ancien ne répond pas pour le confirmer. Nouvel essai automatique. Si cela dure, demandez confirmation au propriétaire, puis retirez ce partage et ajoutez-le de nouveau.";
/// Changements de Nœud suivis au plus en une fois.
const MAX_MOVES: usize = 8;

/// Propriétaire et Nœud du pointeur `p`, prouvés depuis ceux retenus : par les
/// successions signées par le Nœud (`protocols.partage#apres-rotation`), par
/// l'avis de migration que l'ancien Nœud confirme (`#changement-noeud`).
async fn verify_sender(sh: &Shared, r: &ReceivedShare, id: &[u8; 32], p: &SharePointer) -> Result<([u8; 32], [u8; 32]), &'static str> {
    use crate::shares::{check_sender, Sender};
    let id32 = |s: &str| <[u8; 32]>::try_from(hex::decode(s).ok()?).ok();
    let grant = r.pointer.as_ref().and_then(|c| Some((hex::decode(&c.grant).ok()?, hex::decode(&c.grant_signature).ok()?)));
    // Partage reçu avant cette règle : retenus d'après son autorisation.
    let cached = || grant.as_ref().and_then(|(g, s)| s3m_protocol::share::verify_grant(g, s).ok()).map(|(g, _)| (g.owner_user_id, g.node_id));
    let mut known = id32(&r.owner).zip(id32(&r.node)).or_else(cached);
    let mut addrs = r.pointer.as_ref().map(|c| c.node_addrs.clone()).unwrap_or_default();
    for _ in 0..MAX_MOVES {
        let (owner, node) = match check_sender(known, id, p) {
            Sender::Proven { owner, node } => return Ok((owner, node)),
            Sender::Suspect => return Err(SUSPECT),
            Sender::Moved { owner, node } => (owner, node),
        };
        let (Some(client), Some((grant, signature))) = (&sh.share_client, &grant) else { return Err(UNCONFIRMED) };
        let mut notice = None;
        for a in &addrs {
            // L'adresse doit désigner le Nœud retenu : la connexion l'authentifie.
            let Some(addr) = a.parse().ok().filter(|a| crate::exchange::node_of(a) == Some(node)) else { continue };
            let cred = Credential::Share { grant: grant.clone(), signature: signature.clone() };
            match client.request(addr, Request { credential: Some(cred), body: Body::MigrationStatus }).await {
                Ok(Response::Migrated { notice: n }) => notice = Some(n),
                // Le Nœud répond et ne connaît aucun départ.
                Err(crate::exchange::ExchangeError::Refused(Refusal::NotFound | Refusal::Unauthorized)) => return Err(SUSPECT),
                _ => continue,
            }
            break;
        }
        let n = s3m_protocol::migration::open_notice(&notice.ok_or(UNCONFIRMED)?, &owner, None).map_err(|_| SUSPECT)?;
        if n.old_node_id != node {
            return Err(SUSPECT);
        }
        known = Some((owner, n.new_node_id));
        addrs = n.new_node_addrs;
    }
    Err(SUSPECT)
}

fn spawn_tick(sh: &Arc<Shared>) {
    let sh = sh.clone();
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move { tick(&sh).await });
    }
}

/// Partages avec un utilisateur (`user_id` hex) : `(donnés, reçus)`.
pub fn shares_with(sh: &Shared, user_id: &str) -> (Vec<String>, Vec<String>) {
    let id = user_id.to_lowercase();
    let store = sh.shares.lock().unwrap().clone();
    let given = store
        .given
        .iter()
        .filter(|g| g.recipient.as_deref() == Some(id.as_str()))
        .map(|g| {
            let state = if g.revoked { " (retiré)" } else { "" };
            format!("{}{state}", g.path)
        })
        .collect();
    let received = store
        .received
        .iter()
        .filter_map(|r| r.pointer.as_ref())
        .filter(|p| received_owner(p).as_deref() == Some(id.as_str()))
        .map(|p| {
            let state = if p.revoked { " (retiré)" } else { "" };
            format!("{}{state}", p.name)
        })
        .collect();
    (given, received)
}

/// Propriétaire (identifiant hex) inscrit dans l'autorisation du pointeur.
fn received_owner(p: &CachedPointer) -> Option<String> {
    let g = hex::decode(&p.grant).ok()?;
    let s = hex::decode(&p.grant_signature).ok()?;
    s3m_protocol::share::verify_grant(&g, &s)
        .ok()
        .map(|(g, _)| hex::encode(g.owner_user_id))
}

/// Boutons d'un partage reçu : expéditeur à ajouter aux contacts, retrait.
fn received_actions(
    r: &crate::shares::ReceivedShare,
    p: Option<&CachedPointer>,
    contacts: &crate::contacts::Contacts,
) -> Value {
    let mut a = Vec::new();
    if let Some((owner, label)) =
        p.and_then(|p| received_owner(p).map(|o| (o, p.owner_label.clone())))
    {
        if !contacts.list.iter().any(|c| c.user_id == owner) {
            a.push(json!({ "nom": "add_contact", "libellé": "Ajouter aux contacts", "panneau": {
                "titre": "Ajouter l'expéditeur aux contacts",
                "formulaires": [{ "nom": "add_contact", "titre": "Nouveau contact", "libellé": "Ajouter",
                    "champs": ["pseudo", "identifiant"],
                    "valeurs": { "pseudo": label, "identifiant": owner },
                    "aide": { "pseudo": "Nom de votre choix (proposé : celui que l'expéditeur s'est donné)",
                              "identifiant": "Identifiant S3m de l'expéditeur, lu dans l'autorisation signée du partage" } }] } }));
        }
    }
    a.push(json!({ "nom": "remove_received", "libellé": "Retirer de la liste", "style": "danger",
        "valeurs": { "id": r.id },
        "confirmer": "Retirer ce partage de votre liste ? Vous pourrez le rajouter avec son lien ou son invitation." }));
    json!(a)
}

/// Expiration inscrite dans l'autorisation du pointeur reçu (0 : aucune).
fn received_expiry(p: &CachedPointer) -> Option<u64> {
    let g = hex::decode(&p.grant).ok()?;
    let s = hex::decode(&p.grant_signature).ok()?;
    s3m_protocol::share::verify_grant(&g, &s)
        .ok()
        .map(|(g, _)| g.expires_at)
}

/// Durée d'expiration saisie (jours, 0 : aucune).
fn days_of(v: &Value) -> u64 {
    v.get("expiration (jours)").and_then(parse_days).unwrap_or(0)
}

/// Durée en jours : nombre, ou saisie « 12h », « 7d », « 30j »
/// (`deploiement.packaging#durees`), arrondie au jour supérieur.
pub fn parse_days(x: &Value) -> Option<u64> {
    if let Some(n) = x.as_u64() {
        return Some(n);
    }
    let t = x.as_str()?.trim().to_lowercase().replace(',', ".");
    if t.is_empty() {
        return Some(0);
    }
    let split = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let (n, u) = t.split_at(split);
    let n: f64 = n.trim().parse().ok()?;
    let secs = match u.trim() {
        "" | "d" | "j" => 86_400.0,
        "h" => 3_600.0,
        "min" | "m" => 60.0,
        "s" | "sec" => 1.0,
        _ => return None,
    };
    Some((n * secs / 86_400.0).ceil() as u64)
}

/// Destinataire dont la clé n'est pas connue : aucun repli vers un
/// chiffrement sans ML-KEM (`protocols.partage#code-de-contact`).
fn missing_code(sh: &Shared, user: &[u8; 32]) -> String {
    let who = sh.contacts.lock().unwrap().display(&hex::encode(user));
    format!("il manque le code de contact de « {who} » : demandez-le-lui (page Contacts de son S3m, « Copier mon code de contact »), puis ajoutez-le dans votre page Contacts")
}

/// Destinataire saisi : code de contact (retenu), pseudo ou identifiant.
fn recipient_of(sh: &Shared, input: &str) -> Result<Option<[u8; 32]>, String> {
    let (id, code) = crate::contact_keys::read_input(input)?;
    let r = sh.contacts.lock().unwrap().resolve(&id)?;
    if let Some(code) = code {
        crate::contact_keys::learn(sh, &code)?;
    }
    Ok(r)
}

/// Nouveau partage (secret neuf) et texte à transmettre.
fn new_share(
    sh: &Shared,
    path: String,
    is_dir: bool,
    recipient: Option<[u8; 32]>,
    days: u64,
    now: u64,
) -> Result<(GivenShare, String), String> {
    let token = ShareToken::new(&sh.priv_user, random());
    let shared_text = match &recipient {
        Some(r) => {
            // Verrou rendu avant de lire les contacts.
            let known = sh.contact_keys.lock().unwrap().kem_of(r)?;
            let kem = known.ok_or_else(|| missing_code(sh, r))?;
            let random = InviteRandom { ephemeral: random(), coins: random(), nonce: random() };
            token.invite(r, &kem, &random).map_err(|e| e.to_string())?
        }
        None => token.link(),
    };
    let g = GivenShare {
        id: hex::encode(token.share_id()),
        secret: hex::encode(token.secret),
        path,
        is_dir,
        recipient: recipient.map(hex::encode),
        created_at: now,
        expires_at: if days == 0 { 0 } else { now + days * 86_400 },
        text: shared_text.clone(),
        ..Default::default()
    };
    Ok((g, shared_text))
}

/// Section « renouveler les partages », une fois après une rotation.
pub const RENEWAL: &str = "renouveler les partages";

/// Nouveau secret pour chaque partage actif : l'ancien est retiré, les
/// nouvelles invitations et les nouveaux liens sont à transmettre. Un partage
/// dont le code du destinataire manque reste en place, et le renouvellement
/// reste proposé.
fn renew(sh: &Arc<Shared>, now: u64) -> Result<Value, String> {
    let contacts = sh.contacts.lock().unwrap().clone();
    let mut left: Vec<String> = Vec::new();
    let (store, texts) = {
        let mut s = sh.shares.lock().unwrap();
        if !s.owned_by(&sh.pub_user) {
            return Err(RESTARTING.into());
        }
        let mut texts = Vec::new();
        let mut new = Vec::new();
        let mut done = Vec::new();
        for g in s.given.iter().filter(|g| !g.revoked && (g.expires_at == 0 || now < g.expires_at)) {
            let recipient: Option<[u8; 32]> = g.recipient.as_deref().and_then(|r| hex::decode(r).ok()?.try_into().ok());
            let made = new_share(sh, g.path.clone(), g.is_dir, recipient, 0, now);
            let (mut n, text) = match made {
                Ok(x) => x,
                Err(e) => {
                    left.push(e);
                    continue;
                }
            };
            done.push(g.id.clone());
            n.expires_at = g.expires_at;
            let who = g.recipient.as_ref().map(|r| format!(" → {}", contacts.display(r))).unwrap_or_default();
            texts.push(format!("{}{who}\n{text}", g.path));
            new.push(n);
        }
        if new.is_empty() && !left.is_empty() {
            return Err(left.swap_remove(0));
        }
        s.given.iter_mut().filter(|g| done.contains(&g.id)).for_each(|g| g.revoked = true);
        s.given.extend(new);
        s.offer_renewal = !left.is_empty();
        (s.clone(), texts)
    };
    save(sh, &store);
    spawn_tick(sh);
    left.sort();
    left.dedup();
    let message = if left.is_empty() { "Partages renouvelés : les anciens sont retirés" } else { "Une partie des partages n'est pas renouvelée : des codes de contact manquent" };
    let mut notes = vec!["Transmettez à chaque destinataire son nouveau lien ou sa nouvelle invitation : les anciens ne donnent plus accès. La page Partages les réaffiche.".to_string()];
    notes.extend(left);
    Ok(json!({ "ok": true, "message": message, "révéler": {
        "titre": "Nouvelles invitations et nouveaux liens",
        "texte": notes,
        "à copier": texts.join("\n\n"), "fermer": "Fermer" } }))
}

/// Entre une rotation d'identité et le redémarrage sous la nouvelle.
const RESTARTING: &str = "changement d'identité en cours : réessayez dans une minute";

/// Sections et actions de la page « Partages ».
pub fn status(sh: &Shared, v: &mut Value) {
    let contacts = sh.contacts.lock().unwrap().clone();
    let store = sh.shares.lock().unwrap().clone();
    if store.offer_renewal && store.owned_by(&sh.pub_user) && store.given.iter().any(|g| !g.revoked) {
        v[RENEWAL] = json!({
            "_contenu": { "_note": "Votre identité a changé ; vos partages continuent, vos destinataires n'ont rien à faire. Si quelqu'un a pu lire vos partages avec l'ancienne phrase, renouvelez-les : chaque partage reçoit un nouveau lien ou une nouvelle invitation, à transmettre de nouveau." },
            "_formulaires": [
                { "nom": "renew_shares", "libellé": "Renouveler les partages", "champs": [],
                  "confirmer": "Renouveler tous les partages ? Les liens et invitations actuels ne donneront plus accès : vous devrez transmettre les nouveaux." },
                { "nom": "keep_shares", "libellé": "Garder les partages actuels", "style": "secondary", "champs": [] }
            ],
        });
    }
    v["partages donnés"] = json!(store
        .given
        .iter()
        .rev()
        .map(|g| {
            let state = match (g.revoked, g.revoke_done, &g.last_error) {
                (true, true, _) => "retiré".to_string(),
                (true, false, _) => "retrait en cours".to_string(),
                (false, _, Some(e)) => format!("erreur : {e}"),
                (false, _, None) if g.seq == 0 => "publication en cours".to_string(),
                _ => "actif".to_string(),
            };
            let fixes = json!({ "id": g.id });
            let (texte, forms) = match (g.revoked, g.revoke_done) {
                (false, _) => (
                    vec![],
                    vec![
                        json!({ "nom": "show_share", "libellé": if g.recipient.is_some() { "Afficher l'invitation" } else { "Afficher le lien" },
                            "champs": [], "fixes": fixes }),
                        json!({ "nom": "revoke_share", "libellé": "Retirer le partage", "style": "danger", "champs": [], "fixes": fixes,
                            "confirmer": "Retirer ce partage ? Le destinataire ne pourra plus rien lire ; ce qu'il a déjà téléchargé ne peut pas lui être repris." }),
                    ],
                ),
                (true, true) => (
                    vec!["Partage retiré. « Repartager » crée un nouveau partage du même élément pour le même destinataire : un nouveau lien ou une nouvelle invitation, à lui retransmettre."],
                    vec![
                        json!({ "nom": "reshare_share", "titre": "Repartager", "libellé": "Repartager", "champs": ["expiration (jours)"],
                            "types": { "expiration (jours)": "durée" }, "unités": { "expiration (jours)": "j" }, "libellés": { "expiration (jours)": "expiration" }, "fixes": fixes,
                            "aide": { "expiration (jours)": "Vide ou 0 : sans expiration" } }),
                        json!({ "nom": "delete_share", "libellé": "Supprimer de la liste", "style": "danger", "champs": [], "fixes": fixes,
                            "confirmer": "Supprimer ce partage retiré de la liste ? Il ne pourra plus être repartagé d'ici." }),
                    ],
                ),
                (true, false) => (vec!["Retrait en cours de transmission à votre Nœud et à l'annuaire."], vec![]),
            };
            let pour = g.recipient.as_ref().map(|r| contacts.display(r)).unwrap_or_else(|| "Lien public".into());
            let expires = if g.expires_at == 0 { Value::Null } else { json!(g.expires_at) };
            let panel = json!({
                "titre": format!("Partage de {}", g.path),
                "texte": texte,
                "contenu": { "élément": g.path, "type": if g.is_dir { "dossier" } else { "fichier" }, "pour (partage)": pour,
                             "créé le": g.created_at, "expire le": expires, "état": state },
                "formulaires": forms,
            });
            json!({
                "élément": g.path,
                "type": if g.is_dir { "dossier" } else { "fichier" },
                "pour (partage)": pour,
                "créé le": g.created_at,
                "expire le": expires,
                "état": state,
                "_ouvrir": panel.clone(),
                "_actions": [{ "nom": "edit_share", "libellé": "Modifier", "panneau": panel }],
            })
        })
        .collect::<Vec<_>>());
    let visible = store.visible();
    v["partages reçus"] = json!(store
        .received
        .iter()
        .rev()
        .map(|r| {
            let p = r.pointer.as_ref();
            let name = p
                .and_then(|p| visible.iter().find(|(_, x)| x == p).map(|(n, _)| n.clone()))
                .unwrap_or_else(|| p.map(|p| p.name.clone()).unwrap_or_else(|| "—".into()));
            let state = match (p, &r.last_error) {
                _ if r.warning.is_some() => format!("à vérifier : {}", r.warning.as_deref().unwrap_or_default()),
                (Some(p), _) if p.revoked => "retiré par son propriétaire".to_string(),
                (Some(_), _) => format!("dans « {} »", SHARED_DIR.trim_start_matches('/')),
                (None, Some(e)) => format!("en attente : {e}"),
                (None, None) => "en attente".to_string(),
            };
            json!({
                "nom": name,
                // Pseudo du contact, sinon celui choisi par le propriétaire.
                "de": p.and_then(|p| received_owner(p).and_then(|o| contacts.pseudo_of(&o)))
                    .or_else(|| p.map(|p| p.owner_label.clone()))
                    .filter(|l| !l.is_empty()),
                "type": p.map(|p| if p.is_dir { "dossier" } else { "fichier" }),
                "taille (octets)": p.filter(|p| !p.is_dir).map(|p| p.size_bytes),
                "ajouté le": r.added_at,
                "expire le": p.and_then(received_expiry).filter(|t| *t != 0),
                "état": state,
                "_actions": received_actions(r, p, &contacts),
            })
        })
        .collect::<Vec<_>>());
    // Partager : depuis l'Explorateur (menu ⋯) ; partage reçu : en fenêtre.
    let received = v["partages reçus"].take();
    v["partages reçus"] = json!({ "_contenu": received, "_formulaires": [{ "nom": "add_received", "libellé": "Ajouter un partage reçu",
        "panneau": { "titre": "Ajouter un partage reçu", "formulaires": [{ "nom": "add_received", "libellé": "Ajouter",
            "champs": ["lien ou invitation"], "types": { "lien ou invitation": "texte" },
            "aide": { "lien ou invitation": "Lien s3m://partage#… ou invitation S3MS2:… reçus du propriétaire" } }] } }] });
}

fn reveal(title: &str, text: &str, recipient: bool) -> Value {
    json!({ "titre": title,
        "texte": if recipient { vec![
            "Transmettez cette invitation au destinataire par le moyen de votre choix (courriel, messagerie) : lui seul peut l'ouvrir.",
            "Dans S3m, il l'ajoute depuis la page Partages, « Ajouter un partage reçu » ; le partage apparaît dans son dossier « .shared »."
        ] } else { vec![
            "Qui détient ce lien peut lire le partage : transmettez-le avec précaution.",
            "Le destinataire l'ajoute dans S3m, page Partages, « Ajouter un partage reçu » ; le partage apparaît dans son dossier « .shared »."
        ] },
        "à copier": text,
        "fermer": "Fermer" })
}

/// Actions de la page « Partages » ; `None` si l'action n'en relève pas.
pub fn action(sh: &Arc<Shared>, name: &str, v: &Value) -> Option<Result<Value, String>> {
    let text = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let now = (sh.clock)();
    let given = matches!(name, "create_share" | "reshare_share" | "revoke_share");
    if given && !sh.shares.lock().unwrap().owned_by(&sh.pub_user) {
        return Some(Err(RESTARTING.into()));
    }
    Some(match name {
        "renew_shares" => renew(sh, now),
        "keep_shares" => {
            let store = {
                let mut s = sh.shares.lock().unwrap();
                s.offer_renewal = false;
                s.clone()
            };
            save(sh, &store);
            Ok(json!({ "ok": true, "message": "Partages actuels gardés" }))
        }
        "drive_browse" => drive_browse(sh, &text("chemin")),
        "create_share" => (|| {
            let drive = sh.drive.clone().ok_or("pas de lecteur")?;
            let path = format!("/{}", text("élément").trim_matches('/'));
            if path.starts_with(SHARED_DIR) {
                return Err("un partage reçu ne peut pas être repartagé".to_string());
            }
            let e = drive
                .lock()
                .unwrap()
                .shared_element(&path)
                .map_err(|e| e.to_string())?
                .ok_or("élément introuvable, ou pas encore synchronisé avec votre Nœud")?;
            // Pseudo d'un contact, code de contact ou identifiant.
            let recipient = recipient_of(sh, &text("destinataire")).map_err(|e| format!("destinataire : {e}"))?;
            let (g, shared_text) = new_share(sh, path, e.is_dir, recipient, days_of(v), now)?;
            let store = {
                let mut s = sh.shares.lock().unwrap();
                s.given.push(g);
                s.clone()
            };
            save(sh, &store);
            spawn_tick(sh);
            Ok(
                json!({ "ok": true, "message": "Partage créé ; publication dans l'annuaire en cours",
                "révéler": reveal(if recipient.is_some() { "Invitation à transmettre" } else { "Lien de partage" }, &shared_text, recipient.is_some()) }),
            )
        })(),
        "reshare_share" => (|| {
            let old = sh
                .shares
                .lock()
                .unwrap()
                .given
                .iter()
                .find(|g| g.id == text("id"))
                .cloned()
                .ok_or("partage introuvable")?;
            if !(old.revoked && old.revoke_done) {
                return Err("seul un partage retiré peut être repartagé".to_string());
            }
            let drive = sh.drive.clone().ok_or("pas de lecteur")?;
            let e = drive
                .lock()
                .unwrap()
                .shared_element(&old.path)
                .map_err(|e| e.to_string())?
                .ok_or("l'élément n'existe plus dans votre espace")?;
            let recipient: Option<[u8; 32]> = old
                .recipient
                .as_deref()
                .and_then(|r| hex::decode(r).ok()?.try_into().ok());
            let (g, shared_text) =
                new_share(sh, old.path.clone(), e.is_dir, recipient, days_of(v), now)?;
            // Le retrait est définitif chez le Nœud : nouveau partage, qui
            // remplace l'ancien dans la liste.
            let store = {
                let mut s = sh.shares.lock().unwrap();
                s.given.retain(|x| x.id != old.id);
                s.given.push(g);
                s.clone()
            };
            save(sh, &store);
            spawn_tick(sh);
            Ok(
                json!({ "ok": true, "message": "Nouveau partage créé ; transmettez-le au destinataire",
                "révéler": reveal(if recipient.is_some() { "Nouvelle invitation à transmettre" } else { "Nouveau lien de partage" }, &shared_text, recipient.is_some()) }),
            )
        })(),
        "delete_share" => {
            let id = text("id");
            let store = {
                let mut s = sh.shares.lock().unwrap();
                let Some(g) = s.given.iter().find(|g| g.id == id) else {
                    return Some(Err("partage introuvable".into()));
                };
                if !(g.revoked && g.revoke_done) {
                    return Some(Err("retirez d'abord ce partage".into()));
                }
                s.given.retain(|g| g.id != id);
                s.clone()
            };
            save(sh, &store);
            Ok(json!({ "ok": true, "message": "Partage supprimé de la liste" }))
        }
        "show_share" => {
            let s = sh.shares.lock().unwrap();
            match s.given.iter().find(|g| g.id == text("id")) {
                Some(g) => Ok(json!({ "ok": true, "message": "Partage",
                    "révéler": reveal(if g.recipient.is_some() { "Invitation à transmettre" } else { "Lien de partage" }, &g.text, g.recipient.is_some()) })),
                None => Err("partage introuvable".into()),
            }
        }
        "revoke_share" => {
            let store = {
                let mut s = sh.shares.lock().unwrap();
                let Some(g) = s.given.iter_mut().find(|g| g.id == text("id")) else {
                    return Some(Err("partage introuvable".into()));
                };
                g.revoked = true;
                s.clone()
            };
            save(sh, &store);
            spawn_tick(sh);
            Ok(
                json!({ "ok": true, "message": "Partage retiré ; votre Nœud et l'annuaire sont prévenus" }),
            )
        }
        "add_received" => (|| {
            let token =
                ShareToken::parse(&text("lien ou invitation"), &sh.priv_user, &sh.pub_user)?;
            let id = hex::encode(token.share_id());
            let store = {
                let mut s = sh.shares.lock().unwrap();
                if s.received.iter().any(|r| r.id == id) {
                    return Err("ce partage est déjà dans votre liste".to_string());
                }
                if s.given.iter().any(|g| g.id == id) {
                    return Err("c'est un de vos propres partages".to_string());
                }
                s.received.push(ReceivedShare::of(&token, now));
                s.clone()
            };
            save(sh, &store);
            spawn_tick(sh);
            Ok(
                json!({ "ok": true, "message": "Partage ajouté : il apparaît dans « .shared » dès sa lecture dans l'annuaire" }),
            )
        })(),
        "remove_received" => {
            let store = {
                let mut s = sh.shares.lock().unwrap();
                s.received.retain(|r| r.id != text("id"));
                s.clone()
            };
            save(sh, &store);
            Ok(json!({ "ok": true, "message": "Partage retiré de votre liste" }))
        }
        _ => return None,
    })
}

/// Explorateur de son espace S3m (choix de l'élément à partager).
fn drive_browse(sh: &Shared, path: &str) -> Result<Value, String> {
    let drive = sh.drive.clone().ok_or("pas de lecteur")?;
    let p = format!("/{}", path.trim_matches('/'));
    let mut p = if p == "//" { "/".to_string() } else { p };
    // Chemin d'un fichier (élément déjà choisi) : son dossier.
    if drive
        .lock()
        .unwrap()
        .stat(&p)
        .ok()
        .flatten()
        .is_some_and(|m| !m.is_dir)
    {
        p = match p.rsplit_once('/') {
            Some(("", _)) | None => "/".to_string(),
            Some((up, _)) => up.to_string(),
        };
    }
    let entries = crate::keychain::shown(&p, drive.lock().unwrap().list(&p).map_err(|e| e.to_string())?);
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for (n, m) in entries {
        if p == "/" && format!("/{n}") == SHARED_DIR {
            continue;
        }
        if m.is_dir {
            dirs.push(n);
        } else {
            files.push(n);
        }
    }
    let parent = (p != "/").then(|| {
        let up = p.rsplit_once('/').map(|(a, _)| a).unwrap_or("");
        if up.is_empty() {
            "/".to_string()
        } else {
            up.to_string()
        }
    });
    Ok(json!({ "ok": true, "données": {
        "chemin": p, "parent": parent, "dossiers": dirs, "fichiers": files,
        "racines": ["/"], "séparateur": "/", "création": false } }))
}

/// État des partages chargé au démarrage.
pub fn load(dir: &std::path::Path) -> Arc<Mutex<ShareStore>> {
    Arc::new(Mutex::new(ShareStore::load(dir)))
}
