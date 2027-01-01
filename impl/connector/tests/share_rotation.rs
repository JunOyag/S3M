//! Partages après une rotation d'identité et un changement de Nœud
//! (`protocols.partage#apres-rotation`, `#changement-noeud`) : annuaire, Nœud
//! et Connecteurs réels sur 127.0.0.1.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::path::Path;
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_connector::dht_directory::{DhtClient, DhtClientConfig};
use s3m_connector::share_ops::{action, status as shares_status, tick, RENEWAL};
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_protocol::migration::{sign_notice, Notice};
use s3m_protocol::share::*;
use serde_json::{json, Value};

const ALICE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const NODE: [u8; 32] = [0x15; 32];
const SALT: [u8; 16] = [7; 16];
const NOW: u64 = 1_000_000;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

struct World {
    dir: std::path::PathBuf,
    service: Arc<ServiceLock<NodeService>>,
    node: BlockServer,
    dht: DhtNode,
}

async fn world(name: &str) -> World {
    let dir = std::env::temp_dir().join(format!("p2p-share-rotation-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ns = NodeService::new(NODE);
    for m in [ALICE, BOB] {
        let account = UserAccount { salt: attach::attachment(&user_keys(m, 0).unwrap().0, &NODE, &SALT), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] };
        ns.users.insert(user_keys(m, 0).unwrap().1, account);
    }
    let service = Arc::new(ServiceLock::new(ns));
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), Arc::new(|| NOW)).await.unwrap();
    let dht = DhtNode::start(DhtConfig {
        node_seed: [0x44; 32],
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| NOW),
    })
    .await
    .unwrap();
    World { dir, service, node, dht }
}

impl World {
    async fn client(&self) -> DhtClient {
        let addr = self.dht.listen_addr().await.unwrap();
        let c = DhtClientConfig { bootstrap: vec![addr], vdf: Arc::new(|_, _| Ok(true)), clock: Arc::new(|| NOW) };
        DhtClient::start(c).await.unwrap()
    }

    /// Connecteur de `who`, sous la phrase `words` à sa première ouverture.
    async fn open(&self, who: &str, words: &str) -> Arc<Shared> {
        let dir = self.dir.join(who);
        let path = dir.join("connector.json");
        if !path.exists() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("user.seed"), words).unwrap();
            let c = json!({
                "seed_file": "user.seed", "identity_index": 0, "data_dir": "data",
                "node": { "addr": self.node.listen_addr().await.unwrap().to_string(), "node_id": hex::encode(pk(&NODE)), "salt": hex::encode(SALT) },
                "api_port": 0, "q_max_bytes": DEFAULT_Q_MAX_BYTES, "watch_interval_s": 3600,
                "access": "web", "dht_bootstrap": [], "auto_attach": true, "emergency_write": false, "n_secours": 4,
                "free_after_days": 0, "keep_offline": []
            });
            std::fs::write(&path, serde_json::to_vec_pretty(&c).unwrap()).unwrap();
        }
        let mut c = Config::load(Path::new(&path)).unwrap();
        c.source = Some(path);
        let sh = start(c, Arc::new(|| NOW)).await.unwrap().0;
        assert!(sh.dht.set(self.client().await).is_ok());
        sh
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

async fn close(sh: Arc<Shared>) {
    s3m_connector::daemon::stop(sh).await;
}

async fn act(sh: &Arc<Shared>, name: &'static str, v: Value) -> Result<Value, String> {
    let s = sh.clone();
    let rt = tokio::runtime::Handle::current();
    blocking(move || {
        let _g = rt.enter();
        action(&s, name, &v).unwrap()
    })
    .await
}

/// Relit les partages reçus sans attendre leur période.
async fn refresh(sh: &Arc<Shared>) {
    sh.shares.lock().unwrap().received.iter_mut().for_each(|r| r.refreshed_at = 0);
    tick(sh).await;
}

/// Relit jusqu'à l'état voulu : une relecture de fond, lancée par l'ajout du
/// partage, peut finir après la remise à zéro et rendre l'état d'avant.
async fn refresh_until(sh: &Arc<Shared>, what: &str, ok: impl Fn(&s3m_connector::shares::ReceivedShare) -> bool) {
    for _ in 0..20 {
        refresh(sh).await;
        if ok(&sh.shares.lock().unwrap().received[0]) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{what} : {:?}", sh.shares.lock().unwrap().received[0]);
}

/// Contenu du premier partage reçu visible.
async fn read_shared(sh: &Arc<Shared>) -> Option<String> {
    let s = sh.clone();
    blocking(move || {
        let mut d = s.drive.as_ref().unwrap().lock().unwrap();
        let (name, _) = d.list("/.shared").ok()?.into_iter().next()?;
        String::from_utf8(d.read(&format!("/.shared/{name}"), 0, 100).ok()?).ok()
    })
    .await
}

fn section(sh: &Shared, k: &str) -> Value {
    let mut v = json!({});
    shares_status(sh, &mut v);
    s3m_protocol::i18n::assert_no_french(&v);
    v.get(k).cloned().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread")]
async fn shares_survive_the_rotation_and_the_old_phrase_cannot_forge_them() {
    let w = world("rotation").await;
    let (old_priv, old_user) = user_keys(ALICE, 0).unwrap();
    let alice = w.open("alice", ALICE).await;
    let bob = w.open("bob", BOB).await;
    let write = |sh: &Arc<Shared>, text: &'static str| {
        let s = sh.clone();
        blocking(move || {
            {
                let mut d = s.drive.as_ref().unwrap().lock().unwrap();
                if d.stat("/a.txt").unwrap().is_none() {
                    d.create("/a.txt", false).unwrap();
                }
                d.set_size("/a.txt", 0).unwrap();
                d.write("/a.txt", 0, text.as_bytes()).unwrap();
            }
            sync_drive(&s).unwrap().unwrap();
        })
    };
    write(&alice, "avant").await;
    let r = act(&alice, "create_share", json!({ "élément": "a.txt" })).await.unwrap();
    let link = r["révéler"]["à copier"].as_str().unwrap().to_string();
    tick(&alice).await;
    act(&bob, "add_received", json!({ "lien ou invitation": link })).await.unwrap();
    refresh_until(&bob, "première lecture", |r| r.pointer.is_some()).await;
    assert_eq!(read_shared(&bob).await.as_deref(), Some("avant"));
    let pinned = |sh: &Shared| sh.shares.lock().unwrap().received[0].owner.clone();
    assert_eq!(pinned(&bob), hex::encode(old_user), "retenu à la première lecture");
    let (bob2, id) = (bob.clone(), hex::encode(old_user));
    blocking(move || contact_action(&bob2, "add_contact", &json!({ "pseudo": "Alice", "identifiant": id }))).await.unwrap();

    // Rotation différée (sans 2FA), exécutée par le Nœud 72 h plus tard.
    let s = alice.clone();
    let words = blocking(move || rotate_identity(&s, &json!({ "je confirme": true })).unwrap()["révéler"]["24 mots"].as_str().unwrap().to_string()).await;
    assert_eq!(w.service.lock().unwrap().run_due_ops(NOW + s3m_node::user2fa::DEFER_S), 1);
    rotation_tick(&alice).await;
    let (_, new_user) = user_keys(&words, 0).unwrap();
    let store = alice.shares.lock().unwrap().clone();
    assert_eq!((store.owner.clone(), store.offer_renewal), (hex::encode(new_user), true));
    assert_eq!(store.given[0].successions.len(), 1);
    // Avant le redémarrage : rien de publié ni de créé sous l'ancienne.
    let seq = store.given[0].seq;
    tick(&alice).await;
    assert_eq!(alice.shares.lock().unwrap().given[0].seq, seq);
    assert!(act(&alice, "create_share", json!({ "élément": "a.txt" })).await.is_err());
    assert!(section(&alice, RENEWAL).is_null());
    close(alice).await;

    // Nouvelle identité : même lien, nouvelle version lue par le destinataire.
    let alice = w.open("alice", ALICE).await;
    write(&alice, "après").await;
    tick(&alice).await;
    assert_eq!(alice.shares.lock().unwrap().given[0].last_error, None);
    refresh_until(&bob, "successeur attesté par le Nœud", |r| r.owner == hex::encode(new_user)).await;
    assert_eq!(read_shared(&bob).await.as_deref(), Some("après"));
    assert_eq!(bob.shares.lock().unwrap().received[0].warning, None);
    let contacts = s3m_connector::contacts::Contacts::load(&bob.config.data_dir);
    assert_eq!(contacts.pseudo_of(&hex::encode(new_user)).as_deref(), Some("Alice"), "le contact suit la rotation");
    assert_eq!(contacts.pseudo_of(&hex::encode(old_user)), None);

    // Un tiers signe un pointeur avec l'ancienne phrase : ignoré, signalé.
    let g = alice.shares.lock().unwrap().given[0].clone();
    let secret: [u8; 32] = hex::decode(&g.secret).unwrap().try_into().unwrap();
    let token = ShareToken::new(&old_priv, secret);
    let share_id = token.share_id();
    let grant = |k: &[u8; 32], node_id| sign_grant(k, &ShareGrant { owner_user_id: pk(k), node_id, share_id, expires_at: 0 });
    let forged = SharePointer { share_id, name: "piège".into(), node_id: pk(&NODE), grant: grant(&old_priv, pk(&NODE)), ..Default::default() };
    let env = share_entry_envelope(&signing_seed(&old_priv, &secret), &token, &forged, 99, NOW, &[1; 12]).unwrap();
    w.client().await.put(token.dht_key().to_vec(), env).await.unwrap();
    refresh_until(&bob, "pointeur forgé", |r| r.warning.is_some()).await;
    assert!(bob.shares.lock().unwrap().received[0].warning.as_deref().unwrap().contains("modifié par un tiers"));
    assert_eq!(read_shared(&bob).await.as_deref(), Some("après"), "dernière version prouvée gardée");
    assert!(!section(&bob, "partages reçus").is_null());
    // Le propriétaire reprend au-dessus de la version du tiers.
    write(&alice, "encore").await;
    tick(&alice).await;
    assert_eq!(alice.shares.lock().unwrap().given[0].seq, 100);
    refresh(&bob).await;
    assert_eq!((read_shared(&bob).await.as_deref(), &bob.shares.lock().unwrap().received[0].warning), (Some("encore"), &None));

    // « Renouveler les partages », proposé une fois : nouveau lien, ancien
    // retiré chez le Nœud.
    assert!(!section(&alice, RENEWAL).is_null());
    let r = act(&alice, "renew_shares", json!({})).await.unwrap();
    s3m_protocol::i18n::assert_no_french(&r["révéler"]["texte"]);
    let text = r["révéler"]["à copier"].as_str().unwrap();
    let new_link = text.lines().last().unwrap().to_string();
    assert!(new_link.starts_with(LINK_PREFIX) && new_link != link, "{text}");
    assert!(section(&alice, RENEWAL).is_null(), "une fois");
    tick(&alice).await;
    refresh(&bob).await;
    assert_eq!(read_shared(&bob).await, None, "ancien partage retiré");
    act(&bob, "add_received", json!({ "lien ou invitation": new_link })).await.unwrap();
    refresh(&bob).await;
    assert_eq!(read_shared(&bob).await.as_deref(), Some("encore"));
    close(alice).await;
    close(bob).await;
}

/// Pointeur désignant un autre Nœud : accepté seulement si l'ancien confirme
/// le départ par l'avis de migration signé du propriétaire.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_node_is_followed_only_when_the_former_one_confirms_the_move() {
    let w = world("noeud").await;
    let (alice, user) = user_keys(ALICE, 0).unwrap();
    let bob = w.open("bob", BOB).await;
    let old_addr = w.node.listen_addr().await.unwrap().to_string();
    let new_node = pk(&[0x77; 32]);
    let token = ShareToken::new(&alice, [5; 32]);
    let share_id = token.share_id();
    let client = w.client().await;
    let publish = |seq: u64, node_id: [u8; 32], addr: String| {
        let p = SharePointer {
            share_id,
            name: "a.txt".into(),
            node_id,
            node_addrs: vec![addr],
            grant: sign_grant(&alice, &ShareGrant { owner_user_id: user, node_id, share_id, expires_at: 0 }),
            ..Default::default()
        };
        let env = share_entry_envelope(&signing_seed(&alice, &token.secret), &token, &p, seq, NOW, &[1; 12]).unwrap();
        client.put(token.dht_key().to_vec(), env)
    };
    publish(1, pk(&NODE), old_addr).await.unwrap();
    act(&bob, "add_received", json!({ "lien ou invitation": token.link() })).await.unwrap();
    refresh_until(&bob, "première lecture", |r| r.pointer.is_some()).await;
    let got = || bob.shares.lock().unwrap().received[0].clone();
    assert_eq!((got().node, got().pointer.unwrap().seq), (hex::encode(pk(&NODE)), 1));
    // L'ancien Nœud ne connaît aucun départ : ignoré, signalé.
    publish(2, new_node, "/ip4/127.0.0.1/tcp/9".into()).await.unwrap();
    refresh_until(&bob, "départ inconnu", |r| r.warning.is_some()).await;
    assert_eq!(got().pointer.unwrap().seq, 1);
    // Départ confirmé : suivi.
    let notice = Notice {
        user_id: user,
        old_node_id: pk(&NODE),
        new_node_id: new_node,
        new_node_addrs: vec!["/ip4/127.0.0.1/tcp/9".into()],
        new_salt: [1; 16],
        migration_id: [2; 16],
        frozen_at: NOW,
    };
    w.service.lock().unwrap().migrations.departed.insert(
        hex::encode(user),
        s3m_node::migration::Departed { salt: hex::encode(attach::attachment(&alice, &NODE, &SALT)), notice: hex::encode(sign_notice(&alice, &notice)), at: NOW },
    );
    refresh_until(&bob, "départ confirmé", |r| r.warning.is_none()).await;
    assert_eq!((got().warning, got().node, got().pointer.unwrap().seq), (None, hex::encode(new_node), 2));
    // Ancien Nœud muet : ni accepté ni accusé, nouvel essai plus tard.
    publish(3, [3; 32], "/ip4/127.0.0.1/tcp/9".into()).await.unwrap();
    refresh_until(&bob, "Nœud muet", |r| r.warning.is_some()).await;
    assert!(got().warning.unwrap().contains("ne répond pas"));
    assert_eq!(got().pointer.unwrap().seq, 2);
    close(bob).await;
}

/// Invitation hybride (`protocols.partage#code-de-contact`) : le code du
/// destinataire est exigé, le sien lui revient par le partage, et un
/// renouvellement garde en place ce qu'il ne peut pas réinviter.
#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_needs_the_contact_code_and_brings_back_the_owner_one() {
    let w = world("cartes").await;
    let (alice, bob) = (w.open("alice", ALICE).await, w.open("bob", BOB).await);
    let bob_id = hex::encode(user_keys(BOB, 0).unwrap().1);
    let (alice_priv, alice_id) = user_keys(ALICE, 0).unwrap();
    for (sh, text) in [(&alice, "pour Bob"), (&bob, "pour Alice")] {
        let s = sh.clone();
        blocking(move || {
            {
                let mut d = s.drive.as_ref().unwrap().lock().unwrap();
                d.create("/a.txt", false).unwrap();
                d.write("/a.txt", 0, text.as_bytes()).unwrap();
            }
            sync_drive(&s).unwrap().unwrap();
        })
        .await;
    }
    let contact = |sh: &Arc<Shared>, name: &'static str, v: Value| {
        let s = sh.clone();
        blocking(move || contact_action(&s, name, &v))
    };
    // Identifiant seul, depuis la page : confirmation demandée, rien d'ajouté ;
    // une saisie fausse est refusée d'abord.
    let form = status(&alice)["contacts"]["_formulaires"][0]["panneau"]["formulaires"][0]["fixes"].clone();
    assert_eq!(form, json!({ "prévenir": true }));
    let r = contact(&alice, "add_contact", json!({ "pseudo": "Bob", "identifiant": bob_id, "prévenir": true })).await.unwrap();
    assert!(r["à confirmer"]["texte"].as_str().unwrap().contains("pas un code de contact"), "{r}");
    assert_eq!(r["à confirmer"]["valeurs"], json!({ "prévenir": false }));
    assert!(alice.contacts.lock().unwrap().list.is_empty());
    assert!(contact(&alice, "add_contact", json!({ "pseudo": "Bob", "identifiant": "abc", "prévenir": true })).await.is_err());
    // Accepté : contact gardé, invitation refusée avec la marche à suivre.
    contact(&alice, "add_contact", json!({ "pseudo": "Bob", "identifiant": bob_id, "prévenir": false })).await.unwrap();
    let e = act(&alice, "create_share", json!({ "élément": "a.txt", "destinataire": "Bob" })).await.unwrap_err();
    assert!(e.contains("il manque le code de contact de « Bob »"), "{e}");
    assert!(alice.shares.lock().unwrap().given.is_empty());
    // Code de Bob, coupé par une messagerie : il complète le contact existant.
    let r = contact(&bob, "copy_my_id", json!({})).await.unwrap();
    let code = r["révéler"]["à copier"].as_str().unwrap().to_string();
    // Son QR code en image animée (`protocols.partage#qr-image`) : les mêmes QR
    // codes qu'à l'écran, au même rythme, en boucle.
    let r = contact(&bob, "save_my_qr", json!({})).await.unwrap();
    assert_eq!(r["télécharger"]["type"], "image/gif");
    let bytes = hex::decode(r["télécharger"]["hex"].as_str().unwrap()).unwrap();
    assert!(bytes.len() < 200_000, "{} octets", bytes.len());
    let mut gif = gif::DecodeOptions::new().read_info(&bytes[..]).unwrap();
    let parts = s3m_protocol::contact_card::qr_parts(&code);
    let mut seen = 0;
    while let Some(f) = gif.read_next_frame().unwrap() {
        let qr = qrcode::QrCode::with_error_correction_level(parts[seen].as_bytes(), qrcode::EcLevel::L).unwrap();
        let (w, side) = (qr.width(), usize::from(f.width));
        let px = side / (w + 8);
        let dark = |x: usize, y: usize| f.buffer[((y + 4) * px + px / 2) * side + (x + 4) * px + px / 2] == 1;
        assert!(qr.to_colors().iter().enumerate().all(|(i, c)| dark(i % w, i / w) == (*c == qrcode::Color::Dark)), "image {seen}");
        assert!(f.width == f.height && px >= 8 && f.delay == 25);
        seen += 1;
    }
    assert_eq!((seen, gif.repeat()), (parts.len(), gif::Repeat::Infinite));
    let r = contact(&alice, "add_contact", json!({ "pseudo": "", "identifiant": format!("{}\n{}", &code[..70], &code[70..]) })).await.unwrap();
    assert_eq!(r["message"], "Code de contact ajouté");
    assert_eq!(alice.contacts.lock().unwrap().pseudos(), ["Bob"]);
    let r = act(&alice, "create_share", json!({ "élément": "a.txt", "destinataire": "Bob" })).await.unwrap();
    let invite = r["révéler"]["à copier"].as_str().unwrap().to_string();
    assert!(invite.starts_with("S3MS2:"));
    tick(&alice).await;
    act(&bob, "add_received", json!({ "lien ou invitation": invite })).await.unwrap();
    refresh_until(&bob, "partage reçu", |r| r.pointer.is_some()).await;
    assert_eq!(read_shared(&bob).await.as_deref(), Some("pour Bob"));
    // Bob a reçu la clé d'Alice avec le partage : son identifiant suffit, sans
    // confirmation, et il l'invite sans son code.
    let r = contact(&bob, "add_contact", json!({ "pseudo": "Alice", "identifiant": hex::encode(alice_id), "prévenir": true })).await.unwrap();
    assert_eq!(r["message"], "Contact ajouté");
    assert_eq!(bob.contact_keys.lock().unwrap().kem_of(&alice_id).unwrap(), Some(s3m_core::hybrid::user_kem_public(&alice_priv).unwrap()));
    let r = act(&bob, "create_share", json!({ "élément": "a.txt", "destinataire": hex::encode(alice_id) })).await.unwrap();
    let back = r["révéler"]["à copier"].as_str().unwrap().to_string();
    act(&alice, "add_received", json!({ "lien ou invitation": back })).await.unwrap();

    // Renouvellement sans le code de Bob : son partage reste, le lien change.
    act(&alice, "create_share", json!({ "élément": "a.txt" })).await.unwrap();
    alice.contact_keys.lock().unwrap().forget(&bob_id);
    act(&alice, "renew_shares", json!({})).await.unwrap();
    {
        let s = alice.shares.lock().unwrap();
        let live = |r: bool| s.given.iter().filter(|g| g.recipient.is_some() == r && !g.revoked).count();
        assert_eq!((live(true), live(false), s.given.len(), s.offer_renewal), (1, 1, 3, true));
    }
    close(alice).await;
    close(bob).await;
}
