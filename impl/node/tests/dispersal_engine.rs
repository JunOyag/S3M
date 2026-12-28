//! Dispersion automatique (`protocols.dispersion-transactionnelle`,
//! orchestration) : un Nœud, quatre partenaires réels sur TCP local, puis
//! reconstruction de toutes les données depuis la seule DHT et la parité
//! des partenaires (perte totale du Nœud).

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_core::erasure::{padding_block, reconstruct_data};
use s3m_core::k_attach::derive_k_attach_as_node;
use s3m_core::k_dispersal::derive_k_dispersal_content;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_core::version::CURRENT_HEADER;
use s3m_node::chunk_store::Space;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::dispersal_engine::*;
use s3m_node::exchange::{BlockServer, NodeService, PartnerState, UserAccount};
use s3m_protocol::dht::dispersal_dht_key;
use s3m_protocol::dispersal::*;
use s3m_protocol::index::open_index_node;

const NODE: [u8; 32] = [0x10; 32];
const USER: [u8; 32] = [0x40; 32];
const SALT: [u8; 16] = [7; 16];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

fn block(seed: u8) -> Vec<u8> {
    (0..65_536u32)
        .map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed))
        .collect()
}

type Partners = Vec<Arc<s3m_node::service_lock::ServiceLock<NodeService>>>;

/// Reconstruit les k blocs de données d'un stripe depuis la parité seule.
fn rebuild(stripe: &StripeDesc, partners: &Partners, coef: usize) -> Vec<Vec<u8>> {
    let k = stripe.k as usize;
    let mut shards: Vec<Option<Vec<u8>>> = vec![None; k + k * coef];
    for b in &stripe.blocks {
        let i = b.index as usize;
        if b.is_padding {
            shards[i] = Some(padding_block());
        } else if i >= k {
            shards[i] = partners
                .iter()
                .find_map(|p| p.lock().unwrap().store.get(Space::Fragment, &b.hash))
                .map(|(_, d)| d);
        }
    }
    reconstruct_data(shards, k, coef).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn node_disperses_publishes_and_data_survives_total_node_loss() {
    let cfg = EngineConfig {
        k: 2,
        coef: 2,
        idle_timeout_s: 100,
        grace_s: 0,
        min_confirmations: 0,
        publish_interval_s: 0,
    };
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();

    // Quatre partenaires qui acceptent les fragments du Nœud.
    let mut partners: Partners = Vec::new();
    let mut servers = Vec::new();
    let mut addrs = HashMap::new();
    let mut service = NodeService::new(NODE);
    for i in 0..4u8 {
        let seed = [0x60 + i; 32];
        let mut ps = NodeService::new(seed);
        ps.partners.insert(
            pk(&NODE),
            PartnerState {
                ledger: s3m_node::tombstones::PartnerLedger {
                    hosted_for_partner: 1_000,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let ps = Arc::new(s3m_node::service_lock::ServiceLock::new(ps));
        let s = BlockServer::start(seed, listen.clone(), ps.clone(), clock.clone())
            .await
            .unwrap();
        addrs.insert(pk(&seed), s.listen_addr().await.unwrap().to_string());
        service.partners.insert(pk(&seed), PartnerState::default());
        partners.push(ps);
        servers.push(s);
    }
    service.users.insert(
        pk(&USER),
        UserAccount {
            salt: attach::attachment(&USER, &NODE, &SALT),
            quota_bytes: 1 << 30,
            used_bytes: 0,
            root: [0; 32],
        },
    );
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(service));
    let originals: Vec<Vec<u8>> = (1..=4).map(block).collect();
    let put = |b: &Vec<u8>| {
        let mut s = service.lock().unwrap();
        let h = hash_sha256(b);
        s.store.put(Space::UserBlock, &pk(&USER), &h, b).unwrap();
        s.dispersal_queue.push((pk(&USER), h));
    };
    for b in &originals[..3] {
        put(b);
    }

    let dht = DhtNode::start(DhtConfig {
        node_seed: NODE,
        listen: listen.clone(),
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: clock.clone(),
    })
    .await
    .unwrap();
    let fabric = NetFabric {
        server: Arc::new(
            BlockServer::start(NODE, listen, service.clone(), clock.clone())
                .await
                .unwrap(),
        ),
        dht: Arc::new(dht),
        service: service.clone(),
        addrs: Arc::new(Mutex::new(addrs)),
        excluded: Default::default(),
    };
    let mut state = DispersalState::default();

    // 3 blocs : un stripe complet, le troisième attend.
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_000).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 1), "{r:?}");
    let u = &state.users[&hex::encode(pk(&USER))];
    assert_eq!((u.stripes.len(), u.pending.len()), (1, 1));
    assert_eq!(u.stripes[0].parity.len(), 4, "coef×k fragments placés");
    // Le Nœud compte les fragments hébergés chez chaque partenaire.
    let hosted: u64 = service
        .lock()
        .unwrap()
        .partners
        .values()
        .map(|p| p.ledger.hosted_for_partner)
        .sum();
    assert_eq!(hosted, 8, "4 de données + 4 de la racine");

    // Délai d'inactivité dépassé : padding.
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_200).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 1), "{r:?}");
    assert!(r.purged > 0, "ancienne racine purgée : {r:?}");
    let u = &state.users[&hex::encode(pk(&USER))];
    assert!(u.stripes[1].padding.contains(&true));

    // Un vrai bloc arrive : le stripe partiel est recréé sans padding.
    put(&originals[3]);
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_300).await;
    assert_eq!(r.errors, Vec::<String>::new());
    let u = &state.users[&hex::encode(pk(&USER))];
    assert_eq!(u.stripes.len(), 2);
    assert!(u.stripes.iter().all(|s| !s.padding.contains(&true)));
    assert!(u.pending.is_empty() && !u.dirty);

    // Rien à faire : pas de nouvelle publication.
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_301).await;
    assert_eq!((r.stripes_dispersed, r.published), (0, 0));

    // Perte totale du Nœud : DHT + parité des partenaires suffisent.
    let k_attach = derive_k_attach_as_node(&NODE, &pk(&USER), &attach::attachment(&USER, &NODE, &SALT)).unwrap();
    let env = fabric
        .dht
        .get(dispersal_dht_key(&k_attach).to_vec())
        .await
        .unwrap()
        .expect("entrée DispersalManifest publiée");
    let pointer = open_dispersal_entry(&k_attach, &env).unwrap();
    let root_blocks = rebuild(&pointer.root_stripe, &partners, cfg.coef);
    assert_eq!(hash_sha256(&root_blocks[0]), pointer.root_hash);
    let kdc = derive_k_dispersal_content(&k_attach).unwrap();
    let clear = open_index_node(&kdc, &pointer.salt, &CURRENT_HEADER, &root_blocks[0]).unwrap();
    let manifest = decode_manifest(&clear).unwrap();
    assert_eq!(manifest.user_id, pk(&USER));
    assert!(manifest.root.is_leaf);
    let mut recovered: Vec<Vec<u8>> = manifest
        .root
        .entries
        .iter()
        .flat_map(|s| rebuild(s, &partners, cfg.coef))
        .collect();
    recovered.sort();
    let mut want = originals.clone();
    want.sort();
    assert_eq!(recovered, want);
}

/// Minimum de partenaires par stripe : k + 2 par défaut, abaissable pour des
/// essais locaux, jamais sous 1 ni au-dessus de k + 2.
#[test]
fn minimum_confirmations_can_be_lowered_for_local_tests_only_within_bounds() {
    let c = |n| EngineConfig {
        min_confirmations: n,
        ..Default::default()
    };
    assert_eq!(c(0).min_confirmations(), 6);
    assert_eq!(c(2).min_confirmations(), 2);
    assert_eq!(c(99).min_confirmations(), 6);
    let parsed: EngineConfig = serde_json::from_str(r#"{"idle_timeout_s":1,"grace_s":1}"#).unwrap();
    assert_eq!(
        parsed.min_confirmations(),
        6,
        "anciens fichiers : valeur normale"
    );
}

/// Stripe redispersé à l'identique après des confirmations insuffisantes :
/// ses fragments, replacés chez les mêmes partenaires, ne reçoivent pas
/// d'avis d'effacement (sinon le partenaire passerait pour fraudeur).
#[test]
fn identical_redispersal_is_not_tombstoned() {
    use s3m_node::dispersal_engine::{DispersalState, Retired, StripeRec, UserDispersal};
    let r = |h: &str, p: &str| Retired {
        at: 1,
        hash: h.into(),
        partner: p.into(),
        held: false,
    };
    let mut st = DispersalState::default();
    st.users.insert(
        "u".into(),
        UserDispersal {
            stripes: vec![StripeRec {
                parity: vec![(4, "h1".into(), "p1".into())],
                ..Default::default()
            }],
            retired: vec![r("h1", "p1"), r("h1", "p2"), r("h2", "p1")],
            ..Default::default()
        },
    );
    st.drop_referenced_retired();
    assert_eq!(st.users["u"].retired, vec![r("h1", "p2"), r("h2", "p1")]);
}

/// Retrait de la liste noire (dashboard, `s3m-node blacklist-clear`).
#[test]
fn blacklist_entries_can_be_removed() {
    use s3m_node::dispersal_engine::DispersalState;
    let mut st = DispersalState::default();
    for n in ["aa", "bb"] {
        st.upkeep
            .blacklist
            .insert(n.into(), (1, "pos_invalid_response".into()));
        st.partnering.peers.insert(n.into(), Default::default());
    }
    st.users.insert(
        "u".into(),
        UserDispersal {
            stripes: vec![StripeRec {
                parity: vec![(4, "h1".into(), "aa".into()), (5, "h2".into(), "cc".into())],
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    assert!(st.unblacklist("aa"));
    // Fragments effacés lors de la rupture : oubliés, donc replacés et non
    // challengés.
    assert_eq!(
        st.users["u"].stripes[0].parity,
        vec![(5, "h2".to_string(), "cc".to_string())]
    );
    assert!(!st.unblacklist("aa"), "déjà retiré");
    assert!(
        !st.partnering.peers.contains_key("aa"),
        "proposable à nouveau"
    );
    assert!(st.partnering.peers.contains_key("bb"));
    assert_eq!(st.clear_blacklist(), 1);
    assert!(st.upkeep.blacklist.is_empty());
}

/// Taux de redondance : parité placée rapportée aux k blocs de chaque
/// stripe ; blocs en attente à 0 %.
#[test]
fn redundancy_rate_counts_placed_parity_per_stripe() {
    let stripe = |n: usize| StripeRec {
        id: format!("s{n}"),
        data: vec!["a".into(); 4],
        padding: vec![false; 4],
        parity: (0..n)
            .map(|i| (i as u16, format!("p{i}"), "n".into()))
            .collect(),
        salt: None,
    };
    let mut state = DispersalState::default();
    assert_eq!(redundancy(&state, 4), None);
    state.users.insert(
        "u".into(),
        UserDispersal {
            stripes: vec![stripe(12), stripe(4)],
            ..Default::default()
        },
    );
    assert_eq!(redundancy(&state, 4), Some((200.0, 100.0)));
    state.users.get_mut("u").unwrap().stripes = vec![stripe(12)];
    assert_eq!(redundancy(&state, 4), Some((300.0, 300.0)));
    state.users.get_mut("u").unwrap().pending = vec!["b".into(); 4];
    assert_eq!(redundancy(&state, 4), Some((150.0, 0.0)));
}

/// Regroupement stable des feuilles (`protocols.index-adaptatif#copy-on-write`).
#[test]
fn regroup_keeps_groups_stable_merges_and_appends() {
    let keys = |r: std::ops::Range<u32>| r.map(|i| format!("s{i}")).collect::<Vec<_>>();
    let mut groups = Vec::new();
    let mut uid = 0;
    regroup(&mut groups, &keys(0..25), 10, &mut uid);
    let sizes = |g: &Vec<TreeNode>| g.iter().map(|n| n.members.len()).collect::<Vec<_>>();
    assert_eq!(sizes(&groups), vec![10, 10, 5]);
    // Empreintes posées : comme après une émission.
    for g in groups.iter_mut() {
        g.digest = "d".into();
    }
    // Ajout : seul le dernier groupe change, puis un nouveau groupe.
    regroup(&mut groups, &keys(0..32), 10, &mut uid);
    assert_eq!(sizes(&groups), vec![10, 10, 10, 2]);
    assert_eq!((groups[0].digest.as_str(), groups[1].digest.as_str()), ("d", "d"));
    assert!(groups[2].digest.is_empty() && groups[3].uid == 4);
    for g in groups.iter_mut() {
        g.digest = "d".into();
    }
    // Retrait au milieu : le groupe touché seulement, pas de décalage.
    let mut k = keys(0..32);
    k.retain(|x| x != "s12");
    regroup(&mut groups, &k, 10, &mut uid);
    assert_eq!(sizes(&groups), vec![10, 9, 10, 2]);
    assert_eq!(groups[0].digest, "d");
    assert!(groups[1].digest.is_empty());
    assert_eq!(groups[2].digest, "d");
    // Deux voisins qui tiennent dans fanout / 2 : fusionnés ; vides retirés.
    let k: Vec<String> = ["s0", "s1", "s20", "s21", "s30"].iter().map(|s| s.to_string()).collect();
    regroup(&mut groups, &k, 10, &mut uid);
    assert_eq!(sizes(&groups), vec![5]);
}

/// Réémission partielle de l'arbre, publications regroupées et « pas
/// encore dispersé » jusqu'à la publication.
#[tokio::test(flavor = "multi_thread")]
async fn only_touched_index_nodes_are_reemitted_and_publication_is_batched() {
    let mut cfg = EngineConfig {
        k: 2,
        coef: 2,
        idle_timeout_s: 100,
        grace_s: 0,
        min_confirmations: 0,
        publish_interval_s: 0,
    };
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let mut partners: Partners = Vec::new();
    let mut servers = Vec::new();
    let mut addrs = HashMap::new();
    let mut service = NodeService::new(NODE);
    service.partner_policy.trust_initial_blocks = 10_000;
    for i in 0..4u8 {
        let seed = [0x60 + i; 32];
        let mut ps = NodeService::new(seed);
        ps.partner_policy.trust_initial_blocks = 10_000;
        ps.partners.insert(pk(&NODE), PartnerState::default());
        let ps = Arc::new(s3m_node::service_lock::ServiceLock::new(ps));
        let s = BlockServer::start(seed, listen.clone(), ps.clone(), clock.clone()).await.unwrap();
        addrs.insert(pk(&seed), s.listen_addr().await.unwrap().to_string());
        service.partners.insert(pk(&seed), PartnerState::default());
        partners.push(ps);
        servers.push(s);
    }
    service.users.insert(
        pk(&USER),
        UserAccount { salt: attach::attachment(&USER, &NODE, &SALT), quota_bytes: 1 << 34, used_bytes: 0, root: [0; 32] },
    );
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(service));
    let mut n = 0u32;
    let mut put = |count: u32| {
        let mut s = service.lock().unwrap();
        let mut last = [0u8; 32];
        for _ in 0..count {
            n += 1;
            let mut b = vec![0u8; 65_536];
            b[..4].copy_from_slice(&n.to_le_bytes());
            let h = hash_sha256(&b);
            s.store.put(Space::UserBlock, &pk(&USER), &h, &b).unwrap();
            s.dispersal_queue.push((pk(&USER), h));
            last = h;
        }
        last
    };
    let dht = DhtNode::start(DhtConfig {
        node_seed: NODE,
        listen: listen.clone(),
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: clock.clone(),
    })
    .await
    .unwrap();
    let fabric = NetFabric {
        server: Arc::new(BlockServer::start(NODE, listen, service.clone(), clock).await.unwrap()),
        dht: Arc::new(dht),
        service: service.clone(),
        addrs: Arc::new(Mutex::new(addrs)),
        excluded: Default::default(),
    };
    let mut state = DispersalState::default();
    let me = hex::encode(pk(&USER));

    // 65 stripes : deux feuilles (60 + 5) sous la racine.
    put(130);
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_000).await;
    assert_eq!((r.stripes_dispersed, r.published), (65, 1), "{r:?}");
    let u = &state.users[&me];
    assert_eq!(u.tree.levels.len(), 1);
    assert_eq!(u.tree.levels[0].iter().map(|g| g.members.len()).collect::<Vec<_>>(), vec![60, 5]);
    assert_eq!(u.index.len(), 3, "deux feuilles + racine");
    let first = u.index[0].id.clone();
    let second = u.index[1].id.clone();
    let root = u.index[2].id.clone();

    // Un stripe de plus : seule la seconde feuille et la racine changent.
    put(2);
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_100).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 1), "{r:?}");
    let u = &state.users[&me];
    assert_eq!(u.index[0].id, first, "feuille intacte reprise telle quelle");
    assert_ne!(u.index[1].id, second);
    assert_ne!(u.index[2].id, root);
    // Ancienne seconde feuille et ancienne racine purgées (grâce nulle) :
    // 2 stripes × 4 fragments.
    assert_eq!(r.purged, 8, "{r:?}");

    // Catalogue publié lisible : deux feuilles, 66 stripes.
    let k_attach = derive_k_attach_as_node(&NODE, &pk(&USER), &attach::attachment(&USER, &NODE, &SALT)).unwrap();
    let env = fabric.dht.get(dispersal_dht_key(&k_attach).to_vec()).await.unwrap().unwrap();
    let pointer = open_dispersal_entry(&k_attach, &env).unwrap();
    let kdc = derive_k_dispersal_content(&k_attach).unwrap();
    let root_blocks = rebuild(&pointer.root_stripe, &partners, cfg.coef);
    let manifest = decode_manifest(&open_index_node(&kdc, &pointer.salt, &CURRENT_HEADER, &root_blocks[0]).unwrap()).unwrap();
    assert!(!manifest.root.is_leaf);
    let mut total = 0;
    for child in &manifest.root.entries {
        let blocks = rebuild(child, &partners, cfg.coef);
        let clear = open_index_node(&kdc, &child.encryption_salt.unwrap(), &CURRENT_HEADER, &blocks[0]).unwrap();
        let node = decode_index_node(&clear).unwrap();
        assert!(node.is_leaf);
        for s in &node.entries {
            for b in s.blocks.iter().filter(|b| b.partner_id != 0) {
                assert!(manifest.partners.iter().any(|p| p.partner_id == b.partner_id), "partner_id dans la table");
            }
        }
        total += node.entries.len();
    }
    assert_eq!(total, 66);

    // Publications regroupées : le stripe suivant attend 600 s ; ses blocs
    // restent « pas encore dispersés » jusque-là.
    cfg.publish_interval_s = 600;
    let h = put(2);
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_200).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 0), "{r:?}");
    assert!(service.lock().unwrap().undispersed[&pk(&USER)].contains(&h));
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_100 + 600).await;
    assert_eq!(r.published, 1, "{r:?}");
    assert!(!service.lock().unwrap().undispersed.get(&pk(&USER)).is_some_and(|s| s.contains(&h)));
    assert!(state.users[&me].unpublished.is_empty());

    // Restauration sur un Nœud neuf : l'arbre reprend les groupes publiés,
    // avec les mêmes empreintes (rien à réémettre à la publication
    // suivante) et les mêmes numéros de partenaires.
    let fresh = s3m_node::service_lock::ServiceLock::new(NodeService::new(NODE));
    fresh.lock().unwrap().users.insert(
        pk(&USER),
        UserAccount { salt: attach::attachment(&USER, &NODE, &SALT), quota_bytes: 1 << 34, used_bytes: 0, root: [0; 32] },
    );
    let addrs = Mutex::new(fabric.addrs.lock().unwrap().clone());
    let net = s3m_node::recovery::Net { server: &fabric.server, dht: &fabric.dht, cfg: &cfg, addrs: &addrs };
    let mut restored = DispersalState::default();
    s3m_node::recovery::restore_user(&fresh, &mut restored, &net, pk(&USER), &attach::attachment(&USER, &NODE, &SALT), 2_000).await.unwrap();
    let (a, b) = (&state.users[&me].tree, &restored.users[&me].tree);
    let shape = |t: &IndexTree| t.levels.iter().map(|l| l.iter().map(|g| (g.members.clone(), g.digest.clone(), g.stripe.clone())).collect::<Vec<_>>()).collect::<Vec<_>>();
    let ids = |t: &IndexTree| t.levels.iter().flatten().map(|g| g.uid.to_string()).collect::<Vec<_>>();
    assert_eq!(ids(b).len(), ids(a).len());
    assert_eq!(shape(a), shape(b));
    assert_eq!(a.partner_ids, b.partner_ids);

    // Reprise de l'état perdu, blocs intacts : un stripe dispersé mais pas
    // encore publié, puis perte de l'état de dispersion.
    let unpublished = put(2);
    let r = run_cycle(&service, &mut state, &fabric, &cfg, 1_800).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 0), "{r:?}");
    let mut lost = DispersalState::default();
    reconcile(&service, &mut lost, 1_900);
    assert_eq!(lost.users[&me].pending.len(), 2 * 68, "tous les blocs en attente");
    let blocks_before = service.lock().unwrap().store.hashes(Space::UserBlock, &pk(&USER)).len();
    let n = s3m_node::recovery::resume_user(&service, &mut lost, &net, pk(&USER), &attach::attachment(&USER, &NODE, &SALT), 1_900)
        .await
        .unwrap();
    assert_eq!(n, Some(67), "stripes du catalogue publié");
    let l = &lost.users[&me];
    let published: std::collections::HashSet<&String> = state.users[&me].stripes[..67].iter().map(|s| &s.id).collect();
    assert!(l.stripes.iter().all(|s| published.contains(&s.id)));
    for (x, y) in l.stripes.iter().zip(&state.users[&me].stripes) {
        assert_eq!((&x.data, &x.padding, &x.parity), (&y.data, &y.padding, &y.parity));
    }
    // Seuls les blocs hors catalogue restent à disperser.
    assert_eq!(l.pending.len(), 2);
    assert!(l.pending.contains(&hex::encode(unpublished)));
    assert_eq!(shape(&l.tree), shape(&state.users[&me].tree));
    assert_eq!(service.lock().unwrap().store.hashes(Space::UserBlock, &pk(&USER)).len(), blocks_before, "rien de relu");
    // Pas de catalogue publié : rien à reprendre.
    let other = [0x41; 32];
    service.lock().unwrap().users.insert(pk(&other), UserAccount { salt: attach::attachment(&USER, &NODE, &SALT), quota_bytes: 1 << 20, used_bytes: 0, root: [0; 32] });
    let none = s3m_node::recovery::resume_user(&service, &mut lost, &net, pk(&other), &attach::attachment(&other, &NODE, &SALT), 1_900).await.unwrap();
    assert_eq!(none, None);
    drop(servers);
}
