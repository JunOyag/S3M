//! `protocols.echange-blocs` (partie node) : service et transport.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::sync::Arc;

use s3m_core::k_attach::ATTACHMENT_LEN;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::exchange::*;
use s3m_node::pos::challenge_response;
use s3m_node::tombstones::TombstoneNotice;
use s3m_protocol::exchange::*;

const NODE: [u8; 32] = [0x10; 32];
const PARTNER: [u8; 32] = [0x20; 32];
const NEW_NODE: [u8; 32] = [0x30; 32];
const USER: [u8; 32] = [0x40; 32];
const DEVICE: [u8; 32] = [0x50; 32];
const SALT: [u8; 16] = [7; 16];
const NOW: u64 = 1_000_000;

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

fn account(node: &[u8; 32], quota_bytes: u64) -> UserAccount {
    UserAccount {
        salt: attach::attachment(&USER, node, &SALT),
        quota_bytes,
        used_bytes: 0,
        root: [0; 32],
    }
}

fn service_with_user(seed: [u8; 32], quota: u64) -> NodeService {
    let mut s = NodeService::new(seed);
    s.users.insert(pk(&USER), account(&seed, quota));
    s
}

/// Requête du Connecteur vers le Nœud `node`, sur la connexion `from` → `local`.
fn user_req(node: &[u8; 32], body: Body, from: &[u8], local: &[u8]) -> Request {
    let k = attach::k_attach(&USER, node, &SALT);
    Request {
        credential: Some(Credential::User {
            user_id: pk(&USER).to_vec(),
            proof: connector_proof(&k, from, local).to_vec(),
        }),
        body,
    }
}

fn plain(body: Body) -> Request {
    Request {
        credential: None,
        body,
    }
}

fn rescue(grant: &SignedGrant, from: &[u8], hash: &Id) -> Request {
    Request {
        credential: Some(Credential::Rescue {
            grant: grant.clone(),
            proof: rescue_session_proof(&DEVICE, from, b"p"),
        }),
        body: Body::FetchFragment {
            hash: hash.to_vec(),
        },
    }
}

#[test]
fn attached_connector_reads_writes_and_commits_with_conflict_detection() {
    let mut s = service_with_user(NODE, 100);
    let call = |s: &mut NodeService, body: Body| {
        s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW)
    };
    let h = hash_sha256(&[1; 60]);
    assert_eq!(
        call(&mut s, Body::PutBlock { data: vec![1; 60] }),
        Response::Stored(h.to_vec())
    );
    assert_eq!(
        call(&mut s, Body::GetBlock { hash: h.to_vec() }),
        Response::BlockData(vec![1; 60])
    );
    // Toute requête de son Connecteur compte comme activité
    // (`protocols.partenariat-automatique#inactivite`).
    assert_eq!(s.last_active.values().copied().collect::<Vec<_>>(), vec![NOW]);
    assert_eq!(
        call(&mut s, Body::PutBlock { data: vec![2; 60] }),
        Response::Failure(Refusal::QuotaExceeded)
    );
    let commit = |base: u8, new: u8, seal: Vec<u8>| Body::CommitRoot {
        base_root: vec![base; 32],
        new_root: vec![new; 32],
        root_seal: seal,
    };
    let state = |committed: bool, root: u8, seal: Vec<u8>| Response::RootState {
        committed,
        current_root: vec![root; 32],
        quota_bytes: 100,
        used_bytes: 60,
        current_root_seal: seal,
        alert: None,
        approved_root: vec![],
        held_approved: false,
    };
    // Aucune racine connue (Utilisateur repris) : une base ancienne est
    // acceptée telle quelle, une seule fois ; le descripteur est gardé.
    assert_eq!(call(&mut s, commit(9, 5, vec![1; 47])), state(true, 5, vec![1; 47]));
    assert_eq!(call(&mut s, commit(0, 6, vec![2; 47])), state(false, 5, vec![1; 47]));
    // Lecture neutre sans descripteur : gardé ; racine changée sans
    // descripteur (ancien Connecteur) : effacé.
    assert_eq!(call(&mut s, commit(5, 5, vec![])), state(true, 5, vec![1; 47]));
    assert_eq!(call(&mut s, commit(5, 7, vec![])), state(true, 7, vec![]));
    // Historique (`protocols.historique-versions`) : la version remplacée,
    // son descripteur et ses dates ; purge à la demande.
    assert_eq!(
        call(&mut s, Body::ListRoots),
        Response::RootList {
            versions: vec![s3m_protocol::exchange::RootVersion {
                root: vec![5; 32],
                root_seal: vec![1; 47],
                valid_from: NOW,
                replaced_at: NOW,
                committed_by: b"c".to_vec(),
            }],
            retention_s: 30 * 86_400,
        }
    );
    // Sans 2FA : purge différée de 72 h (`securite.incidents-compromissions#2fa`).
    assert!(matches!(call(&mut s, Body::PurgeRoots { before: 0, code: String::new(), assertion: None }), Response::Deferred { .. }));
    s.run_due_ops(NOW + s3m_node::user2fa::DEFER_S);
    assert_eq!(
        call(&mut s, Body::ListRoots),
        Response::RootList { versions: vec![], retention_s: 30 * 86_400 }
    );
    // Preuve reprise sur une autre connexion, ou absence d'identifiant.
    let stolen = user_req(&NODE, Body::GetBlock { hash: h.to_vec() }, b"c", b"n");
    assert_eq!(
        s.handle(b"thief", None, b"n", stolen, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    assert_eq!(
        s.handle(
            b"c",
            None,
            b"n",
            plain(Body::GetBlock { hash: h.to_vec() }),
            NOW
        ),
        Response::Failure(Refusal::Unauthorized)
    );
}

/// CommitRoot durable (`protocols.echange-blocs#commitroot-durable`) : une
/// validation confirmée survit à un arrêt brutal avant la sauvegarde de
/// l'état, rejouée depuis le journal au démarrage ; sans journal
/// inscriptible, rien n'est confirmé.
#[test]
fn confirmed_commit_survives_a_crash_through_the_commit_log() {
    use s3m_node::root_log::RootLog;
    let dir = std::env::temp_dir().join(format!("s3m-rootlog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = RootLog::new(&dir);
    let call = |s: &mut NodeService, body: Body| {
        s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW)
    };
    let commit = |base: u8, new: u8, seal: Vec<u8>| Body::CommitRoot {
        base_root: vec![base; 32],
        new_root: vec![new; 32],
        root_seal: seal,
    };
    let ok = |r: Response| matches!(r, Response::RootState { committed: true, .. });
    let mut s = service_with_user(NODE, 100);
    s.root_log = Some(log.clone());
    assert!(ok(call(&mut s, commit(0, 5, vec![1; 47]))));
    assert!(ok(call(&mut s, commit(5, 6, vec![]))));
    assert!(ok(call(&mut s, commit(6, 6, vec![]))), "lecture neutre, non journalisée");
    // Arrêt brutal : l'état sur disque est celui d'avant (aucune racine).
    let restart = |root: u8| {
        let mut b = service_with_user(NODE, 100);
        b.users.get_mut(&pk(&USER)).unwrap().root = [root; 32];
        b.root_log = Some(log.clone());
        b
    };
    let mut back = restart(0);
    assert_eq!(back.replay_root_log(), 2);
    assert_eq!(back.users[&pk(&USER)].root, [6; 32]);
    assert_eq!(back.root_history[&pk(&USER)].len(), 1, "version 5 remplacée");
    assert_eq!(back.replay_root_log(), 0, "rejeu sans effet une seconde fois");
    // Sauvegarde : journal mis de côté pendant la capture, puis effacé ;
    // une validation arrivée après la capture reste rejouable.
    log.seal().unwrap();
    assert!(ok(call(&mut s, commit(6, 7, vec![]))));
    log.forget_sealed();
    let mut again = restart(6);
    assert_eq!(again.replay_root_log(), 1);
    assert_eq!(again.users[&pk(&USER)].root, [7; 32]);
    // Journal impossible à écrire : refus, racine inchangée.
    s.root_log = Some(RootLog::new(&dir.join("absent").join("x")));
    assert_eq!(call(&mut s, commit(7, 8, vec![])), Response::Failure(Refusal::Maintenance));
    assert_eq!(s.users[&pk(&USER)].root, [7; 32]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn partner_gets_signed_receipt_challenge_and_tombstone_within_barter_balance() {
    let mut p = NodeService::new(PARTNER);
    p.partners.insert(
        pk(&NODE),
        PartnerState {
            quota: 1,
            ..Default::default()
        },
    );
    let me = Some(pk(&NODE));
    let h = hash_sha256(&[9; 40]);
    let r = p.handle(
        b"n",
        me,
        b"p",
        plain(Body::StoreFragment { data: vec![9; 40] }),
        NOW,
    );
    let Response::FragmentReceipt { hash, signature } = r else {
        panic!("{r:?}")
    };
    assert_eq!(hash, h.to_vec());
    assert_eq!(verify_receipt(&pk(&PARTNER), &h, &pk(&NODE), &signature), Some(s3m_protocol::dht::signer_id(&PARTNER)));
    assert_eq!(
        p.handle(
            b"n",
            me,
            b"p",
            plain(Body::StoreFragment { data: vec![8; 40] }),
            NOW
        ),
        Response::Failure(Refusal::QuotaExceeded),
        "quota atteint"
    );
    let challenge = plain(Body::Challenge {
        hash: h.to_vec(),
        nonce: vec![3; 32],
    });
    assert_eq!(
        p.handle(b"n", me, b"p", challenge, NOW),
        Response::ChallengeResponse(challenge_response(&[9; 40], &[3; 32]).to_vec())
    );
    let stranger = plain(Body::FetchFragment { hash: h.to_vec() });
    assert_eq!(
        p.handle(b"x", Some(pk(&NEW_NODE)), b"p", stranger, NOW),
        Response::Failure(Refusal::Unauthorized),
        "Nœud inconnu"
    );
    let t = TombstoneNotice::sign(&NODE, 5, vec![h]);
    let tomb = || {
        plain(Body::Tombstone {
            timestamp: 5,
            hashes: h.to_vec(),
            signature: t.signature.to_vec(),
        })
    };
    assert_eq!(
        p.handle(b"n", me, b"p", tomb(), NOW),
        Response::Ack { freed: 1 }
    );
    assert_eq!(
        p.handle(b"n", me, b"p", tomb(), NOW),
        Response::Failure(Refusal::Replayed)
    );
}

/// Échange sur l'offre (`node.PartnerAccount#equilibre`) : jusqu'à Q
/// fragments quoi que le Nœud héberge en retour ; doublon non recompté ;
/// quota non négocié = confiance initiale.
#[test]
fn offer_quota_bounds_deposits_whatever_is_hosted_in_return() {
    let mut p = NodeService::new(PARTNER);
    p.partners.insert(
        pk(&NODE),
        PartnerState {
            quota: 2,
            ..Default::default()
        },
    );
    let me = Some(pk(&NODE));
    let store = |p: &mut NodeService, b: u8| {
        p.handle(
            b"n",
            me,
            b"p",
            plain(Body::StoreFragment { data: vec![b; 40] }),
            NOW,
        )
    };
    assert!(matches!(store(&mut p, 1), Response::FragmentReceipt { .. }));
    assert!(
        matches!(store(&mut p, 1), Response::FragmentReceipt { .. }),
        "doublon"
    );
    assert!(matches!(store(&mut p, 2), Response::FragmentReceipt { .. }));
    assert_eq!(store(&mut p, 3), Response::Failure(Refusal::QuotaExceeded));
    assert_eq!(p.partners[&pk(&NODE)].ledger.hosted_by_partner, 2);
    // Quota pas encore négocié : confiance initiale.
    p.partner_policy.trust_initial_blocks = 3;
    p.partners.get_mut(&pk(&NODE)).unwrap().quota = 0;
    assert!(matches!(store(&mut p, 3), Response::FragmentReceipt { .. }));
    assert_eq!(store(&mut p, 4), Response::Failure(Refusal::QuotaExceeded));
}

/// Négociation (`node.PartnerAccount#quota`) : le plus petit des deux,
/// jamais sous ce que le Nœud stocke déjà chez le demandeur.
#[test]
fn quota_negotiation_takes_the_smaller_promise_never_below_own_usage() {
    let mut p = NodeService::new(PARTNER);
    p.partner_policy.offer_bytes = 32 * 1_000 * 65_536; // q = 1 000
    p.partner_policy.trust_initial_blocks = 400;
    p.partners.insert(pk(&NODE), PartnerState::default());
    let propose = |p: &mut NodeService, allowance: u64| {
        p.handle(
            b"n",
            Some(pk(&NODE)),
            b"p",
            plain(Body::ProposePartnership {
                allowance_blocks: allowance,
                node_entry: vec![],
            }),
            NOW,
        )
    };
    let granted = |r: Response| match r {
        Response::PartnershipAnswer { granted_blocks } => granted_blocks,
        r => panic!("{r:?}"),
    };
    assert_eq!(granted(propose(&mut p, 5_000)), 400, "confiance");
    assert_eq!(granted(propose(&mut p, 100)), 100, "offre du demandeur");
    assert_eq!(p.partners[&pk(&NODE)].quota, 100);
    p.partners
        .get_mut(&pk(&NODE))
        .unwrap()
        .ledger
        .hosted_for_partner = 250;
    assert_eq!(granted(propose(&mut p, 100)), 250, "pas sous l'usage");
    p.partners.get_mut(&pk(&NODE)).unwrap().trust = 4_000;
    assert_eq!(granted(propose(&mut p, 5_000)), 1_000, "offre / partenaires");
}

/// Manquements et confiance (`node.PartnerAccount#confiance`).
#[test]
fn failures_suspend_and_reset_trust_which_doubles_after_a_clean_period() {
    let mut p = NodeService::new(PARTNER);
    p.partner_policy.filler = false;
    p.partner_policy.trust_initial_blocks = 100;
    p.partner_policy.trust_period_s = 1_000;
    let n = pk(&NODE);
    p.partners.insert(n, PartnerState::default());
    p.ramp_trust(NOW);
    // Période propre avec contrôle réussi : doublement.
    p.partners.get_mut(&n).unwrap().proved_at = NOW + 10;
    p.ramp_trust(NOW + 1_000);
    assert_eq!(p.partner_policy.trust_of(&p.partners[&n]), 200);
    // Sans contrôle réussi : inchangée.
    p.ramp_trust(NOW + 2_000);
    assert_eq!(p.partner_policy.trust_of(&p.partners[&n]), 200);
    // Manquement : confiance initiale, placements suspendus.
    assert_eq!(p.record_failure(&n, NOW + 2_100), 1);
    assert_eq!(p.partner_policy.trust_of(&p.partners[&n]), 100);
    assert!(p.suspended(NOW + 2_500).contains(&n));
    assert!(!p.suspended(NOW + 3_100).contains(&n));
    assert_eq!(p.record_failure(&n, NOW + 2_200), 2);
    assert_eq!(p.record_failure(&n, NOW + 2_300), MAX_FAILURES);
    // Période suivante : manquements remis à zéro, pas de doublement.
    p.partners.get_mut(&n).unwrap().proved_at = NOW + 2_900;
    p.ramp_trust(NOW + 3_100);
    assert_eq!(p.partners[&n].failures, 0);
    assert_eq!(p.partner_policy.trust_of(&p.partners[&n]), 100);
}

#[test]
fn subnets_are_slash_24_and_slash_48() {
    assert_eq!(subnet("192.168.13.235").as_deref(), Some("192.168.13"));
    assert_eq!(subnet("2001:db8:1:2::5").as_deref(), Some("2001:db8:1"));
    assert_eq!(subnet("pas une ip"), None);
}

/// Un partenaire à deux familles compte dans ses deux sous-réseaux
/// (`protocols.partenariat-automatique`) ; relais non comptés.
#[test]
fn a_dual_stack_node_counts_in_both_its_subnets() {
    let a = [
        "/ip4/203.0.113.5/tcp/4001",
        "/ip4/203.0.113.5/udp/4001/quic-v1",
        "/ip6/2001:db8:1:2::5/tcp/4001",
        "/ip4/198.51.100.1/tcp/4001/p2p/12D3KooWHHzSeKaY8xuZVzkLbKFfvNgPPeKhFBGrMbNzbm5akpqu/p2p-circuit",
    ]
    .map(String::from);
    assert_eq!(subnets_of(&a), ["203.0.113", "2001:db8:1"]);
}

/// Catalogue de dispersion (`network.traversee-nat#ipv6`) : une adresse,
/// l'IPv4 si elle existe, sinon l'IPv6 ; jamais un relais.
#[test]
fn the_dispersal_catalog_takes_the_ipv4_address_or_else_the_ipv6_one() {
    use s3m_node::partnering::catalog_addr;
    let v6 = "/ip6/2001:db8::5/tcp/4006".to_string();
    let v4 = "/ip4/203.0.113.5/tcp/4004".to_string();
    let quic = "/ip4/203.0.113.5/udp/4004/quic-v1".to_string();
    let relay = "/ip4/198.51.100.1/tcp/1/p2p/12D3KooWHHzSeKaY8xuZVzkLbKFfvNgPPeKhFBGrMbNzbm5akpqu/p2p-circuit".to_string();
    assert_eq!(catalog_addr(&[v6.clone(), quic.clone(), v4]), Some(("203.0.113.5".into(), 4004)));
    assert_eq!(catalog_addr(&[quic, relay.clone(), v6]), Some(("2001:db8::5".into(), 4006)));
    assert_eq!(catalog_addr(&[relay]), None);
}

fn partner_hosting_node_fragment() -> (NodeService, Id) {
    let mut p = NodeService::new(PARTNER);
    p.partners.insert(
        pk(&NODE),
        PartnerState {
            last_seen: NOW,
            ..Default::default()
        },
    );
    let store = plain(Body::StoreFragment { data: vec![4; 32] });
    p.handle(b"n", Some(pk(&NODE)), b"p", store, NOW);
    (p, hash_sha256(&[4; 32]))
}

fn renew(service: &mut NodeService, seed: &[u8; 32], local: &[u8]) -> SignedGrant {
    let body = Body::RenewGrant {
        grant_pub: s3m_protocol::dht::signer_id(&DEVICE).to_vec(),
    };
    match service.handle(b"c", None, local, user_req(seed, body, b"c", local), NOW) {
        Response::GrantIssued(g) => g,
        r => panic!("{r:?}"),
    }
}

#[test]
fn rescue_read_requires_a_grant_from_the_owner_and_is_rate_limited() {
    let (mut p, h) = partner_hosting_node_fragment();
    let g = renew(&mut service_with_user(NODE, 0), &NODE, b"n");
    assert_eq!(
        p.handle(b"c", None, b"p", rescue(&g, b"c", &h), NOW),
        Response::BlockData(vec![4; 32])
    );
    let anonymous = plain(Body::FetchFragment { hash: h.to_vec() });
    assert_eq!(
        p.handle(b"c", None, b"p", anonymous, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let limited = (0..300)
        .map(|_| p.handle(b"c", None, b"p", rescue(&g, b"c", &h), NOW))
        .filter(|r| *r == Response::Failure(Refusal::RateLimited))
        .count();
    assert!(limited > 0);
    // Autorisation d'un autre Nœud : ne couvre pas ce propriétaire.
    let other = issue_grant(&NEW_NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    assert_eq!(
        p.handle(b"c", None, b"p", rescue(&other, b"c", &h), NOW + 10),
        Response::Failure(Refusal::Unauthorized)
    );
}

/// Audit du Connecteur (`securite.audit-dispersion`) : `Challenge` sous
/// autorisation de secours, mêmes contrôles que `FetchFragment`.
#[test]
fn connector_audit_challenges_a_partner_under_its_rescue_grant() {
    let (mut p, h) = partner_hosting_node_fragment();
    let g = renew(&mut service_with_user(NODE, 0), &NODE, b"n");
    let challenge = |g: &SignedGrant, hash: &Id, nonce: [u8; 32]| Request {
        credential: Some(Credential::Rescue {
            grant: g.clone(),
            proof: rescue_session_proof(&DEVICE, b"c", b"p"),
        }),
        body: Body::Challenge { hash: hash.to_vec(), nonce: nonce.to_vec() },
    };
    assert_eq!(
        p.handle(b"c", None, b"p", challenge(&g, &h, [9; 32]), NOW),
        Response::ChallengeResponse(challenge_response(&[4; 32], &[9; 32]).to_vec())
    );
    // Fragment inconnu : absent.
    assert_eq!(
        p.handle(b"c", None, b"p", challenge(&g, &[1; 32], [9; 32]), NOW),
        Response::Failure(Refusal::NotFound)
    );
    // Sans autorisation, ou autorisation d'un autre Nœud : refusé.
    let anonymous = plain(Body::Challenge { hash: h.to_vec(), nonce: vec![9; 32] });
    assert_eq!(
        p.handle(b"c", None, b"p", anonymous, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let other = issue_grant(&NEW_NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    assert_eq!(
        p.handle(b"c", None, b"p", challenge(&other, &h, [9; 32]), NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    // Preuve de session reprise sur une autre connexion : refusée.
    assert_eq!(
        p.handle(b"x", None, b"p", challenge(&g, &h, [9; 32]), NOW),
        Response::Failure(Refusal::Unauthorized)
    );
}

/// Perte du Nœud et de sa seed : le nouveau Nœud lit par délégation.
#[test]
fn new_node_reads_old_fragments_by_delegation_after_total_loss() {
    let (mut p, h) = partner_hosting_node_fragment();
    let g = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let d = delegate(&DEVICE, g, &pk(&NEW_NODE), NOW + 1000);
    let mut newn = service_with_user(NEW_NODE, 0);
    let handover = user_req(&NEW_NODE, Body::Delegate(d), b"c", b"nn");
    assert_eq!(
        newn.handle(b"c", None, b"nn", handover, NOW),
        Response::Ack { freed: 0 }
    );
    let fetch = Request {
        credential: Some(Credential::Delegated(newn.delegations[0].clone())),
        body: Body::FetchFragment { hash: h.to_vec() },
    };
    assert_eq!(
        p.handle(b"nn", Some(pk(&NEW_NODE)), b"p", fetch.clone(), NOW),
        Response::BlockData(vec![4; 32])
    );
    assert_eq!(
        p.handle(b"zz", Some(pk(&USER)), b"p", fetch, NOW),
        Response::Failure(Refusal::Unauthorized),
        "seul le Nœud délégué"
    );
}

/// Migration après fuite : pointeur ⇒ anciennes autorisations révoquées,
/// celles du nouveau Nœud couvrent les deux identités.
#[test]
fn migration_pointer_switches_rescue_access_to_the_new_node() {
    let (mut p, h) = partner_hosting_node_fragment();
    let old = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let mut newn = service_with_user(NEW_NODE, 0);
    newn.previous_node_ids = vec![pk(&NODE)];
    let new = renew(&mut newn, &NEW_NODE, b"nn");
    assert_eq!(
        p.handle(b"c", None, b"p", rescue(&new, b"c", &h), NOW),
        Response::Failure(Refusal::Unauthorized),
        "sans pointeur dans la DHT"
    );
    p.successors.insert(pk(&NODE), pk(&NEW_NODE));
    assert_eq!(
        p.handle(b"c", None, b"p", rescue(&old, b"c", &h), NOW),
        Response::Failure(Refusal::Unauthorized),
        "ancienne clé révoquée"
    );
    assert_eq!(
        p.handle(b"c", None, b"p", rescue(&new, b"c", &h), NOW),
        Response::BlockData(vec![4; 32])
    );
}

#[test]
fn fragments_of_a_silent_node_are_kept_six_months() {
    let (mut p, _) = partner_hosting_node_fragment();
    assert_eq!(p.purge_silent_partners(NOW + 15_552_000 - 1), 0);
    assert_eq!(p.purge_silent_partners(NOW + 15_552_000), 1);
}

#[test]
fn node_id_is_recovered_from_the_noise_peer_id() {
    let kp = libp2p::identity::Keypair::ed25519_from_bytes(NODE).unwrap();
    assert_eq!(node_id_of(&kp.public().to_peer_id()), Some(pk(&NODE)));
}

/// Bout en bout sur TCP local : dépôt, challenge, récupération, trame trop grosse.
#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_exchange_fragments_over_libp2p() {
    let mut ps = NodeService::new(PARTNER);
    ps.partners.insert(
        pk(&NODE),
        PartnerState {
            ledger: s3m_node::tombstones::PartnerLedger {
                hosted_for_partner: 5,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let partner = BlockServer::start(
        PARTNER,
        listen.clone(),
        Arc::new(s3m_node::service_lock::ServiceLock::new(ps)),
        clock.clone(),
    )
    .await
    .unwrap();
    let node = BlockServer::start(
        NODE,
        listen,
        Arc::new(s3m_node::service_lock::ServiceLock::new(NodeService::new(NODE))),
        clock,
    )
    .await
    .unwrap();
    let addr = partner.listen_addr().await.unwrap();
    let data = vec![6u8; 65_536];
    let h = hash_sha256(&data);
    let send = |body: Body| node.request(addr.clone(), plain(body));
    let r = send(Body::StoreFragment { data: data.clone() })
        .await
        .unwrap();
    let Response::FragmentReceipt { signature, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(verify_receipt(&pk(&PARTNER), &h, &pk(&NODE), &signature), Some(s3m_protocol::dht::signer_id(&PARTNER)));
    let r = send(Body::Challenge {
        hash: h.to_vec(),
        nonce: vec![1; 32],
    })
    .await
    .unwrap();
    assert_eq!(
        r,
        Response::ChallengeResponse(challenge_response(&data, &[1; 32]).to_vec())
    );
    let r = send(Body::FetchFragment { hash: h.to_vec() })
        .await
        .unwrap();
    assert_eq!(r, Response::BlockData(data));
    let r = send(Body::StoreFragment {
        data: vec![0; MAX_MESSAGE_BYTES],
    })
    .await;
    assert!(matches!(r, Err(ExchangeError::Refused(Refusal::TooLarge))));
}

/// Rotation d'identité (`securite.incidents-compromissions#rotation-user`) :
/// compte, blocs et racine passent à la nouvelle identité ; l'ancienne est
/// révoquée et ne peut plus se rattacher.
#[test]
fn rotation_moves_the_account_and_revokes_the_old_identity() {
    let mut s = service_with_user(NODE, 1 << 20);
    let call = |s: &mut NodeService, body: Body| {
        s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW)
    };
    let h = hash_sha256(&[1; 60]);
    call(&mut s, Body::PutBlock { data: vec![1; 60] });
    call(
        &mut s,
        Body::CommitRoot { base_root: vec![0; 32], new_root: vec![5; 32], root_seal: vec![1; 47] },
    );
    let new = [0x77; 32];
    assert!(matches!(
        call(&mut s, Body::RotateUser { new_user_id: new.to_vec(), new_salt: vec![9; ATTACHMENT_LEN], code: String::new(), assertion: None, envelopes: Vec::new() }),
        Response::Deferred { .. }
    ));
    assert!(s.users.contains_key(&pk(&USER)), "rien avant l'échéance");
    assert_eq!(s.run_due_ops(NOW + s3m_node::user2fa::DEFER_S), 1);
    let acc = &s.users[&new];
    assert_eq!((acc.root, acc.salt.clone()), ([5; 32], vec![9; ATTACHMENT_LEN]));
    assert!(!s.users.contains_key(&pk(&USER)));
    assert!(s.revoked_users.contains(&pk(&USER)));
    assert_eq!(s.store.get(s3m_node::chunk_store::Space::UserBlock, &h).unwrap().0, new);
    assert_eq!(s.root_seals.get(&new), Some(&vec![1; 47]), "descripteur gardé jusqu'à ce que le Connecteur le remplace");
    assert!(!s.root_seals.contains_key(&pk(&USER)));
    assert_eq!(s.renamed_users, vec![(pk(&USER), new)]);
    // L'ancienne identité n'a plus accès, même par un nouveau rattachement.
    assert_eq!(
        call(&mut s, Body::GetBlock { hash: h.to_vec() }),
        Response::Failure(Refusal::Unauthorized)
    );
}

/// Enveloppes de rotation (`securite.incidents-compromissions
/// #autres-appareils`) : remises une fois, au seul appareil destinataire
/// authentifié sous l'ancienne identité, pendant 30 jours.
#[test]
fn a_rotation_envelope_is_given_once_to_its_device_only() {
    use s3m_protocol::rotation::{RotationEnvelope, CIPHERTEXT_LEN, ENVELOPE_TTL_S};
    let env = |d: &[u8]| RotationEnvelope { device_peer_id: d.to_vec(), ephemeral_pub: vec![2; 32], ciphertext: vec![3; CIPHERTEXT_LEN] };
    let rotate = |envelopes| Body::RotateUser { new_user_id: vec![0x77; 32], new_salt: vec![9; ATTACHMENT_LEN], code: String::new(), assertion: None, envelopes };
    let call = |s: &mut NodeService, from: &[u8], body: Body, now: u64| s.handle(from, None, b"n", user_req(&NODE, body, from, b"n"), now);
    let mut s = service_with_user(NODE, 1 << 20);
    let unauthorized = Response::Failure(Refusal::Unauthorized);
    let bad = RotationEnvelope { ciphertext: vec![3; 5], ..env(b"b") };
    assert_eq!(call(&mut s, b"a", rotate(vec![bad]), NOW), Response::Failure(Refusal::Malformed));
    // Identité pas remplacée : rien à remettre, et ce n'est pas « NotFound ».
    assert_eq!(call(&mut s, b"b", Body::FetchRotation, NOW), unauthorized);
    // Différée sans 2FA : les enveloppes attendent avec l'opération.
    assert!(matches!(call(&mut s, b"a", rotate(vec![env(b"b"), env(b"d")]), NOW), Response::Deferred { .. }));
    assert_eq!(call(&mut s, b"b", Body::FetchRotation, NOW), unauthorized);
    let at = NOW + s3m_node::user2fa::DEFER_S;
    assert_eq!(s.run_due_ops(at), 1);
    // Conservées par un redémarrage du Nœud.
    let state = s3m_node::daemon::SavedState::capture(&s, &Default::default());
    let state: s3m_node::daemon::SavedState = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    let mut s = NodeService::new(NODE);
    state.restore(&mut s).unwrap();
    // Autre appareil : remplacée, sans enveloppe pour lui ; la succession
    // signée par le Nœud (`protocols.partage#apres-rotation`).
    // Comparée une fois ouverte : ML-DSA signe avec de l'aléa.
    let node_succession = |r: Response| match r {
        Response::UserSuccession(s) => s3m_protocol::share::open_succession(&s, &pk(&NODE)).unwrap(),
        r => panic!("{r:?}"),
    };
    let succession = |new: Id, at: u64| s3m_protocol::share::Succession { old_user_id: pk(&USER), new_user_id: new, rotated_at: at };
    let replaced = succession([0x77; 32], at);
    assert_eq!(node_succession(call(&mut s, b"c", Body::FetchRotation, at)), replaced);
    // Preuve d'une autre connexion : refusée.
    let stolen = user_req(&NODE, Body::FetchRotation, b"b", b"n");
    assert_eq!(s.handle(b"c", None, b"n", stolen, at), unauthorized);
    assert_eq!(call(&mut s, b"b", Body::FetchRotation, at), Response::RotationEnvelope(env(b"b")));
    assert_eq!(node_succession(call(&mut s, b"b", Body::FetchRotation, at)), replaced, "effacée");
    // Seule requête acceptée pour l'ancienne identité.
    assert_eq!(call(&mut s, b"d", Body::ListPending, at), unauthorized);
    assert_eq!(node_succession(call(&mut s, b"d", Body::FetchRotation, at + ENVELOPE_TTL_S)), replaced, "30 jours");
    assert!(s.rotations.values().all(|r| r.envelopes.is_empty()));
    // Seconde rotation manquée : succession directe vers l'identité actuelle.
    s.rotate_user([0x77; 32], [0x78; 32], vec![1; 16], at + 5);
    assert_eq!(node_succession(call(&mut s, b"c", Body::FetchRotation, at + 6)), succession([0x78; 32], at + 5));
}

/// Maintenance déclarée par un partenaire : tolérée 24 h au plus, une fois
/// par période de 7 jours (`node.PartnerAccount#manquements`).
#[test]
fn a_partner_maintenance_is_tolerated_once_a_week_for_a_day() {
    let mut s = NodeService::new(NODE);
    let p = [0x55; 32];
    s.partners.insert(p, PartnerState::default());
    let t0 = NOW;
    // Réponses toutes les 30 min : tolérées pendant 24 h.
    let mut t = t0;
    while t <= t0 + MAINTENANCE_MAX_S {
        assert!(s.maintenance_tolerated(&p, t), "à {}", t - t0);
        t += 1_800;
    }
    assert!(!s.maintenance_tolerated(&p, t), "au-delà de 24 h");
    // Nouvel épisode dans la même semaine : manquement.
    assert!(!s.maintenance_tolerated(&p, t0 + 3 * 86_400));
    // Une semaine plus tard : de nouveau toléré.
    assert!(s.maintenance_tolerated(&p, t0 + MAINTENANCE_PERIOD_S + 1));
}

/// 2FA (`securite.incidents-compromissions#2fa`) : sans code, changer
/// d'identité est refusé ; un code TOTP ou de secours (à usage unique)
/// l'autorise ; sans 2FA, l'opération est différée et annulable.
#[test]
fn twofa_guards_identity_rotation_and_deferred_operations_can_be_cancelled() {
    use s3m_node::admin::hotp;
    use s3m_node::user2fa::{recovery_hash, DEFER_S};
    let mut s = service_with_user(NODE, 1 << 20);
    let call = |s: &mut NodeService, body: Body| {
        s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW)
    };
    // Sans 2FA : différé, prévenu, annulable.
    let r = call(&mut s, Body::RotateUser { new_user_id: vec![0x61; 32], new_salt: vec![1; ATTACHMENT_LEN], code: String::new(), assertion: None, envelopes: Vec::new() });
    let Response::Deferred { id, due_at } = r else { panic!("{r:?}") };
    assert_eq!(due_at, NOW + DEFER_S);
    assert_eq!(s.channel.outbox.sent.len(), 1, "appareils prévenus");
    assert!(s3m_node::user2fa::PendingKind::Purge { before: 0 }.notice(72).starts_with("Sécurité : une purge de l'historique a été demandée pour votre compte ; elle prendra effet dans 72 h. Si ce n'est pas vous, annulez-la"));
    let Response::PendingList { twofa, ops, .. } = call(&mut s, Body::ListPending) else { panic!() };
    assert!(!twofa && ops.len() == 1 && s3m_protocol::i18n::render_fr(&ops[0].kind) == "changement d'identité");
    call(&mut s, Body::CancelPending { id });
    assert_eq!(s.run_due_ops(NOW + DEFER_S), 0, "annulé");
    // Activation : le premier code doit être bon.
    let secret = [7u8; 20];
    let code = |t: u64| format!("{:06}", hotp(&secret, t / 30, 6));
    let set = |c: String| Body::Set2fa { secret: secret.to_vec(), code: c, recovery: recovery_hash("ABCD-EFGH").to_vec(), current: String::new(), assertion: None };
    assert_eq!(call(&mut s, set("000000".into())), Response::Failure(Refusal::Unauthorized));
    assert_eq!(call(&mut s, set(code(NOW))), Response::Ack { freed: 0 });
    // Avec 2FA : sans code, refus (le pirate ne peut ni différer ni changer).
    let rot = |c: &str| Body::RotateUser { new_user_id: vec![0x62; 32], new_salt: vec![2; ATTACHMENT_LEN], code: c.into(), assertion: None, envelopes: Vec::new() };
    assert_eq!(call(&mut s, rot("")), Response::Failure(Refusal::Unauthorized));
    assert_eq!(call(&mut s, Body::PurgeRoots { before: 0, code: String::new(), assertion: None }), Response::Failure(Refusal::Unauthorized));
    // Saisies qui ne sont pas un code à 6 chiffres : refusées, pas comptées.
    for bad in ["zzz", "12345", "ABCD-EF2"] {
        assert_eq!(call(&mut s, Body::Remove2fa { code: bad.into(), assertion: None, totp_only: false }), Response::Failure(Refusal::Unauthorized));
    }
    assert_eq!(s.twofa[&pk(&USER)].failures, 0);
    // 5 codes faux (les demandes sans code ne comptent pas) : codes bloqués
    // 15 min, même justes, pour toutes les opérations.
    for _ in 0..4 {
        assert_eq!(call(&mut s, Body::PurgeRoots { before: 0, code: "000000".into(), assertion: None }), Response::Failure(Refusal::Unauthorized));
    }
    assert_eq!(call(&mut s, rot("000000")), Response::Failure(Refusal::RateLimited));
    assert_eq!(call(&mut s, Body::Remove2fa { code: code(NOW + 30), assertion: None, totp_only: false }), Response::Failure(Refusal::RateLimited));
    let mut later = s.twofa[&pk(&USER)].clone();
    assert!(later.verify(&code(NOW + 900), NOW + 900).is_ok(), "blocage fini");
    // Code de secours : accepté malgré le blocage, une seule fois.
    assert!(matches!(call(&mut s, rot("abcd efgh")), Response::UserSuccession(_)));
    assert!(s.users.contains_key(&[0x62; 32]) && s.twofa.contains_key(&[0x62; 32]), "le 2FA suit le compte");
    assert!(s.twofa[&[0x62; 32]].recovery.is_empty());
    assert_eq!(s.twofa[&[0x62; 32]].locked_until, 0, "blocage levé");
}

/// Nouvel appareil (U4) : le premier est enregistré sans bruit, un second
/// est annoncé à l'Utilisateur ; un appareil connu ne l'est plus.
#[test]
fn a_new_device_is_announced_to_the_user() {
    let mut s = service_with_user(NODE, 1 << 20);
    let call = |s: &mut NodeService, from: &[u8]| {
        s.handle(from, None, b"n", user_req(&NODE, Body::ListPending, from, b"n"), NOW)
    };
    call(&mut s, b"appareil-1");
    call(&mut s, b"appareil-1");
    assert_eq!(s.channel.outbox.sent.len(), 0, "premier appareil : rien");
    call(&mut s, b"appareil-2");
    assert_eq!(s.channel.outbox.sent.len(), 1, "nouvel appareil annoncé");
    call(&mut s, b"appareil-2");
    assert_eq!(s.channel.outbox.sent.len(), 1);
    // Identifiant refusé : rien d'enregistré.
    s.handle(b"intrus", None, b"n", user_req(&NODE, Body::ListPending, b"autre", b"n"), NOW);
    assert_eq!(s.devices[&pk(&USER)].len(), 2);
}

/// Dernière connexion par appareil : instant, IP (si enregistrée) et pays.
#[test]
fn each_device_reports_its_last_connection() {
    let mut s = service_with_user(NODE, 1 << 20);
    s.locate = Some(std::sync::Arc::new(|ip: &str| (ip == "203.0.113.7").then(|| "FR".to_string())));
    let call = |s: &mut NodeService, from: &[u8], t: u64| {
        s.handle(from, None, b"n", user_req(&NODE, Body::ListDevices, from, b"n"), t)
    };
    call(&mut s, b"appareil-1", NOW - 100);
    s.note_device_ip(&pk(&USER), b"appareil-1", "203.0.113.7");
    call(&mut s, b"appareil-2", NOW - 50);
    call(&mut s, b"appareil-1", NOW - 10);
    // La requête en cours est comptée après sa réponse.
    let Response::DeviceList { devices } = call(&mut s, b"appareil-2", NOW) else { panic!() };
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].peer_id, b"appareil-1".to_vec(), "plus récent en tête");
    assert_eq!(devices[0].last_at, NOW - 10);
    assert_eq!((devices[0].ip.as_str(), devices[0].country.as_str()), ("203.0.113.7", "FR"), "IP gardée d'une connexion à l'autre");
    assert_eq!((devices[1].last_at, devices[1].ip.as_str()), (NOW - 50, ""));
}

/// MFA perdu avec les secrets du Nœud (`deploiement.configuration-noeud#disque`) :
/// opérations protégées refusées, retrait différé de 7 jours possible.
#[test]
fn a_lost_mfa_refuses_what_it_protected() {
    let mut s = service_with_user(NODE, 1 << 20);
    let call = |s: &mut NodeService, body: Body| s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW);
    s.twofa_unknown.insert(s.users.keys().next().copied().unwrap());
    let refused = Response::Failure(Refusal::Unauthorized);
    let rot = Body::RotateUser { new_user_id: vec![0x61; 32], new_salt: vec![1; ATTACHMENT_LEN], code: String::new(), assertion: None, envelopes: Vec::new() };
    let set = Body::Set2fa { secret: vec![9; 20], code: "123456".into(), recovery: vec![], current: String::new(), assertion: None };
    for b in [rot, set, Body::PurgeRoots { before: 0, code: String::new(), assertion: None }] {
        assert_eq!(call(&mut s, b), refused);
    }
    let remove = |c: &str| Body::Remove2fa { code: c.into(), assertion: None, totp_only: false };
    assert_eq!(call(&mut s, remove("123456")), refused);
    let Response::Deferred { due_at, .. } = call(&mut s, remove("")) else { panic!() };
    assert_eq!(due_at, NOW + s3m_node::user2fa::REMOVE_DEFER_S);
    s.run_due_ops(due_at);
    assert!(s.twofa_unknown.is_empty());
}

/// Purge programmée : pas de seconde sans 2FA ; avec un code, purge
/// immédiate et purge programmée retirée.
#[test]
fn a_scheduled_purge_is_unique_and_a_2fa_code_purges_at_once() {
    use s3m_node::admin::hotp;
    let mut s = service_with_user(NODE, 1 << 20);
    let call = |s: &mut NodeService, body: Body| s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW);
    let Response::Deferred { id, .. } = call(&mut s, Body::PurgeRoots { before: 0, code: String::new(), assertion: None }) else { panic!() };
    let Response::Deferred { id: again, .. } = call(&mut s, Body::PurgeRoots { before: 0, code: String::new(), assertion: None }) else { panic!() };
    assert_eq!(id, again, "même purge programmée");
    assert_eq!(s.pending_ops[&pk(&USER)].len(), 1);
    // 2FA activé (la purge programmée reste), puis code : purge immédiate.
    let secret = [7u8; 20];
    let code = |t: u64| format!("{:06}", hotp(&secret, t / 30, 6));
    call(&mut s, Body::Set2fa { secret: secret.to_vec(), code: code(NOW - 30), recovery: Vec::new(), current: String::new(), assertion: None });
    assert_eq!(call(&mut s, Body::PurgeRoots { before: 0, code: code(NOW), assertion: None }), Response::Ack { freed: 0 });
    assert!(s.pending_ops.get(&pk(&USER)).is_none_or(|v| v.is_empty()), "purge programmée retirée");
}

/// Dimensionnement (`node.PartnerAccount#dimensionnement`) : pile d'espaces
/// (utilisateurs, secours, système, partenaires) ; les utilisateurs ont
/// droit à 1 / (1 + coef) de ce qui reste après le secours et le système,
/// l'espace offert automatique est le quota à disposition des partenaires.
#[test]
fn users_get_a_quarter_and_partners_three_quarters_of_the_volumes() {
    const G: u64 = 1 << 30;
    let mut s = service_with_user(NODE, 10 * G);
    s.capacity_bytes = 400 * G;
    let (e, sys) = (s.emergency_reserve(), s.system_reserve());
    assert_eq!(sys, 8 * G, "2 % de la capacité");
    assert_eq!(s.users_cap(), Some((400 * G - e - sys) / 4));
    assert_eq!(s.user_room(None), Some((400 * G - e - sys) / 4 - 10 * G));
    s.refresh_offer();
    assert_eq!(s.partner_policy.offer_bytes, 400 * G - 10 * G - e - sys, "quota à disposition des partenaires");
    assert_eq!(s.partners_room(), s.partner_policy.offer_bytes);
    s.partner_policy.offer_auto = false;
    s.partner_policy.offer_bytes = 5 * G;
    s.refresh_offer();
    assert_eq!(s.partner_policy.offer_bytes, 5 * G, "réglage manuel gardé");
}

/// `ProbeReply.accepting_users` : rattachement automatique ouvert et place
/// pour un utilisateur de plus (nombre maxi, budget, part des volumes).
#[test]
fn probe_tells_whether_new_users_are_accepted() {
    let mut s = NodeService::new(NODE);
    let probe = |s: &mut NodeService| match s.handle(b"x", None, b"n", Request { credential: None, body: Body::Probe { nonce: vec![1; 16] } }, NOW) {
        Response::ProbeReply { accepting_users, .. } => accepting_users,
        r => panic!("{r:?}"),
    };
    assert!(!probe(&mut s), "rattachement automatique fermé par défaut");
    s.attach_policy.enabled = true;
    assert!(probe(&mut s));
    s.attach_policy.max_users = 0;
    assert!(!probe(&mut s), "complet");
    s.attach_policy.max_users = 10;
    s.capacity_bytes = 1 << 30;
    assert!(!probe(&mut s), "plus de place dans les volumes pour un quota de plus");
}

/// `protocols.mesures-flux#getusage` : rapport de l'Utilisateur seul, servi
/// en maintenance, historique d'un seul acteur, rythme limité, sujet inconnu
/// refusé, rien pour une connexion non authentifiée.
#[test]
fn usage_report_is_the_users_share_only() {
    use s3m_protocol::exchange::{MigrationRole, UsageSubject};
    let mut s = service_with_user(NODE, 64 * 65_536);
    s.users.get_mut(&pk(&USER)).unwrap().used_bytes = 3 * 65_536 + 1;
    s.maintenance = true;
    s.partners.insert(PARTNER, Default::default());
    let other = [0x77; 32];
    {
        let mut b = s.usage.lock().unwrap();
        b.counts.users.insert(pk(&USER), (6, std::collections::HashMap::from([(PARTNER, 6)])));
        b.counts.partners.insert(PARTNER, (500, 40, 25));
        // Octets d'un autre Utilisateur chez le même partenaire.
        b.link(&PARTNER, Some(&other), NOW, 1_000_000, 0);
        b.link(&PARTNER, Some(&pk(&USER)), NOW, 70_000, 0);
        let view = s3m_node::usage::ServiceView::of(&s);
        b.sample(NOW, &view);
    }
    let call = |s: &mut NodeService, subject, t| {
        s.handle(b"c", None, b"n", user_req(&NODE, Body::GetUsage { subject, latency_ms: 18 }, b"c", b"n"), t)
    };
    let Response::Usage(r) = call(&mut s, UsageSubject::Current, NOW) else { panic!() };
    assert!(r.maintenance, "servi en maintenance");
    assert_eq!(r.migration, MigrationRole::None);
    assert_eq!((r.used_blocks, r.quota_blocks, r.dispersed_blocks), (4, 64, 6));
    assert_eq!(r.partners.len(), 1);
    assert_eq!(r.partners[0].fragments, 6, "pas les 500 fragments du Nœud");
    assert_eq!(r.partners[0].up_24h, 70_000, "pas les octets de l'autre Utilisateur");
    assert!(r.used_history.is_none() && r.partners[0].up_history.is_none());
    // Latence transmise par le Connecteur, gardée par appareil.
    let ms = s.usage.lock().unwrap().users[&hex::encode(pk(&USER))].devices[&hex::encode(b"c")].latency.ms;
    assert_eq!(ms, 18);
    let Response::Usage(r) = call(&mut s, UsageSubject::Host, NOW) else { panic!() };
    assert_eq!(r.used_history.unwrap().values.len(), s3m_protocol::usage::SLOTS);
    assert_eq!(call(&mut s, UsageSubject::Partner(PARTNER), NOW + 1), Response::Failure(Refusal::RateLimited));
    assert_eq!(call(&mut s, UsageSubject::Partner(other), NOW + 10), Response::Failure(Refusal::NotFound));
    let Response::Usage(r) = call(&mut s, UsageSubject::Partner(PARTNER), NOW + 20) else { panic!() };
    assert!(r.partners[0].fragments_history.is_some());
    // Sans preuve valide : refusé.
    let bad = s.handle(b"intrus", None, b"n", user_req(&NODE, Body::GetUsage { subject: UsageSubject::Current, latency_ms: 0 }, b"autre", b"n"), NOW + 30);
    assert_eq!(bad, Response::Failure(Refusal::Unauthorized));
}

/// Passage quotidien, gardé dans l'état : un Nœud souvent redémarré purge aussi
/// (`protocols.echange-blocs`, conservation des fragments d'un Nœud silencieux).
#[test]
fn silent_partners_purge_is_due_once_a_day() {
    let (mut p, _) = partner_hosting_node_fragment();
    let t = NOW + 15_552_000;
    assert_eq!(p.purge_silent_if_due(t), Some(1), "jamais passé : dû tout de suite");
    assert_eq!(p.last_silent_purge, t);
    assert_eq!(p.purge_silent_if_due(t + 86_399), None);
    assert_eq!(p.purge_silent_if_due(t + 86_400), Some(0));
    // Heure reculée : dû, sans attendre de rattraper l'ancienne date.
    assert!(p.purge_silent_if_due(t - 86_400).is_some());
}

#[test]
fn a_doubtful_clock_does_not_consume_the_silent_purge() {
    let (mut p, _) = partner_hosting_node_fragment();
    p.clock_freeze = Some(s3m_node::clock_guard::Freeze { at: NOW, jump_s: 1, reason: "test".into() });
    assert_eq!(p.purge_silent_if_due(NOW + 15_552_000), None);
    assert_eq!(p.last_silent_purge, 0);
}

/// Clés de sécurité de l'Utilisateur (`securite.mfa#utilisateur`), jouées
/// contre le service avec un authentificateur logiciel.
mod security_keys {
    use super::*;
    use s3m_node::admin::hotp;
    use s3m_protocol::mfa::{binding, challenge, Assertion, MfaOperation as Op, MAX_KEYS};
    use s3m_protocol::webauthn::soft::SoftKey;

    const ORIGIN: &str = "http://localhost:8766";
    const PEER: &[u8] = b"c";
    const SECRET: [u8; 20] = [7; 20];

    fn at(s: &mut NodeService, peer: &[u8], body: Body, now: u64) -> Response {
        s.handle(peer, None, b"n", user_req(&NODE, body, peer, b"n"), now)
    }
    fn call(s: &mut NodeService, body: Body) -> Response {
        at(s, PEER, body, NOW)
    }
    fn nonce(s: &mut NodeService, peer: &[u8], op: Op, params: &[u8], now: u64) -> Vec<u8> {
        let Response::MfaChallenge { nonce, expires_at } = at(s, peer, Body::GetMfaChallenge { operation: op, binding: binding(params) }, now) else { panic!() };
        assert_eq!(expires_at, now + 120);
        nonce
    }
    fn defi(op: Op, params: &[u8], nonce: &[u8]) -> [u8; 32] {
        challenge(&pk(&NODE), &pk(&USER), op.name(), &binding(params), nonce)
    }
    fn sign(s: &mut NodeService, k: &mut SoftKey, op: Op, params: &[u8]) -> Assertion {
        let n = nonce(s, PEER, op, params, NOW);
        k.get(&n, &defi(op, params, &n), ORIGIN)
    }
    fn add_body(s: &mut NodeService, k: &SoftKey, name: &str) -> Body {
        let n = nonce(s, PEER, Op::AddKey, name.as_bytes(), NOW);
        let (attestation_object, client_data_json) = k.create(&defi(Op::AddKey, name.as_bytes(), &n), ORIGIN);
        Body::AddSecurityKey { nonce: n, attestation_object, client_data_json, name: name.into(), recovery: vec![], code: String::new(), assertion: None }
    }
    fn with_factor(body: Body, a: Option<Assertion>, c: &str) -> Body {
        match body {
            Body::AddSecurityKey { nonce, attestation_object, client_data_json, name, recovery, .. } =>
                Body::AddSecurityKey { nonce, attestation_object, client_data_json, name, recovery, code: c.into(), assertion: a },
            b => b,
        }
    }
    fn purge(a: Option<Assertion>, code: &str) -> Body {
        Body::PurgeRoots { before: 5, code: code.into(), assertion: a }
    }
    fn code(t: u64) -> String {
        format!("{:06}", hotp(&SECRET, t / 30, 6))
    }
    const ACK: Response = Response::Ack { freed: 0 };
    const NO: Response = Response::Failure(Refusal::Unauthorized);

    fn with_key() -> (NodeService, SoftKey) {
        let mut s = service_with_user(NODE, 1 << 20);
        let k = SoftKey::es256();
        let b = add_body(&mut s, &k, "Bureau");
        assert_eq!(call(&mut s, b), ACK);
        (s, k)
    }

    #[test]
    fn a_key_alone_turns_the_mfa_on_and_authorises_at_once() {
        let (mut s, mut k) = with_key();
        let Response::PendingList { twofa, keys, totp, .. } = call(&mut s, Body::ListPending) else { panic!() };
        assert!(twofa && !totp);
        assert_eq!((keys.len(), keys[0].name.as_str(), keys[0].added_at), (1, "Bureau", NOW));
        // Sans facteur, ni avec un code : le secret vide n'en accepte aucun.
        assert_eq!(call(&mut s, purge(None, "")), NO);
        let empty = format!("{:06}", hotp(&[], NOW / 30, 6));
        assert_eq!(call(&mut s, purge(None, &empty)), NO);
        let p = 5u64.to_be_bytes();
        let a = sign(&mut s, &mut k, Op::Purge, &p);
        assert_eq!(call(&mut s, purge(Some(a.clone()), "")), ACK);
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "rejeu");
        // Changement d'identité : la clé suit le compte.
        let (new, salt) = (pk(&[0x66; 32]), vec![1u8; ATTACHMENT_LEN]);
        let a = sign(&mut s, &mut k, Op::Rotate, &[&new[..], &salt[..16]].concat());
        let r = Body::RotateUser { new_user_id: new.to_vec(), new_salt: salt, code: String::new(), assertion: Some(a), envelopes: Vec::new() };
        assert!(matches!(call(&mut s, r), Response::UserSuccession(_)));
        assert_eq!(s.twofa[&new].keys.len(), 1);
    }

    #[test]
    fn an_answer_only_fits_its_operation_parameters_peer_and_time() {
        let (mut s, mut k) = with_key();
        let p = 5u64.to_be_bytes();
        let a = sign(&mut s, &mut k, Op::Purge, &0u64.to_be_bytes());
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "autres paramètres");
        let a = sign(&mut s, &mut k, Op::RemoveMfa, &[0]);
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "autre opération");
        let a = sign(&mut s, &mut k, Op::Purge, &p);
        assert_eq!(at(&mut s, b"autre", purge(Some(a), ""), NOW), NO, "autre pair");
        let a = sign(&mut s, &mut k, Op::Purge, &p);
        assert_eq!(at(&mut s, PEER, purge(Some(a), ""), NOW + 120), NO, "expiré");
        let n = nonce(&mut s, PEER, Op::Purge, &p, NOW);
        let a = k.get(&n, &defi(Op::Purge, &p, &n), "http://pirate.example");
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "autre site");
        let mut other = SoftKey::ed25519();
        let a = sign(&mut s, &mut other, Op::Purge, &p);
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "clé inconnue");
        // Quatre défis par pair : le plus ancien est oublié, pas celui d'un autre.
        let elsewhere = nonce(&mut s, b"d", Op::Purge, &p, NOW);
        let first = nonce(&mut s, PEER, Op::Purge, &p, NOW);
        for _ in 0..4 {
            nonce(&mut s, PEER, Op::Purge, &p, NOW);
        }
        let a = k.get(&first, &defi(Op::Purge, &p, &first), ORIGIN);
        assert_eq!(call(&mut s, purge(Some(a), "")), NO, "défi oublié");
        let a = k.get(&elsewhere, &defi(Op::Purge, &p, &elsewhere), ORIGIN);
        assert_eq!(at(&mut s, b"d", purge(Some(a), ""), NOW), ACK);
    }

    #[test]
    fn an_active_mfa_guards_every_change_of_factor() {
        let (mut s, mut k) = with_key();
        let second = SoftKey::ed25519();
        let b = add_body(&mut s, &second, "Coffre");
        assert_eq!(call(&mut s, b), NO, "clé ajoutée sans facteur");
        let b = add_body(&mut s, &second, "Coffre");
        let a = sign(&mut s, &mut k, Op::AddKey, b"Coffre");
        assert_eq!(call(&mut s, with_factor(b, Some(a), "")), ACK);
        // Même clé une seconde fois, puis plus de 8.
        let b = add_body(&mut s, &second, "Coffre");
        let a = sign(&mut s, &mut k, Op::AddKey, b"Coffre");
        assert_eq!(call(&mut s, with_factor(b, Some(a), "")), Response::Failure(Refusal::QuotaExceeded));
        for i in 2..=MAX_KEYS {
            let b = add_body(&mut s, &SoftKey::es256(), "x");
            let a = sign(&mut s, &mut k, Op::AddKey, b"x");
            let want = if i < MAX_KEYS { ACK } else { Response::Failure(Refusal::QuotaExceeded) };
            assert_eq!(call(&mut s, with_factor(b, Some(a), "")), want, "{i}");
        }
        // TOTP ajouté à côté : facteur exigé, clés gardées.
        let set = |a| Body::Set2fa { secret: SECRET.to_vec(), code: code(NOW - 30), recovery: vec![], current: String::new(), assertion: a };
        assert_eq!(call(&mut s, set(None)), NO);
        let a = sign(&mut s, &mut k, Op::SetTotp, &SECRET);
        assert_eq!(call(&mut s, set(Some(a))), ACK);
        let t = &s.twofa[&pk(&USER)];
        assert!(t.has_totp() && t.keys.len() == MAX_KEYS);
        // TOTP retiré seul, avec un code ; la clé reste.
        let only = |a, c: &str| Body::Remove2fa { code: c.into(), assertion: a, totp_only: true };
        assert_eq!(call(&mut s, only(None, &code(NOW))), ACK);
        let t = &s.twofa[&pk(&USER)];
        assert!(!t.has_totp() && t.active());
        // Retrait des clés une à une : la dernière retire le MFA.
        let ids: Vec<Vec<u8>> = t.keys.iter().map(|k| k.credential_id.clone()).rev().collect();
        let rm = |id: &[u8], a| Body::RemoveSecurityKey { credential_id: id.to_vec(), code: String::new(), assertion: a };
        assert_eq!(call(&mut s, rm(&ids[0], None)), NO);
        assert_eq!(call(&mut s, rm(b"inconnue", None)), Response::Failure(Refusal::NotFound));
        for id in &ids {
            assert!(s.twofa.contains_key(&pk(&USER)));
            let a = sign(&mut s, &mut k, Op::RemoveKey, id);
            assert_eq!(call(&mut s, rm(id, Some(a))), ACK);
        }
        assert!(s.twofa.is_empty());
    }

    #[test]
    fn the_last_factor_is_not_removed_as_a_mere_totp() {
        let mut s = service_with_user(NODE, 1 << 20);
        assert_eq!(call(&mut s, Body::Set2fa { secret: SECRET.to_vec(), code: code(NOW - 30), recovery: vec![], current: String::new(), assertion: None }), ACK);
        let only = Body::Remove2fa { code: code(NOW), assertion: None, totp_only: true };
        assert_eq!(call(&mut s, only), Response::Failure(Refusal::Malformed));
        assert!(s.twofa[&pk(&USER)].has_totp());
        // Tout perdu : retrait différé de 7 jours.
        let all = Body::Remove2fa { code: String::new(), assertion: None, totp_only: false };
        assert!(matches!(call(&mut s, all), Response::Deferred { due_at, .. } if due_at == NOW + 7 * 86_400));
    }

    #[test]
    fn a_key_ends_the_lock_of_the_codes_and_a_recovery_code_replaces_it() {
        let (mut s, mut k) = with_key();
        let a = sign(&mut s, &mut k, Op::SetTotp, &SECRET);
        let rec = s3m_core::symmetric_suite::hash_sha256(b"ABCDEFGH").to_vec();
        assert_eq!(call(&mut s, Body::Set2fa { secret: SECRET.to_vec(), code: code(NOW - 30), recovery: rec, current: String::new(), assertion: Some(a) }), ACK);
        for _ in 0..5 {
            call(&mut s, purge(None, "000000"));
        }
        assert_eq!(call(&mut s, purge(None, &code(NOW))), Response::Failure(Refusal::RateLimited));
        let a = sign(&mut s, &mut k, Op::Purge, &5u64.to_be_bytes());
        assert_eq!(call(&mut s, purge(Some(a), "")), ACK);
        assert_eq!(call(&mut s, purge(None, &code(NOW))), ACK, "blocage levé par la clé");
        assert_eq!(call(&mut s, purge(None, "ABCD-EFGH")), ACK);
        assert_eq!(call(&mut s, purge(None, "ABCD-EFGH")), NO, "une seule fois");
    }

    #[test]
    fn a_copied_key_is_refused_and_reported() {
        let (mut s, mut k) = with_key();
        let p = 5u64.to_be_bytes();
        k.count = 10;
        let a = sign(&mut s, &mut k, Op::Purge, &p);
        assert_eq!(call(&mut s, purge(Some(a), "")), ACK);
        assert!(s.channel.read(&pk(&USER), 0, 0).is_empty());
        k.count = 3;
        let a = sign(&mut s, &mut k, Op::Purge, &p);
        assert_eq!(call(&mut s, purge(Some(a), "")), NO);
        assert!(s.channel.read(&pk(&USER), 0, 0).len() == 1, "Utilisateur prévenu");
    }

    #[test]
    fn an_unreadable_registration_costs_no_recovery_code() {
        let (mut s, _k) = with_key();
        s.twofa.get_mut(&pk(&USER)).unwrap().recovery = vec![hex::encode(s3m_core::symmetric_suite::hash_sha256(b"ABCDEFGH"))];
        let b = add_body(&mut s, &SoftKey::es256(), "x");
        let Body::AddSecurityKey { nonce, client_data_json, name, .. } = b else { panic!() };
        let bad = Body::AddSecurityKey { nonce, attestation_object: vec![0; 8], client_data_json, name, recovery: vec![], code: "ABCD-EFGH".into(), assertion: None };
        assert_eq!(call(&mut s, bad), Response::Failure(Refusal::Malformed));
        assert_eq!(s.twofa[&pk(&USER)].recovery.len(), 1);
    }
}

/// `protocols.echange-blocs#limites` : ce qu'un Utilisateur fait garder à son
/// Nœud est borné.
#[test]
fn a_root_seal_has_a_maximum_length() {
    let mut s = service_with_user(NODE, 1 << 20);
    let commit = |n: u8, len: usize| Body::CommitRoot { base_root: vec![0; 32], new_root: vec![n; 32], root_seal: vec![1; len] };
    let r = s.handle(b"c", None, b"n", user_req(&NODE, commit(1, MAX_ROOT_SEAL + 1), b"c", b"n"), NOW);
    assert_eq!(r, Response::Failure(Refusal::Malformed));
    let r = s.handle(b"c", None, b"n", user_req(&NODE, commit(1, MAX_ROOT_SEAL), b"c", b"n"), NOW);
    assert!(matches!(r, Response::RootState { committed: true, .. }), "{r:?}");
}

/// Une rafale de versions ne chasse pas celles qui ont duré.
#[test]
fn a_burst_of_versions_never_evicts_the_lasting_ones() {
    let mut s = service_with_user(NODE, 1 << 20);
    let root = |n: u32| [&n.to_be_bytes()[..], &[1; 28]].concat();
    let version = |n: u32, from: u64, until: u64| RootVersion {
        root: root(n),
        root_seal: vec![],
        valid_from: from,
        replaced_at: until,
        committed_by: vec![],
    };
    // Une version par jour pendant 9 jours, puis une rafale d'une seconde.
    let end = NOW + 10 * 86_400;
    let mut h: Vec<_> = (1..10).map(|n| version(n, NOW + u64::from(n) * 86_400, NOW + u64::from(n + 1) * 86_400)).collect();
    h.extend((10..MAX_ROOT_VERSIONS as u32).map(|n| version(n, end, end + 1)));
    s.root_history.insert(pk(&USER), h);
    s.users.get_mut(&pk(&USER)).unwrap().root = root(1_000_000).try_into().unwrap();
    for n in 1_000_001..1_000_020 {
        let b = Body::CommitRoot { base_root: root(n - 1), new_root: root(n), root_seal: vec![] };
        let r = s.handle(b"c", None, b"n", user_req(&NODE, b, b"c", b"n"), end + u64::from(n - 1_000_000));
        assert!(matches!(r, Response::RootState { committed: true, .. }), "{n} : {r:?}");
    }
    let h = &s.root_history[&pk(&USER)];
    assert_eq!(h.len(), MAX_ROOT_VERSIONS);
    assert!((1..10).all(|n| h.iter().any(|v| v.root == root(n))), "versions durables gardées");
}

#[test]
fn delegations_and_cancelled_migrations_are_limited_per_day() {
    let mut s = service_with_user(NEW_NODE, 0);
    let mut call = |body: Body, now: u64| s.handle(b"c", None, b"nn", user_req(&NEW_NODE, body, b"c", b"nn"), now);
    let d = |n: u64| {
        let g = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
        Body::Delegate(delegate(&DEVICE, g, &pk(&NEW_NODE), NOW + 1_000 + n))
    };
    let (same, refused) = (d(0), Response::Failure(Refusal::RateLimited));
    for _ in 0..3 {
        assert_eq!(call(same.clone(), NOW), Response::Ack { freed: 0 });
    }
    for n in 1..DAILY_ACTS as u64 {
        assert_eq!(call(d(n), NOW), Response::Ack { freed: 0 });
    }
    assert_eq!(call(d(99), NOW), refused);
    assert_eq!(call(same, NOW), Response::Ack { freed: 0 }, "déjà reçue");
    let cancel = |n: u8| Body::CancelMigration { migration_id: vec![n; 16] };
    assert_eq!(call(cancel(1), NOW), refused, "limite commune");
    assert_eq!(call(cancel(1), NOW + 86_400), Response::Ack { freed: 0 }, "le lendemain");
    assert_eq!(s.delegations.len(), DAILY_ACTS);
}

/// Retrait du MFA demandé deux fois : une seule échéance, un seul message ;
/// les opérations en attente sont bornées.
#[test]
fn deferred_operations_do_not_pile_up() {
    let mut s = service_with_user(NODE, 1 << 20);
    let mut call = |body: Body| s.handle(b"c", None, b"n", user_req(&NODE, body, b"c", b"n"), NOW);
    let rot = |n: u8| Body::RotateUser { new_user_id: vec![n; 32], new_salt: vec![1; ATTACHMENT_LEN], code: String::new(), assertion: None, envelopes: Vec::new() };
    for n in 0..MAX_PENDING_OPS as u8 {
        assert!(matches!(call(rot(0x60 + n)), Response::Deferred { .. }), "{n}");
    }
    assert_eq!(call(rot(0x90)), Response::Failure(Refusal::RateLimited));
    assert_eq!(s.pending_ops[&pk(&USER)].len(), MAX_PENDING_OPS);
}

/// Contrôler une preuve VDF est lent, en inventer une ne coûte rien : une
/// origine qui en envoie de fausses attend la minute suivante, les autres non
/// (`network.vdf-identity#cout-du-controle`).
#[test]
fn false_proofs_are_not_checked_endlessly() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let checks = Arc::new(AtomicU32::new(0));
    let count = checks.clone();
    let mut s = NodeService::new(NODE);
    s.vdf = Some(Arc::new(move |_, p| {
        count.fetch_add(1, Ordering::SeqCst);
        p.y == [1; 100]
    }));
    s.attach_policy.enabled = true;
    let mut ask = |user: u8, y: u8, ip: &str, now: u64| {
        let user = [user; 32];
        let sig = s3m_core::keys::derive_sig_priv_user(&user, &pk(&user)).unwrap();
        s.caller_ip = Some(ip.parse().unwrap());
        let req = Request {
            credential: Some(Credential::User {
                user_id: pk(&user).to_vec(),
                proof: connector_proof(&attach::k_attach(&user, &NODE, &SALT), b"c", b"n").to_vec(),
            }),
            body: Body::Attach {
                salt: attach::attachment(&user, &NODE, &SALT),
                sig_pub_user: s3m_protocol::dht::signer_id(&sig).to_vec(),
                vdf_y: vec![y; 100],
                vdf_pi: vec![2; 100],
                signature: attach_signature(&sig, &pk(&user), &pk(&NODE)),
            },
        };
        s.handle(b"c", None, b"n", req, now)
    };
    for n in 0..30 {
        let r = ask(n, 9, "8.8.8.8", NOW);
        assert!(matches!(r, Response::Failure(Refusal::Unauthorized | Refusal::RateLimited)), "{r:?}");
    }
    assert_eq!(checks.load(Ordering::SeqCst), s3m_node::vdf_guard::FAILURES);
    assert!(matches!(ask(40, 1, "8.8.4.4", NOW), Response::Attached { .. }), "autre origine");
    assert!(matches!(ask(41, 1, "8.8.8.8", NOW + 60), Response::Attached { .. }), "minute suivante");
}
