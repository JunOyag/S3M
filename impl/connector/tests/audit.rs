//! `securite.audit-dispersion` (partie connector) : fragments recalculés,
//! challenges sous autorisation de secours chez un vrai partenaire, règles
//! du verdict.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::HashSet;
use std::sync::Arc;

use s3m_connector::audit::*;
use s3m_connector::exchange::*;
use s3m_core::erasure::encode_parity;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::exchange::{BlockServer, NodeService, PartnerState, UserAccount};
use s3m_protocol::dispersal::{BlockRef, PartnerDesc, StripeDesc};
use s3m_protocol::exchange::*;

const NODE: [u8; 32] = [0x10; 32];
const PARTNER: [u8; 32] = [0x20; 32];
const USER: [u8; 32] = [0x40; 32];
const SALT: [u8; 16] = [7; 16];
const NOW: u64 = 1_000_000;

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

async fn server(seed: [u8; 32], service: NodeService) -> (BlockServer, libp2p::Multiaddr) {
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let s = BlockServer::start(
        seed,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Arc::new(s3m_node::service_lock::ServiceLock::new(service)),
        clock,
    )
    .await
    .unwrap();
    let addr = s.listen_addr().await.unwrap();
    (s, addr)
}

/// Le Connecteur recalcule le fragment depuis ses blocs de données, puis
/// challenge le partenaire indiqué : possession prouvée, fragment absent,
/// catalogue au hash faux.
#[tokio::test(flavor = "multi_thread")]
async fn connector_recomputes_a_fragment_and_challenges_the_listed_partner() {
    let mut ns = NodeService::new(NODE);
    ns.users.insert(
        pk(&USER),
        UserAccount { salt: attach::attachment(&USER, &NODE, &SALT), quota_bytes: 1 << 20, used_bytes: 0, root: [0; 32] },
    );
    let (node, node_addr) = server(NODE, ns).await;
    let mut ps = NodeService::new(PARTNER);
    ps.partners.insert(
        pk(&NODE),
        PartnerState {
            ledger: s3m_node::tombstones::PartnerLedger { hosted_for_partner: 10, ..Default::default() },
            ..Default::default()
        },
    );
    let (_partner, partner_addr) = server(PARTNER, ps).await;
    let client = BlockClient::start().unwrap();
    let session = NodeSession::new(client.clone(), node_addr, &USER, &pk(&USER), &pk(&NODE), &SALT).unwrap();
    let mut keeper = GrantKeeper::new([0x60; 32]);
    keeper.refresh(&session, NOW).await.unwrap();

    // Stripe de deux blocs de données ; le Nœud confie le 1er fragment de
    // parité au partenaire, pas le 2e.
    let data = vec![vec![1u8; 4096], vec![2u8; 4096]];
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let parity = encode_parity(&refs, 3).unwrap();
    let stored = Request { credential: None, body: Body::StoreFragment { data: parity[0].clone() } };
    assert!(matches!(node.request(partner_addr.clone(), stored).await.unwrap(), Response::FragmentReceipt { .. }));

    let h0 = hash_sha256(&parity[0]);
    let fragment = recompute(&data, 0, &h0).unwrap();
    let nonce = [5u8; 32];
    let answer = keeper.challenge_fragment(&client, partner_addr.clone(), &h0, &nonce).await;
    assert_eq!(judge(&expected_answer(&fragment, &nonce), answer), Outcome::Proved);

    let h1 = hash_sha256(&parity[1]);
    let f1 = recompute(&data, 1, &h1).unwrap();
    let answer = keeper.challenge_fragment(&client, partner_addr.clone(), &h1, &nonce).await;
    assert_eq!(judge(&expected_answer(&f1, &nonce), answer), Outcome::Absent);

    // Catalogue inventé : le hash annoncé n'est pas celui du fragment.
    assert_eq!(recompute(&data, 0, &[9; 32]), Err(Outcome::Fake));
    // Réponse fausse : fraude ; partenaire injoignable : non concluant.
    assert_eq!(judge(&[1; 32], Ok(vec![2; 32])), Outcome::Fraud);
    assert_eq!(judge(&[1; 32], Err(ExchangeError::Network("x".into()))), Outcome::Unreachable);
}

fn stripe(k: u8, partners: &[u16]) -> StripeDesc {
    let n = k as usize * 4;
    StripeDesc {
        stripe_id: [0; 32],
        k,
        m: n as u8,
        blocks: (0..n)
            .map(|i| BlockRef {
                hash: [i as u8 + 1; 32],
                index: i as u16,
                partner_id: if i < k as usize { 0 } else { partners[i - k as usize] },
                key_version: 0,
                is_padding: false,
            })
            .collect(),
        encryption_salt: None,
    }
}

fn table(n: u16) -> Vec<PartnerDesc> {
    (1..=n)
        .map(|i| PartnerDesc { partner_id: i, node_id: [i as u8; 32], ip: "127.0.0.1".into(), port: 4001 })
        .collect()
}

#[test]
fn malformed_stripes_are_counted() {
    let t = table(4);
    assert_eq!(malformed(&[stripe(1, &[1, 2, 3])], &t), 0);
    // Deux fragments chez le même partenaire, partenaire hors table,
    // entrées manquantes.
    assert_eq!(malformed(&[stripe(1, &[1, 1, 3])], &t), 1);
    assert_eq!(malformed(&[stripe(1, &[1, 2, 9])], &t), 1);
    let mut short = stripe(1, &[1, 2, 3]);
    short.blocks.pop();
    assert_eq!(malformed(&[short], &t), 1);
}

#[test]
fn coverage_counts_blocks_old_enough_and_still_present() {
    let set = |x: &[u8]| x.iter().map(|b| [*b; 32]).collect::<HashSet<_>>();
    // 1 et 2 anciens et toujours là ; 3 récent ; 4 supprimé depuis.
    let (checked, missing) = coverage(&set(&[1, 2, 4]), &set(&[1, 2, 3]), &set(&[1]));
    assert_eq!((checked, missing), (2, 1));
    // Données du catalogue : hors comblement.
    let mut s = stripe(2, &[1, 2, 3, 4, 5, 6]);
    s.blocks[1].is_padding = true;
    assert_eq!(dispersed(&[s]), set(&[1]));
}

#[test]
fn version_in_force_at_a_given_time() {
    let versions = vec![(100, 200, Some("a")), (200, 300, Some("b"))];
    assert_eq!(version_at(150, &"cur", &versions), Some(&"a"));
    assert_eq!(version_at(250, &"cur", &versions), Some(&"b"));
    assert_eq!(version_at(400, &"cur", &versions), Some(&"cur"));
    // Avant l'historique connu, ou sans historique : rien.
    assert_eq!(version_at(50, &"cur", &versions), None);
    assert_eq!(version_at(50, &"cur", &[]), None);
}

#[test]
fn verdict_levels() {
    assert_eq!(verdict(None, None).0, Level::Pending);
    let ok = SampleReport { proved: 8, ..Default::default() };
    let cat = CatalogReport { coverage: Some((10, 0)), ..Default::default() };
    assert_eq!(verdict(Some(&cat), Some(&ok)), (Level::Reliable, vec![]));
    // Difficultés passagères : à surveiller.
    let watch = SampleReport { proved: 6, absent: 1, unreachable: 1, ..Default::default() };
    assert_eq!(verdict(Some(&cat), Some(&watch)).0, Level::Watch);
    let late = CatalogReport { coverage: Some((10, 3)), ..Default::default() };
    assert_eq!(verdict(Some(&late), Some(&ok)).0, Level::Watch);
    assert_eq!(verdict(None, Some(&SampleReport { no_grant: true, ..Default::default() })).0, Level::Watch);
    // Preuves : non fiable.
    for s in [
        SampleReport { proved: 7, fake: 1, ..Default::default() },
        SampleReport { proved: 7, fraud: 1, ..Default::default() },
        SampleReport { proved: 3, absent: 4, ..Default::default() },
    ] {
        assert_eq!(verdict(Some(&cat), Some(&s)).0, Level::Unreliable, "{s:?}");
    }
    let wrong = CatalogReport { wrong_ids: true, ..Default::default() };
    assert_eq!(verdict(Some(&wrong), None).0, Level::Unreliable);
    let bad = CatalogReport { malformed: 2, ..Default::default() };
    let (level, findings) = verdict(Some(&bad), Some(&watch));
    assert_eq!(level, Level::Unreliable);
    // Constats prouvés d'abord.
    assert!(findings[0].contains("mal formé"), "{findings:?}");
}

#[test]
fn samples_are_distinct_parity_fragments() {
    let s = vec![stripe(2, &[1, 2, 3, 4, 5, 6]), stripe(1, &[1, 2, 3])];
    let p = pick(&s, 8);
    assert_eq!(p.len(), 8);
    assert_eq!(p.iter().collect::<HashSet<_>>().len(), 8);
    assert!(p.iter().all(|(si, bi)| s[*si].blocks[*bi].index >= s[*si].k as u16));
    assert_eq!(pick(&s, 100).len(), 9);
}

#[test]
fn durations_are_read_and_written_in_the_dashboard_form() {
    assert_eq!(parse_duration("6h"), Some(21_600));
    assert_eq!(parse_duration("30min"), Some(1_800));
    assert_eq!(parse_duration("1d"), Some(86_400));
    assert_eq!(parse_duration("2"), Some(7_200));
    assert_eq!(parse_duration("1,5h"), Some(5_400));
    assert_eq!(parse_duration("abc"), None);
    assert_eq!(format_duration(86_400), "1d");
    assert_eq!(format_duration(21_600), "6h");
    assert_eq!(format_duration(600), "10min");
    assert_eq!(Settings::default().sample, 8);
}
