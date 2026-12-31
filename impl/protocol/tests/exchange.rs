//! Invariants de `protocols.echange-blocs` (partie commune).

use s3m_protocol::exchange::*;

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

const NODE: [u8; 32] = [1; 32];
const NEW_NODE: [u8; 32] = [2; 32];
const DEVICE: [u8; 32] = [3; 32];
const NOW: u64 = 1_000_000;

fn assertion() -> s3m_protocol::mfa::Assertion {
    s3m_protocol::mfa::Assertion {
        nonce: vec![1; 32],
        credential_id: vec![2; 64],
        authenticator_data: vec![3; 37],
        client_data_json: vec![4; 100],
        signature: vec![5; 71],
    }
}

#[test]
fn every_request_and_response_roundtrips() {
    let g = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let d = delegate(&DEVICE, g.clone(), &pk(&NEW_NODE), NOW + 10);
    let bodies = vec![
        Body::GetBlock { hash: vec![1; 32] },
        Body::PutBlock { data: vec![2; 100] },
        Body::CommitRoot {
            base_root: vec![3; 32],
            new_root: vec![4; 32],
            root_seal: vec![7; 47],
        },
        Body::ReportIncident { hash: vec![5; 32] },
        Body::ListRoots,
        Body::PurgeRoots { before: 1_800_000_000, code: "123456".into(), assertion: None },
        Body::Set2fa { secret: vec![1; 20], code: "654321".into(), recovery: vec![2; 64], current: String::new(), assertion: None },
        Body::Remove2fa { code: String::new(), assertion: None, totp_only: false },
        Body::Remove2fa { code: String::new(), assertion: Some(assertion()), totp_only: true },
        Body::PurgeRoots { before: 1, code: String::new(), assertion: Some(assertion()) },
        Body::GetMfaChallenge { operation: s3m_protocol::mfa::MfaOperation::Purge, binding: [3; 32] },
        Body::AddSecurityKey {
            nonce: vec![1; 32],
            attestation_object: vec![2; 200],
            client_data_json: vec![3; 90],
            name: "clé du bureau".into(),
            recovery: vec![4; 64],
            code: "123456".into(),
            assertion: None,
        },
        Body::RemoveSecurityKey { credential_id: vec![5; 64], code: String::new(), assertion: Some(assertion()) },
        Body::ListPending,
        Body::CancelPending { id: 7 },
        Body::BlockStatus { hashes: vec![4; 64] },
        Body::RotateUser {
            new_user_id: vec![5; 32],
            new_salt: vec![6; 16],
            code: String::new(), assertion: None,
            envelopes: vec![s3m_protocol::rotation::RotationEnvelope { device_peer_id: vec![1; 38], ephemeral_pub: vec![2; 32], ciphertext: vec![3; 60] }],
        },
        Body::FetchRotation,
        Body::RenewGrant {
            grant_pub: vec![6; 32],
        },
        Body::Delegate(d.clone()),
        Body::StoreFragment { data: vec![7; 10] },
        Body::Challenge {
            hash: vec![8; 32],
            nonce: vec![9; 32],
        },
        Body::FetchFragment { hash: vec![10; 32] },
        Body::Tombstone {
            timestamp: 7,
            hashes: vec![11; 64],
            signature: vec![12; 64],
        },
        Body::Probe {
            nonce: vec![13; 16],
        },
        Body::ProposePartnership {
            allowance_blocks: 500,
            node_entry: vec![14; 300],
        },
        Body::Attach {
            salt: vec![15; 16],
            sig_pub_user: vec![16; 32],
            vdf_y: vec![17; 100],
            vdf_pi: vec![18; 100],
            signature: vec![19; 64],
        },
        Body::EmergencyPut {
            data: vec![20; 65_536],
        },
        Body::EmergencyGet {
            emergency_pub: vec![21; 32],
            hash: vec![22; 32],
        },
        Body::EmergencyRelease {
            emergency_pub: vec![23; 32],
            timestamp: 9,
            hashes: vec![24; 64],
            signature: vec![25; 64],
        },
    ];
    let creds = [
        None,
        Some(Credential::User {
            user_id: vec![1; 32],
            proof: vec![2; 32],
        }),
        Some(Credential::Rescue {
            grant: g.clone(),
            proof: vec![3; 64],
        }),
        Some(Credential::Delegated(d)),
        Some(Credential::Emergency {
            sig_pub_user: vec![26; 32],
            vdf_y: vec![27; 100],
            vdf_pi: vec![28; 100],
            emergency_pub: vec![29; 32],
            signature: vec![30; 64],
        }),
    ];
    for body in bodies {
        for credential in creds.clone() {
            let r = Request {
                credential,
                body: body.clone(),
            };
            assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
        }
    }
    for r in [
        Response::Failure(Refusal::RateLimited),
        Response::BlockData(vec![1; 65_536]),
        Response::Stored(vec![2; 32]),
        Response::RootState {
            committed: false,
            current_root: vec![3; 32],
            quota_bytes: 10 << 30,
            used_bytes: 12_345,
            current_root_seal: vec![8; 47],
            alert: None,
            approved_root: vec![],
            held_approved: false,
        },
        Response::FragmentReceipt {
            hash: vec![4; 32],
            signature: vec![5; 64],
        },
        Response::ChallengeResponse(vec![6; 32]),
        Response::Ack { freed: 3 },
        Response::GrantIssued(g),
        Response::ProbeReply {
            nonce: vec![1; 16],
            accepting_partners: true,
            node_name: None,
            accepting_users: true,
        },
        Response::ProbeReply {
            nonce: vec![1; 16],
            accepting_partners: false,
            node_name: Some("Cheval".into()),
            accepting_users: false,
        },
        Response::PartnershipAnswer { granted_blocks: 42 },
        Response::Attached {
            quota_bytes: 1 << 30,
            salt: vec![7; 16],
        },
        Response::RootList {
            versions: vec![
                RootVersion {
                    root: vec![1; 32],
                    root_seal: vec![2; 47],
                    valid_from: 10,
                    replaced_at: 20,
                    committed_by: vec![],
                },
                RootVersion {
                    root: vec![3; 32],
                    ..Default::default()
                },
            ],
            retention_s: 2_592_000,
        },
        Response::BlockStatusAnswer {
            present: vec![3],
            pending: vec![1],
        },
        Response::Deferred { id: 4, due_at: 1_800_000_000 },
        Response::PendingList {
            twofa: true,
            ops: vec![PendingOp { id: 4, kind: "changement d'identité".into(), created_at: 1, due_at: 2 }],
            keys: vec![s3m_protocol::mfa::KeyInfo { credential_id: vec![1; 16], name: "clé".into(), added_at: 3 }],
            totp: false,
        },
        // Nœud antérieur aux clés : `totp` absent, 2FA actif → TOTP.
        Response::PendingList { twofa: true, ops: vec![], keys: vec![], totp: true },
        Response::MfaChallenge { nonce: vec![4; 32], expires_at: 9 },
    ] {
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
}

#[test]
fn oversize_foreign_and_unknown_version_messages_are_rejected() {
    assert_eq!(
        decode_request(&vec![0; MAX_MESSAGE_BYTES + 1]),
        Err(Refusal::TooLarge)
    );
    let resp = encode_response(&Response::Ack { freed: 0 });
    assert_eq!(
        decode_request(&resp),
        Err(Refusal::Malformed),
        "identifiant BRSP ≠ BREQ"
    );
    let mut req = encode_request(&Request {
        credential: None,
        body: Body::GetBlock { hash: vec![] },
    });
    // Message tronqué.
    req.truncate(8);
    assert_eq!(decode_request(&req), Err(Refusal::Malformed));
}

#[test]
fn connector_proof_is_bound_to_both_peers_and_k_attach() {
    let k = [9; 32];
    let p = connector_proof(&k, b"conn", b"node");
    assert!(verify_connector_proof(&k, b"conn", b"node", &p));
    assert!(!verify_connector_proof(&k, b"other", b"node", &p));
    assert!(!verify_connector_proof(&k, b"conn", b"other", &p));
    assert!(!verify_connector_proof(&[8; 32], b"conn", b"node", &p));
}

#[test]
fn grant_is_signed_by_issuer_and_expires_after_six_months() {
    let sg = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[[7; 32]]);
    let g = open_grant(&sg, NOW).unwrap();
    assert_eq!(g.issuer_node_id, pk(&NODE));
    assert_eq!(g.expires_at, NOW + 15_552_000);
    assert_eq!(g.covered_node_ids, vec![[7; 32]]);
    assert_eq!(
        open_grant(&sg, NOW + 15_552_000),
        Err(Refusal::Unauthorized)
    );
    let mut forged = sg.clone();
    let n = forged.grant.len();
    forged.grant[n - 1] ^= 1;
    assert!(open_grant(&forged, NOW).is_err());
}

#[test]
fn rescue_session_proof_is_bound_to_the_connection() {
    let sg = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let proof = rescue_session_proof(&DEVICE, b"me", b"partner");
    let c = Credential::Rescue {
        grant: sg.clone(),
        proof,
    };
    assert!(authorize_rescue(Some(&c), b"me", None, b"partner", NOW).is_ok());
    assert_eq!(
        authorize_rescue(Some(&c), b"thief", None, b"partner", NOW),
        Err(Refusal::Unauthorized)
    );
    let wrong = Credential::Rescue {
        grant: sg,
        proof: rescue_session_proof(&[4; 32], b"me", b"partner"),
    };
    assert_eq!(
        authorize_rescue(Some(&wrong), b"me", None, b"partner", NOW),
        Err(Refusal::Unauthorized)
    );
    assert_eq!(
        authorize_rescue(None, b"me", None, b"partner", NOW),
        Err(Refusal::Unauthorized)
    );
}

/// Perte du Nœud sans seed : la délégation suffit, sans aucune clé de l'ancien Nœud.
#[test]
fn delegation_lets_only_the_delegate_node_read_within_the_grant_lifetime() {
    let sg = issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let d = delegate(&DEVICE, sg.clone(), &pk(&NEW_NODE), NOW + 100);
    let c = Credential::Delegated(d);
    let g = authorize_rescue(Some(&c), b"x", Some(&pk(&NEW_NODE)), b"p", NOW).unwrap();
    assert!(covers(&g, &pk(&NODE), &|_| None));
    assert!(authorize_rescue(Some(&c), b"x", Some(&pk(&[5; 32])), b"p", NOW).is_err());
    assert!(authorize_rescue(Some(&c), b"x", None, b"p", NOW).is_err());
    assert!(authorize_rescue(Some(&c), b"x", Some(&pk(&NEW_NODE)), b"p", NOW + 100).is_err());
    let too_long = delegate(&DEVICE, sg, &pk(&NEW_NODE), NOW + 15_552_001);
    assert!(open_delegation(&too_long, NOW).is_err());
}

/// Migration après fuite : le pointeur révoque l'ancienne clé et ouvre
/// l'accès aux autorisations du nouveau Nœud qui couvrent l'ancien.
#[test]
fn migration_pointer_revokes_old_grants_and_extends_new_ones() {
    let (old, new) = (pk(&NODE), pk(&NEW_NODE));
    let old_grant = open_grant(&issue_grant(&NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]), NOW).unwrap();
    let new_grant = open_grant(&issue_grant(&NEW_NODE, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[old]), NOW).unwrap();
    let none = |_: &Id| None;
    let migrated = move |o: &Id| (*o == old).then_some(new);
    assert!(covers(&old_grant, &old, &none));
    assert!(!covers(&old_grant, &old, &migrated), "révoquée");
    assert!(
        !covers(&new_grant, &old, &none),
        "pas de pointeur : pas de couverture"
    );
    assert!(covers(&new_grant, &old, &migrated));
    assert!(covers(&new_grant, &new, &none));
    let elsewhere = move |o: &Id| (*o == old).then_some([0xEE; 32]);
    assert!(
        !covers(&new_grant, &old, &elsewhere),
        "pointeur vers un autre Nœud"
    );
}

#[test]
fn receipts_bind_partner_hash_and_depositor() {
    let s = sign_receipt(&NODE, &[1; 32], &[2; 32]);
    assert_eq!(verify_receipt(&pk(&NODE), &[1; 32], &[2; 32], &s), Some(s3m_protocol::dht::signer_id(&NODE)));
    assert!(verify_receipt(&pk(&NODE), &[1; 32], &[3; 32], &s).is_none());
    assert!(verify_receipt(&pk(&NEW_NODE), &[1; 32], &[2; 32], &s).is_none());
}

#[test]
fn rescue_rate_is_bounded_per_grant() {
    let mut l = RescueLimiter::default();
    let k = [1; 32];
    assert_eq!((0..300).filter(|_| l.allow(&k, 10)).count(), 256);
    assert!(l.allow(&[2; 32], 10), "seau distinct par autorisation");
    assert_eq!((0..100).filter(|_| l.allow(&k, 11)).count(), 64);
}

/// `protocols.gestion-volumes` § OwnershipQuery : aller-retour des deux messages.
#[test]
fn ownership_query_and_answer_round_trip() {
    let req = Request {
        credential: None,
        body: Body::OwnershipQuery {
            hashes: [[1u8; 32], [2u8; 32]].concat(),
        },
    };
    assert_eq!(decode_request(&encode_request(&req)).unwrap(), req);
    let r = Response::OwnershipAnswer { owned: vec![0b01] };
    assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
}

/// Libération des blocs d'un Utilisateur (`protocols.echange-blocs`
/// § Libération) : requêtes et réponse, bornes.
#[test]
fn release_and_list_blocks_roundtrip_and_are_bounded() {
    use s3m_protocol::exchange::*;
    let user = Some(Credential::User {
        user_id: vec![1; 32],
        proof: vec![2; 32],
    });
    for body in [
        Body::ReleaseBlocks {
            hashes: vec![7; 32 * 3],
        },
        Body::ListBlocks {
            after: vec![5; 32],
            limit: 100,
        },
    ] {
        let r = Request {
            credential: user.clone(),
            body,
        };
        assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
    }
    // Liste mal formée ou trop longue : refusée.
    for hashes in [vec![7; 33], vec![7; 32 * (MAX_RELEASE_BLOCKS + 1)]] {
        let r = Request {
            credential: user.clone(),
            body: Body::ReleaseBlocks { hashes },
        };
        assert!(decode_request(&encode_request(&r)).is_err());
    }
    // Page demandée trop grande : ramenée au plafond.
    let r = Request {
        credential: user.clone(),
        body: Body::ListBlocks {
            after: vec![],
            limit: 1_000_000,
        },
    };
    assert_eq!(
        decode_request(&encode_request(&r)).unwrap().body,
        Body::ListBlocks {
            after: vec![],
            limit: MAX_RELEASE_BLOCKS as u32
        }
    );
    let resp = Response::BlockList {
        hashes: vec![3; 64],
        more: true,
    };
    assert_eq!(decode_response(&encode_response(&resp)).unwrap(), resp);
}

/// `protocols.mesures-flux#getusage` : requête et rapport, historiques compris.
#[test]
fn usage_request_and_report_roundtrip() {
    for subject in [
        UsageSubject::Current,
        UsageSubject::Host,
        UsageSubject::Partner([7; 32]),
        UsageSubject::Rescue([8; 32]),
    ] {
        let r = Request { credential: None, body: Body::GetUsage { subject, latency_ms: 42 } };
        assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
    }
    let series = |v: u64| Some(UsageSeries { end_at: 600, values: vec![v; s3m_protocol::usage::SLOTS] });
    let report = UsageReport {
        maintenance: true,
        migration: MigrationRole::MovingIn,
        device_ip: "203.0.113.7".into(),
        device_country: "FR".into(),
        used_blocks: 5_120,
        quota_blocks: 16_384,
        dispersed_blocks: 15_000,
        undispersed_blocks: 120,
        used_history: series(u64::MAX),
        dispersed_history: None,
        partners: vec![PartnerUsage {
            node_id: [1; 32],
            name: "Orion".into(),
            country: "DE".into(),
            reachable: true,
            latency_ms: 31,
            rate_up: 1,
            rate_down: 2,
            up_24h: 3,
            down_24h: 4,
            fragments: 5,
            fragments_history: series(5),
            up_history: None,
            down_history: series(1),
        }],
        rescue: vec![RescueUsage {
            node_id: [2; 32],
            fetching: true,
            pending_blocks: 9,
            down_24h: 10,
            pending_history: None,
            down_history: series(2),
        }],
    };
    let wire = encode_response(&Response::Usage(report.clone()));
    // Un historique complet de partenaire tient largement sous 1 Mio.
    assert!(wire.len() < MAX_MESSAGE_BYTES / 8);
    assert_eq!(decode_response(&wire).unwrap(), Response::Usage(report));
}

#[test]
fn usage_subject_without_node_id_is_malformed() {
    use s3m_protocol::fb::exchange as fb;
    let mut b = flatbuffers::FlatBufferBuilder::new();
    let o = fb::GetUsage::create(&mut b, &fb::GetUsageArgs { history: fb::UsageSubject::Partner, subject_id: None, latency_ms: 0 });
    let root = fb::BlockRequest::create(
        &mut b,
        &fb::BlockRequestArgs { version: VERSION, body_type: fb::RequestBody::GetUsage, body: Some(o.as_union_value()), ..Default::default() },
    );
    fb::finish_block_request_buffer(&mut b, root);
    assert_eq!(decode_request(b.finished_data()), Err(Refusal::Malformed));
}

/// Un seau de nouveau plein équivaut à un seau absent : il est oublié, la
/// mémoire ne grandit pas avec le nombre de demandeurs.
#[test]
fn rescue_limiter_forgets_idle_buckets_and_keeps_exhausted_ones() {
    let mut l = RescueLimiter::default();
    for i in 0..5_000u32 {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        assert!(l.allow(&k, 10));
    }
    let busy = [0xEE; 32];
    assert_eq!((0..300).filter(|_| l.allow(&busy, 10)).count(), 256);
    assert_eq!((0..100).filter(|_| l.allow(&busy, 11)).count(), 64, "seau épuisé gardé");
    assert_eq!(l.tracked(), 1, "seaux inactifs oubliés");
    assert!(l.allow(&[1; 32], 100));
    assert_eq!(l.tracked(), 1);
}
