//! Vérification des clés de sécurité (`securite.mfa#verification`).
#![cfg(feature = "soft-authenticator")]

use s3m_protocol::mfa::{binding, challenge, Assertion, SecurityKey};
use s3m_protocol::webauthn::{register, soft::SoftKey, verify, Port, WebauthnError as E};

const ORIGIN: &str = "http://localhost:8765";
const PORT: Port = Port::Exactly(8765);

fn defi(op: &str, nonce: u8) -> [u8; 32] {
    challenge(&[1; 32], &[2; 32], op, &binding(b"x"), &[nonce; 32])
}

fn enrolled(k: &SoftKey) -> SecurityKey {
    let c = defi("AddKey", 1);
    let (att, client) = k.create(&c, ORIGIN);
    register(&att, &client, &c, PORT).unwrap()
}

#[test]
fn a_registered_key_answers_its_challenge() {
    for mut k in [SoftKey::es256(), SoftKey::ed25519()] {
        let key = enrolled(&k);
        assert_eq!(key.credential_id, k.credential_id);
        let c = defi("Purge", 2);
        let a = k.get(&[2; 32], &c, ORIGIN);
        assert_eq!(verify(&key, &a, &c, PORT), Ok(1));
        assert_eq!(verify(&key, &a, &c, Port::Any), Ok(1));
        // Une réponse pour une purge n'autorise pas un changement d'identité.
        assert_eq!(verify(&key, &a, &defi("Rotate", 2), PORT), Err(E::Challenge));
        assert_eq!(verify(&key, &a, &defi("Purge", 3), PORT), Err(E::Challenge));
        // Signature d'une autre clé.
        assert_eq!(verify(&enrolled(&SoftKey::es256()), &a, &c, PORT), Err(E::Signature));
        let mut forged = a.clone();
        forged.signature[10] ^= 1;
        assert_eq!(verify(&key, &forged, &c, PORT), Err(E::Signature));
    }
}

#[test]
fn only_localhost_on_the_expected_port_is_accepted() {
    let mut k = SoftKey::es256();
    let key = enrolled(&k);
    let c = defi("Purge", 2);
    for (origin, exact, any) in [
        ("http://localhost:8765", true, true),
        ("http://localhost:9000", false, true),
        ("http://localhost", false, true),
        ("https://localhost:8765", false, false),
        ("http://127.0.0.1:8765", false, false),
        ("http://localhost.evil.example:8765", false, false),
        ("http://localhost:8765.evil.example", false, false),
        ("http://localhost:", false, false),
        ("http://localhost:+8765", false, false),
    ] {
        let a = k.get(&[2; 32], &c, origin);
        assert_eq!(verify(&key, &a, &c, PORT).is_ok(), exact, "{origin}");
        assert_eq!(verify(&key, &a, &c, Port::Any).is_ok(), any, "{origin}");
    }
    k.rp_id = "evil.example".into();
    assert_eq!(verify(&key, &k.get(&[2; 32], &c, ORIGIN), &c, PORT), Err(E::Origin));
}

#[test]
fn presence_is_required_and_a_copied_key_is_refused() {
    let mut k = SoftKey::es256();
    let mut key = enrolled(&k);
    let c = defi("Purge", 2);
    k.flags = 0;
    assert_eq!(verify(&key, &k.get(&[2; 32], &c, ORIGIN), &c, PORT), Err(E::NotPresent));
    k.flags = 1;
    key.sign_count = 5;
    k.count = 4;
    assert_eq!(verify(&key, &k.get(&[2; 32], &c, ORIGIN), &c, PORT), Err(E::Cloned), "compteur égal");
    assert_eq!(verify(&key, &k.get(&[2; 32], &c, ORIGIN), &c, PORT), Ok(6));
}

#[test]
fn a_registration_is_not_an_assertion_and_garbage_never_panics() {
    let mut k = SoftKey::es256();
    let key = enrolled(&k);
    let c = defi("AddKey", 1);
    let a = k.get(&[1; 32], &c, ORIGIN);
    let (att, client) = k.create(&c, ORIGIN);
    assert_eq!(register(&att, &a.client_data_json, &c, PORT), Err(E::Malformed));
    assert_eq!(verify(&key, &Assertion { client_data_json: client.clone(), ..a.clone() }, &c, PORT), Err(E::Malformed));
    for n in 0..att.len() {
        assert!(register(&att[..n], &client, &c, PORT).is_err());
    }
    for n in 0..a.authenticator_data.len() {
        let cut = Assertion { authenticator_data: a.authenticator_data[..n].to_vec(), ..a.clone() };
        assert!(verify(&key, &cut, &c, PORT).is_err());
    }
    let unknown = SecurityKey { public_key: vec![0xa0], ..key };
    assert_eq!(verify(&unknown, &a, &c, PORT), Err(E::Algorithm));
}

/// Vecteur produit par OpenSSL (`genrsa 2048`, `dgst -sha256 -sign`) :
/// RS256, utilisé par certaines versions de Windows Hello.
#[test]
fn an_rs256_signature_made_by_openssl_is_accepted() {
    let hx = |s: &str| hex::decode(s).unwrap();
    let c = s3m_core::symmetric_suite::hash_sha256(b"rs256");
    let key = SecurityKey { public_key: hx(RSA_COSE), ..Default::default() };
    let mut a = Assertion {
        authenticator_data: hx("49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000007"),
        client_data_json: br#"{"type":"webauthn.get","challenge":"mRCcNV8hQeoi1kP5GmbbJlLNNYNXvQrrpOxOucCuHpw","origin":"http://localhost:8765"}"#.to_vec(),
        signature: hx(RSA_SIGNATURE),
        ..Default::default()
    };
    assert_eq!(verify(&key, &a, &c, PORT), Ok(7));
    a.signature[0] ^= 1;
    assert_eq!(verify(&key, &a, &c, PORT), Err(E::Signature));
}

const RSA_COSE: &str = "a40103033901002059010100b2fb184a739dabdc6ca96acae75bbd7025fd34560afd0d1240c28991d058dc897da055c418d702f28441bf2eacb05ac9cf8dc0a66d36a13fb6a4f82524b68439e67e1c4d13d70f7c7e6b45b3ec9adbe76a2db59d377ef28d56920618031082632061f879b33b8a65b94f0443f9fda63f2b897b9f0e858fabc9b5a0be8d71b9a073ea76f38769e1a774a526da62369317753a9a8a5915d13b3a5ebaa71e3bb38b704b789ad513c1244b85d821329c5cdfc197716d7f0bb2148f53464079c88db06a3ad496e9d3e21a924fe521a97a112b07472e050a1f11978513dc9661ee83878e5eed8a7cb667e778a30c2981d9dda887681d336b660131ecfb82f51b0832572143010001";
const RSA_SIGNATURE: &str = "ace71fd565649d63eefbd25e768aa82d29bed2300948b9f8d0c1268915f1665800e0a9b8213d9d60cd8448bca957f09b854016c8be26e08042b14ca887e0f93bfdff2e48258ea408ec07d59b9e8e37863bb3822622471f97beccf311db66eda38bece6cc3d01b0a7d19159db52155341e7f3ab169e454481a388e6fc23af565c53e86bad11ad07e1821b6d4da4e66414508c90d74819388ef2d2f8a2828cf7188b944a5621a7f74278f7e32a76e25e19c949c01673ea9b408b3b69c9620f3e96898ecaf8250fb741d85f7cd531e91c026d14a4830c56862506ccf19894f4c6440b1bd35c840cf934eef28c8418874657b9cdc6538a82662351cfb4545fee1cb9";
