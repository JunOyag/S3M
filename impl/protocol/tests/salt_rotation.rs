//! Rotation du sel d'attachement (`securite.rotation-attachement`, partie
//! commune) : codage de la requête et du refus `SaltRotated`.

use s3m_protocol::exchange::*;

#[test]
fn rotate_attachment_and_salt_rotated_roundtrip() {
    let req = Request {
        credential: Some(Credential::User { user_id: vec![1; 32], proof: vec![2; 32] }),
        body: Body::RotateAttachment { new_salt: vec![3; 16] },
    };
    assert_eq!(decode_request(&encode_request(&req)).unwrap(), req);
    let r = Response::SaltRotated { new_salt: vec![4; 16] };
    assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    // Un autre refus reste un refus ordinaire.
    let f = Response::Failure(Refusal::Unauthorized);
    assert_eq!(decode_response(&encode_response(&f)).unwrap(), f);
}
