//! Mode hybride post-quantique — ids `agilite.k-attach-kem`,
//! `agilite.signature-mldsa`, `agilite.tag-hybride`. Réf. spec :
//! docs/08-agilite-crypto/.
//!
//! Chaque opération combine l'algorithme classique et son équivalent
//! post-quantique : il faut casser les deux. Toutes les clés sont tirées de la
//! graine Ed25519 de l'identité, donc de la phrase de récupération.
//!
//! - Échange : X25519 + ML-KEM-768 (FIPS 203).
//! - Signature : Ed25519 + ML-DSA-65 (FIPS 204).

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING};
use aws_lc_sys as sys;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::k_attach::shared_secret;
use crate::labels;
use crate::symmetric_suite::{hash_sha256, kdf};

pub const KEM_PUBLIC_LEN: usize = 1184;
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
const KEM_SEED_LEN: usize = 64;

const ED_PUBLIC: usize = 32;
const ED_SIGNATURE: usize = 64;
const DSA_PUBLIC: usize = 1952;
const DSA_SIGNATURE: usize = 3309;
const PUBLIC_LEN: usize = ED_PUBLIC + DSA_PUBLIC;
/// Signature hybride, clé publique comprise :
/// `Ed25519 (32) ‖ ML-DSA-65 (1 952) ‖ signature Ed25519 (64) ‖ signature ML-DSA-65 (3 309)`.
pub const SIGNATURE_LEN: usize = PUBLIC_LEN + ED_SIGNATURE + DSA_SIGNATURE;
/// `key_algorithm` du mode hybride, seul accepté.
pub const KEY_ALGORITHM_HYBRID: u8 = 2;

const fn fail(operation: &'static str) -> CoreError {
    CoreError::PostQuantum { operation }
}

// ------------------------------------------------------------------ ML-KEM

/// Clé et contexte AWS-LC, libérés à la sortie.
struct Key(*mut sys::EVP_PKEY);
struct Ctx(*mut sys::EVP_PKEY_CTX);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: pointeur rendu par AWS-LC, possédé ici, libéré une fois.
        unsafe { sys::EVP_PKEY_free(self.0) }
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: idem.
        unsafe { sys::EVP_PKEY_CTX_free(self.0) }
    }
}

impl Key {
    fn context(&self) -> Result<Ctx, CoreError> {
        // SAFETY: clé valide ; le contexte prend sa propre référence.
        let c = unsafe { sys::EVP_PKEY_CTX_new(self.0, std::ptr::null_mut()) };
        if c.is_null() { Err(fail("contexte ML-KEM")) } else { Ok(Ctx(c)) }
    }
}

/// Clé ML-KEM-768 du Nœud, tirée de `priv_node` : graine `d ‖ z` (FIPS 203).
fn node_kem_key(priv_node: &[u8; 32]) -> Result<Key, CoreError> {
    let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
    for (i, half) in seed.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        half.copy_from_slice(&*Zeroizing::new(kdf(priv_node, labels::KEM_KEYGEN, &[], &[&[i as u8]])?));
    }
    // SAFETY: contexte vérifié non nul avant usage ; `seed` fait la longueur
    // annoncée ; `key` n'est lu qu'en cas de succès.
    unsafe {
        let ctx = Ctx(sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_KEM, std::ptr::null_mut()));
        let mut key = std::ptr::null_mut();
        let mut len = seed.len();
        if ctx.0.is_null()
            || sys::EVP_PKEY_CTX_kem_set_params(ctx.0, sys::NID_MLKEM768) != 1
            || sys::EVP_PKEY_keygen_init(ctx.0) != 1
            || sys::EVP_PKEY_keygen_deterministic(ctx.0, &mut key, seed.as_ptr(), &mut len) != 1
            || key.is_null()
        {
            return Err(fail("clé ML-KEM"));
        }
        Ok(Key(key))
    }
}

/// Clé publique ML-KEM-768 du Nœud, à publier avec son identité.
pub fn node_kem_public(priv_node: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
    let key = node_kem_key(priv_node)?;
    let (mut out, mut len) = (vec![0u8; KEM_PUBLIC_LEN], KEM_PUBLIC_LEN);
    // SAFETY: `out` a la capacité annoncée par `len`.
    let ok = unsafe { sys::EVP_PKEY_get_raw_public_key(key.0, out.as_mut_ptr(), &mut len) } == 1;
    if ok && len == KEM_PUBLIC_LEN { Ok(out) } else { Err(fail("clé publique ML-KEM")) }
}

/// Clé publique ML-KEM-768 de l'Utilisateur, remise à ses contacts
/// (`protocols.partage#code-de-contact`). Même dérivation que celle du Nœud,
/// depuis `priv_user` : retrouvée avec la phrase.
pub fn user_kem_public(priv_user: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
    node_kem_public(priv_user)
}

/// Côté Connecteur : `(kem_ciphertext, secret)`. L'aléa d'encapsulation est
/// dérivé de `priv_user`, du sel et de la clé du Nœud : le Connecteur retrouve
/// le même secret à tout moment, sans rien conserver.
fn encapsulate(priv_user: &[u8; 32], node_kem: &[u8], salt: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CoreError> {
    encapsulate_with(node_kem, &Zeroizing::new(kdf(priv_user, labels::KEM_ENCAPS, salt, &[node_kem])?))
}

/// `(kem_ciphertext, secret)` pour la clé publique `public`, avec l'aléa
/// `coins`, à ne jamais réutiliser pour une autre clé.
pub(crate) fn encapsulate_with(public: &[u8], coins: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CoreError> {
    if public.len() != KEM_PUBLIC_LEN {
        return Err(CoreError::InvalidKeyLength { expected: KEM_PUBLIC_LEN, got: public.len() });
    }
    // SAFETY: longueur de `public` contrôlée ci-dessus ; pointeur vérifié.
    let key = unsafe { sys::EVP_PKEY_kem_new_raw_public_key(sys::NID_MLKEM768, public.as_ptr(), public.len()) };
    if key.is_null() {
        return Err(fail("clé publique ML-KEM"));
    }
    let key = Key(key);
    let ctx = key.context()?;
    let mut ct = vec![0u8; KEM_CIPHERTEXT_LEN];
    let mut ss = Zeroizing::new([0u8; 32]);
    let (mut ct_len, mut ss_len, mut coins_len) = (ct.len(), ss.len(), coins.len());
    // SAFETY: tampons de la capacité annoncée ; contexte valide.
    let ok = unsafe {
        sys::EVP_PKEY_encapsulate_deterministic(
            ctx.0, ct.as_mut_ptr(), &mut ct_len, ss.as_mut_ptr(), &mut ss_len, coins.as_ptr(), &mut coins_len,
        )
    } == 1;
    if ok && ct_len == KEM_CIPHERTEXT_LEN && ss_len == 32 { Ok((ct, ss)) } else { Err(fail("encapsulation ML-KEM")) }
}

pub(crate) fn decapsulate(priv_node: &[u8; 32], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if ct.len() != KEM_CIPHERTEXT_LEN {
        return Err(CoreError::InvalidKeyLength { expected: KEM_CIPHERTEXT_LEN, got: ct.len() });
    }
    let key = node_kem_key(priv_node)?;
    let ctx = key.context()?;
    let mut ss = Zeroizing::new([0u8; 32]);
    let mut len = ss.len();
    // SAFETY: tampons de la capacité annoncée ; AWS-LC ne modifie pas `ct`.
    let ok = unsafe { sys::EVP_PKEY_decapsulate(ctx.0, ss.as_mut_ptr(), &mut len, ct.as_ptr().cast_mut(), ct.len()) } == 1;
    if ok && len == 32 { Ok(ss) } else { Err(fail("décapsulation ML-KEM")) }
}

// ---------------------------------------------------------------- K_attach

/// Les deux secrets concaténés ; clé du Nœud, chiffré et clé de signature de
/// l'Utilisateur liés au résultat.
fn combine(
    classic: &[u8; 32],
    pq: &[u8; 32],
    salt: &[u8],
    node_kem: &[u8],
    ct: &[u8],
    signer: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classic);
    ikm[32..].copy_from_slice(pq);
    kdf(&*ikm, labels::ATTACH_HYBRID, salt, &[node_kem, ct, signer])
}

/// `(K_attach, kem_ciphertext, signer)`, voir [`attach_as_user`].
pub type UserAttachment = ([u8; 32], Vec<u8>, [u8; 32]);

/// `K_attach` hybride côté Connecteur : `(K_attach, kem_ciphertext, signer)`,
/// les deux derniers étant remis au Nœud à l'attachement.
pub fn attach_as_user(
    priv_user: &[u8; 32],
    pub_node: &[u8; 32],
    node_kem: &[u8],
    salt: &[u8],
) -> Result<UserAttachment, CoreError> {
    let (ct, pq) = encapsulate(priv_user, node_kem, salt)?;
    let signer = signer_id(priv_user)?;
    let k = combine(&*shared_secret(priv_user, pub_node)?, &pq, salt, node_kem, &ct, &signer)?;
    Ok((k, ct, signer))
}

/// `K_attach` hybride côté Nœud, à tout moment, sans échange.
pub fn attach_as_node(
    priv_node: &[u8; 32],
    pub_user: &[u8; 32],
    kem_ciphertext: &[u8],
    signer: &[u8; 32],
    salt: &[u8],
) -> Result<[u8; 32], CoreError> {
    let pq = decapsulate(priv_node, kem_ciphertext)?;
    combine(&*shared_secret(priv_node, pub_user)?, &pq, salt, &node_kem_public(priv_node)?, kem_ciphertext, signer)
}

// -------------------------------------------------------------- Signatures

fn dsa_key(seed: &[u8; 32]) -> Result<PqdsaKeyPair, CoreError> {
    let s = Zeroizing::new(kdf(seed, labels::MLDSA_KEYGEN, &[], &[])?);
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &*s).map_err(|_| fail("clé ML-DSA"))
}

fn public_key(ed: &SigningKey, dsa: &PqdsaKeyPair) -> Vec<u8> {
    [&ed.verifying_key().to_bytes()[..], dsa.public_key().as_ref()].concat()
}

/// Identifiant d'une clé hybride : `SHA-256(0x02 ‖ Ed25519 ‖ ML-DSA-65)`.
fn fingerprint(public: &[u8]) -> [u8; 32] {
    hash_sha256(&[&[KEY_ALGORITHM_HYBRID], public].concat())
}

/// Identifiant (32 octets) de la clé de signature tirée de `seed`. Il engage
/// les deux clés publiques : c'est lui qui est publié et comparé.
pub fn signer_id(seed: &[u8; 32]) -> Result<[u8; 32], CoreError> {
    Ok(fingerprint(&public_key(&SigningKey::from_bytes(seed), &dsa_key(seed)?)))
}

/// Signe `message` avec les deux algorithmes ; la clé publique est jointe.
pub fn sign(seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, CoreError> {
    let (ed, dsa) = (SigningKey::from_bytes(seed), dsa_key(seed)?);
    let mut out = public_key(&ed, &dsa);
    out.extend_from_slice(&ed.sign(message).to_bytes());
    let mut sig = vec![0u8; DSA_SIGNATURE];
    let n = dsa.sign(message, &mut sig).map_err(|_| fail("signature ML-DSA"))?;
    if n != DSA_SIGNATURE {
        return Err(fail("signature ML-DSA"));
    }
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Vérifie que la clé jointe est celle de `id`, puis les **deux** signatures.
pub fn verify(id: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
    match signer_of(signature) {
        Some(s) if s == *id => check(message, signature),
        _ => Err(CoreError::HybridSignature),
    }
}

/// Signature d'une **identité** (`node_id`, `user_id`), connue par sa seule clé
/// Ed25519 : la clé Ed25519 jointe est celle de l'identité et les **deux**
/// signatures sont valides. Rend l'identifiant de la clé hybride, à comparer à
/// celui retenu au premier contact.
pub fn verify_identity(identity: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<[u8; 32], CoreError> {
    let signer = signer_of(signature).ok_or(CoreError::HybridSignature)?;
    if signature[..ED_PUBLIC] != identity[..] {
        return Err(CoreError::HybridSignature);
    }
    check(message, signature)?;
    Ok(signer)
}

/// Identifiant de la clé jointe à `signature`, **non vérifiée** ; `None` si la
/// longueur est fausse.
pub fn signer_of(signature: &[u8]) -> Option<[u8; 32]> {
    (signature.len() == SIGNATURE_LEN).then(|| fingerprint(&signature[..PUBLIC_LEN]))
}

/// Les deux signatures, par la clé jointe (longueur déjà contrôlée).
fn check(message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
    const BAD: CoreError = CoreError::HybridSignature;
    let (public, signature) = signature.split_at(PUBLIC_LEN);
    let (ed_pub, dsa_pub) = public.split_at(ED_PUBLIC);
    let (ed_sig, dsa_sig) = signature.split_at(ED_SIGNATURE);
    let key = VerifyingKey::from_bytes(ed_pub.try_into().map_err(|_| BAD)?).map_err(|_| BAD)?;
    let ed_sig = Signature::from_slice(ed_sig).map_err(|_| BAD)?;
    key.verify_strict(message, &ed_sig).map_err(|_| BAD)?;
    UnparsedPublicKey::new(&ML_DSA_65, dsa_pub).verify(message, dsa_sig).map_err(|_| BAD)
}
