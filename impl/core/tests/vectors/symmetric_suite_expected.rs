// FICHIER GÉNÉRÉ — gen_symmetric_suite_vectors.py (bibliothèque `cryptography`).
// NE PAS ÉDITER À LA MAIN. Régénérer, depuis la racine du dépôt :
//     python impl/core/tests/vectors/gen_symmetric_suite_vectors.py
//
// Valeurs calculées par une bibliothèque indépendante du code testé.
// Fixtures d'entrée : FX_* ; valeurs attendues : *_HEX.
#[allow(dead_code)]
mod generated {
    pub const FX_SECRET_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    pub const FX_MASTER_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    pub const FX_ENC_SALT_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    pub const FX_NODE_SALT_HEX: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    pub const FX_ATTACH_SALT_HEX: &str = "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
    pub const FX_K_ATTACH_HEX: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    pub const FX_PRIV_USER_HEX: &str = "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f";
    pub const FX_PUB_USER_HEX: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    pub const FX_PRIV_NODE_HEX: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
    pub const FX_PROTO_HEADER_HEX: &str = "0001";
    pub const FX_WRAP_PLAINTEXT_HEX: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    pub const FX_BLOCK_NONCE_HEX: &str = "e0e1e2e3e4e5e6e7e8e9eaeb";
    pub const FX_X25519_PRIV_HEX: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    pub const FX_X25519_PUB_HEX: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    pub const FX_BLOCK_INDEX: u32 = 7;
    pub const FX_BLOCK_PREFIX: &[u8] = b"contenu de bloc test s3m";
    pub const KDF_GENERIC_HEX: &str = "0a5812cbbec7eaa40aa1fb1e1d770cf47b89e2fa85335453f78d93ae9078a723";
    pub const KDF_GENERIC_SWAPPED_HEX: &str = "449faf0c46b20285e4f3fb3cc6640c3e9de363c2fbd68f9801bbe0a5d7718cfb";
    pub const K_WRAP_HEX: &str = "dc5e39e6cedf4a1ea528db6745621de378647cb5331f0b77f55628559fc9cb41";
    pub const WRAP_CT_HEX: &str = "7534848dfc55a3f18885f98be9498dedb5dcbedaff328b75d41356f98cb9b54804266f4e7dd5ec8bdc5ac2ff321116ba";
    pub const X25519_SHARED_HEX: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    pub const K_ATTACH_HEX: &str = "9ba165bc3dd61e9722fefb7b90e1bd33b54913fcbc1d071446e6e47d2d420968";
    pub const SIG_PRIV_DISPERSAL_HEX: &str = "b6c84ba7b64c50d35c00395930ab703bb315336624170c20cd9767cac5d587a6";
    pub const K_DISPERSAL_CONTENT_HEX: &str = "8f3b6eace5a085bfa378b8eb73f9c54ca55a782f70f0beaae6bf1652fc7e1c1d";
    pub const K_DISPERSAL_BLOCK_HEX: &str = "65fddbfd25d82009b788a6c9dfa4934753bc205930e43f28a9553b062670c05e";
    pub const K_SELF_HEX: &str = "95e7f5bac54b72ff4f8084586eda835005fd64b3fd03e800ad4031dbb8570b63";
    pub const K_NODE_SELF_HEX: &str = "3b44edb205dae6f7ab979905d40cf2d2e072c84bb510c1d018a5e2ebb23006ef";
    pub const USER_DHT_KEY_HEX: &str = "07d9ee7c52509fa1464510bfbf30eba8b43a9b3ac0a3ad42836562cc41c005fd";
    pub const SIG_PRIV_USER_SEED_HEX: &str = "c1b1826a50c818f907848b6961575d23df7005212b48eb86e68b924e0173cbe7";
    pub const K_ELEM_HEX: &str = "acc7ff06ccdba2a78fc5257fe6daa8fb3d9354078fbcc0fc9db2d0e72e6262bc";
    pub const K_BLOCK_HEX: &str = "6774282511390edb09455e302aa3dc97a8727c00c0fadc0460cdd6f92099b9ff";
    pub const K_CHILD_WRAP_HEX: &str = "0adfb5abcb785a2ed11b5553e46b28e0c38084f8ff6da768708de9d1ebdddb5f";
    pub const SHARE_ID_HEX: &str = "0c31a9a2c3a231bc4e8f6073eb405bd10d73d626d368b4176c5eb15294ae2ed6";
    pub const K_SHARE_CONTENT_HEX: &str = "e67946ce01098791e2e4a23212ced84555b39f5394beddf71680e7f8c5551ca1";
    pub const BLOCK_FRAME_SHA256_HEX: &str = "fae3f027c0c7a899f55c5974c3fc8fae6de9a5522ffccae53d98a33123270850";
    pub const BLOCK_FRAME_TAIL_HEX: &str = "a975804ffc9c0395d32f5536a05da9b43fcf60d17d7507a38a8e6486b4eaa30b1bf47627937dbb9dc101d5970541f0a5";
}
#[allow(unused_imports)]
use generated::*;
