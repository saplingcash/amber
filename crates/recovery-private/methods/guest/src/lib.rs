//! Shared code for the private recovery guests: the same personalized hashes
//! and BIP 32 derivation as the `zcash-recovery` crate, kept small for the zkVM.

#![forbid(unsafe_code)]

use blake2b_simd::Params;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{NonZeroScalar, ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};

/// Personalization for key tags (same as `zcash_recovery::hash::PERS_KEY_TAG`).
pub const PERS_KEY_TAG: &[u8; 16] = b"ZcashRecov_KeyTg";
/// Personalization for Merkle nodes (same as `zcash_recovery::hash::PERS_MERKLE`).
pub const PERS_MERKLE: &[u8; 16] = b"ZcashRecov_Merkl";
/// Personalization for rehashed Ironwood tree leaves (same as `zcash_recovery::hash::PERS_IRONWOOD_LEAF`).
pub const PERS_IRONWOOD_LEAF: &[u8; 16] = b"ZcashRecov_IwLea";
/// BIP 32 hardened offset.
pub const HARDENED: u32 = 0x8000_0000;

/// Personalized BLAKE2b-256.
pub fn blake2b_256(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut st = Params::new().hash_length(32).personal(personal).to_state();
    for p in parts {
        st.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(st.finalize().as_bytes());
    out
}

/// Key tag of an anchor: BLAKE2b(KeyTg, type || material).
pub fn key_tag(anchor_type: u8, material: &[u8]) -> [u8; 32] {
    blake2b_256(PERS_KEY_TAG, &[&[anchor_type], material])
}

/// Hash160.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let rip = Ripemd160::digest(Sha256::digest(data));
    let mut out = [0u8; 20];
    out.copy_from_slice(&rip);
    out
}

/// Root from a leaf and a Merkle path built with PERS_MERKLE.
pub fn merkle_root(leaf: &[u8; 32], index: u32, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut node = *leaf;
    let mut i = index;
    for s in siblings {
        node = if i % 2 == 0 {
            blake2b_256(PERS_MERKLE, &[&node, s])
        } else {
            blake2b_256(PERS_MERKLE, &[s, &node])
        };
        i /= 2;
    }
    node
}

/// Compressed secp256k1 public key of a private key. Panics on an invalid key,
/// which makes the proof fail.
pub fn public_key(secret: &[u8; 32]) -> [u8; 33] {
    let s: Scalar = *Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*secret).into()))
        .expect("valid private key");
    let p = (ProjectivePoint::GENERATOR * s)
        .to_affine()
        .to_encoded_point(true);
    p.as_bytes().try_into().expect("33 bytes")
}

/// A BIP 32 extended private key (key, chain code).
#[derive(Clone)]
pub struct Xprv {
    /// Private key.
    pub key: [u8; 32],
    /// Chain code.
    pub chain_code: [u8; 32],
}

impl Xprv {
    /// Master key from a seed.
    pub fn master(seed: &[u8]) -> Self {
        let mut mac = Hmac::<Sha512>::new_from_slice(b"Bitcoin seed").expect("key");
        mac.update(seed);
        let i = mac.finalize().into_bytes();
        Self {
            key: i[..32].try_into().unwrap(),
            chain_code: i[32..].try_into().unwrap(),
        }
    }

    /// CKDpriv.
    pub fn child(&self, index: u32) -> Self {
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.chain_code).expect("key");
        if index >= HARDENED {
            mac.update(&[0u8]);
            mac.update(&self.key);
        } else {
            mac.update(&public_key(&self.key));
        }
        mac.update(&index.to_be_bytes());
        let i = mac.finalize().into_bytes();
        let il: [u8; 32] = i[..32].try_into().unwrap();
        let il = Option::<Scalar>::from(Scalar::from_repr(il.into())).expect("IL below the order");
        let parent = Option::<Scalar>::from(Scalar::from_repr(self.key.into())).expect("valid key");
        let child = il + parent;
        assert!(!bool::from(child.is_zero()), "zero child key");
        Self {
            key: child.to_bytes().into(),
            chain_code: i[32..].try_into().unwrap(),
        }
    }
}
