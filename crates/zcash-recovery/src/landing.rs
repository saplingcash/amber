//! Landing on a Bonsai public key (DESIGN.md section 8).
//!
//! When the network has enabled a Bonsai output type, a claim's destination
//! is a Bonsai public key. The 32-byte `dest` in the claim's commitment is the
//! hash of a landing descriptor that names the Bonsai profile by its key label
//! and the SHA-512 of its parameter block, as Bonsai's specification defines
//! them (docs/spec.md, section 4, of github.com/valargroup/bonsai). A change
//! of any Bonsai parameter or label changes the descriptor, so a destination
//! made for one profile is refused under another, never reinterpreted.
//!
//! Descriptor, version 1:
//! `kind (1, 0x02) || len(key_label) (1) || key_label || SHA-512(P) (64) || S || PK.root (40)`.
//! For ZPQ-SHA2-160 with key label `ZPQ-SHA2-160/key/v4` it is 125 bytes.

use sha2::{Digest, Sha512};

use crate::hash::{blake2b_256, PERS_LANDING};
use crate::Error;

/// Descriptor kind byte for a Bonsai landing.
pub const KIND_BONSAI: u8 = 0x02;

/// Size of a Bonsai public key: the public seed S followed by PK.root.
pub const BONSAI_PUBLIC_KEY_SIZE: usize = 40;

/// A Bonsai profile, named the way its key derivation names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BonsaiProfile {
    /// The ASCII key label, which Bonsai changes with any change to the
    /// construction that the parameter block does not describe.
    pub key_label: &'static [u8],
    /// SHA-512 of the profile's parameter block P.
    pub param_hash: [u8; 64],
}

/// ZPQ-SHA2-160 as specified at commit 1459046f of github.com/valargroup/bonsai.
pub const ZPQ_SHA2_160_V4: BonsaiProfile = BonsaiProfile {
    key_label: b"ZPQ-SHA2-160/key/v4",
    param_hash: [
        0x30, 0x51, 0xb2, 0x00, 0xdb, 0x3e, 0xff, 0x5d, 0x18, 0x29, 0xd1, 0x83, 0xa9, 0x81, 0xb7,
        0xf6, 0x50, 0x8f, 0x8c, 0x86, 0x95, 0x9d, 0x55, 0x3b, 0x00, 0x62, 0x4b, 0x33, 0x7f, 0x8f,
        0x44, 0x98, 0xe7, 0xb4, 0xdc, 0xb1, 0x87, 0x10, 0x1a, 0xd3, 0xee, 0x00, 0xc6, 0x28, 0x8f,
        0x80, 0xa5, 0x27, 0x38, 0x42, 0x0a, 0x54, 0xfb, 0x11, 0x81, 0xa4, 0xac, 0xf7, 0x6a, 0x9c,
        0xed, 0xaf, 0x1f, 0x10,
    ],
};

/// The 167-byte parameter block P of ZPQ-SHA2-160, built from the table in
/// Bonsai's specification (section 4). Its SHA-512 is
/// `ZPQ_SHA2_160_V4.param_hash`.
pub fn zpq_sha2_160_parameter_block() -> Vec<u8> {
    let mut p = Vec::with_capacity(167);
    for v in [20u32, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    for label in [
        &b"ZPQ-SHA2-160/FORS/v4"[..],
        b"ZPQ-SHA2-160/DGST/v1",
        b"ZPQ-SHA2-160/WOTS/v1",
        b"ZPQ-SHA2-160/pruned-node/v3",
    ] {
        p.extend_from_slice(&(label.len() as u32).to_be_bytes());
        p.extend_from_slice(label);
    }
    p
}

/// SHA-512 of a parameter block.
pub fn parameter_hash(block: &[u8]) -> [u8; 64] {
    Sha512::digest(block).into()
}

/// The landing descriptor for a Bonsai public key under a profile.
pub fn bonsai_descriptor(
    profile: &BonsaiProfile,
    public: &[u8; BONSAI_PUBLIC_KEY_SIZE],
) -> Vec<u8> {
    let label = profile.key_label;
    assert!(label.len() <= u8::MAX as usize, "key label too long");
    let mut d = Vec::with_capacity(2 + label.len() + 64 + BONSAI_PUBLIC_KEY_SIZE);
    d.push(KIND_BONSAI);
    d.push(label.len() as u8);
    d.extend_from_slice(label);
    d.extend_from_slice(&profile.param_hash);
    d.extend_from_slice(public);
    d
}

/// The claim destination for a landing descriptor.
pub fn dest_for_descriptor(descriptor: &[u8]) -> [u8; 32] {
    blake2b_256(PERS_LANDING, &[descriptor])
}

/// The claim destination for a Bonsai public key under a profile.
pub fn bonsai_dest(profile: &BonsaiProfile, public: &[u8; BONSAI_PUBLIC_KEY_SIZE]) -> [u8; 32] {
    dest_for_descriptor(&bonsai_descriptor(profile, public))
}

/// Checks a revealed landing descriptor against a claim's `dest` and the
/// Bonsai profile the network has enabled, and returns the Bonsai public key
/// the landing output pays.
pub fn check_bonsai_landing(
    dest: &[u8; 32],
    descriptor: &[u8],
    enabled: &BonsaiProfile,
) -> Result<[u8; BONSAI_PUBLIC_KEY_SIZE], Error> {
    if &dest_for_descriptor(descriptor) != dest {
        return Err(Error::AnchorMismatch);
    }
    let label = enabled.key_label;
    let expected_len = 2 + label.len() + 64 + BONSAI_PUBLIC_KEY_SIZE;
    if descriptor.len() != expected_len
        || descriptor[0] != KIND_BONSAI
        || descriptor[1] as usize != label.len()
        || &descriptor[2..2 + label.len()] != label
        || descriptor[2 + label.len()..2 + label.len() + 64] != enabled.param_hash
    {
        return Err(Error::InvalidLanding);
    }
    Ok(descriptor[expected_len - BONSAI_PUBLIC_KEY_SIZE..]
        .try_into()
        .expect("length checked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bonsai_landing_binds_the_profile_and_the_key() {
        let block = zpq_sha2_160_parameter_block();
        assert_eq!(block.len(), 167);
        assert_eq!(parameter_hash(&block), ZPQ_SHA2_160_V4.param_hash);

        let pk = [7u8; BONSAI_PUBLIC_KEY_SIZE];
        let d = bonsai_descriptor(&ZPQ_SHA2_160_V4, &pk);
        assert_eq!(d.len(), 125);
        let dest = bonsai_dest(&ZPQ_SHA2_160_V4, &pk);
        assert_eq!(check_bonsai_landing(&dest, &d, &ZPQ_SHA2_160_V4), Ok(pk));

        // Another key, or a descriptor that does not hash to dest.
        let other = bonsai_descriptor(&ZPQ_SHA2_160_V4, &[8u8; BONSAI_PUBLIC_KEY_SIZE]);
        assert_eq!(
            check_bonsai_landing(&dest, &other, &ZPQ_SHA2_160_V4),
            Err(Error::AnchorMismatch)
        );

        // A retuned parameter block or a new key label on Bonsai's side.
        let mut retuned_block = block.clone();
        retuned_block[55] = 233; // digit sum
        let retuned = BonsaiProfile {
            key_label: ZPQ_SHA2_160_V4.key_label,
            param_hash: parameter_hash(&retuned_block),
        };
        let relabeled = BonsaiProfile {
            key_label: b"ZPQ-SHA2-160/key/v5",
            param_hash: ZPQ_SHA2_160_V4.param_hash,
        };
        for enabled in [retuned, relabeled] {
            assert_eq!(
                check_bonsai_landing(&dest, &d, &enabled),
                Err(Error::InvalidLanding)
            );
            let d2 = bonsai_descriptor(&enabled, &pk);
            assert_ne!(dest_for_descriptor(&d2), dest);
            assert_eq!(
                check_bonsai_landing(&dest_for_descriptor(&d2), &d2, &ZPQ_SHA2_160_V4),
                Err(Error::InvalidLanding)
            );
        }

        // A wrong kind byte or a truncated descriptor.
        let mut wrong_kind = d.clone();
        wrong_kind[0] = 0x01;
        let truncated = &d[..d.len() - 1];
        for bad in [&wrong_kind[..], truncated] {
            assert_eq!(
                check_bonsai_landing(&dest_for_descriptor(bad), bad, &ZPQ_SHA2_160_V4),
                Err(Error::InvalidLanding)
            );
        }
    }
}
