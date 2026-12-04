//! Personalized hash functions used by the recovery rules.
//!
//! Every hash in this crate has its own 16-byte BLAKE2b personalization, so no
//! value computed for one purpose can be reused for another.

use blake2b_simd::Params;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Personalization for recovery commitments.
pub const PERS_COMMIT: &[u8; 16] = b"ZcashRecov_Commt";
/// Personalization for key tags.
pub const PERS_KEY_TAG: &[u8; 16] = b"ZcashRecov_KeyTg";
/// Personalization for type T registration payloads.
pub const PERS_REG_TRANSPARENT: &[u8; 16] = b"ZcashRecov_RegTr";
/// Personalization for type N registration leaves.
pub const PERS_REG_NOTE: &[u8; 16] = b"ZcashRecov_RegNt";
/// Personalization for P2PQ destinations.
pub const PERS_P2PQ: &[u8; 16] = b"ZcashRecov_P2PQ_";
/// Personalization for landing destinations other than P2PQ (a Bonsai public key).
pub const PERS_LANDING: &[u8; 16] = b"ZcashRecov_PQLnd";
/// Personalization for Merkle tree nodes over commitments.
pub const PERS_MERKLE: &[u8; 16] = b"ZcashRecov_Merkl";
/// Personalization for proof of work stamps on fee free commitment bundles.
pub const PERS_STAMP: &[u8; 16] = b"ZcashRecov_Stamp";
/// Personalization for leaves of the rehashed Ironwood commitment tree.
pub const PERS_IRONWOOD_LEAF: &[u8; 16] = b"ZcashRecov_IwLea";

/// A leaf of the rehashed Ironwood commitment tree: it binds rho as well as
/// the extracted commitment, as ZIP 2005 suggests, so duplicate commitments
/// for the same note cannot collide.
pub fn ironwood_leaf(rho: &[u8; 32], cmx: &[u8; 32]) -> [u8; 32] {
    blake2b_256(PERS_IRONWOOD_LEAF, &[rho, cmx])
}

/// The proposed stamp target as a power of two: a stamp hash, read as a
/// little-endian integer, must be below `2^STAMP_TARGET_LOG2`.
pub const STAMP_TARGET_LOG2: u32 = 232;

/// The stamp hash of a fee free commitment bundle, where `body` is
/// flags || nItems || items.
pub fn stamp_hash(body: &[u8], stamp: &[u8; 32]) -> [u8; 32] {
    blake2b_256(PERS_STAMP, &[body, stamp])
}

/// Whether a hash, read as a little-endian integer, is below `2^target_log2`.
pub fn below_power_of_two(hash: &[u8; 32], target_log2: u32) -> bool {
    if target_log2 >= 256 {
        return true;
    }
    let byte = (target_log2 / 8) as usize;
    let bits = target_log2 % 8;
    hash[byte + 1..].iter().all(|&b| b == 0) && hash[byte] < (1u8 << bits)
}

/// Whether `stamp` is a valid proof of work stamp for `body`.
pub fn stamp_valid(body: &[u8], stamp: &[u8; 32], target_log2: u32) -> bool {
    below_power_of_two(&stamp_hash(body, stamp), target_log2)
}

/// Finds a stamp by counting in its first eight bytes.
pub fn find_stamp(body: &[u8], target_log2: u32) -> [u8; 32] {
    let mut stamp = [0u8; 32];
    for nonce in 0u64.. {
        stamp[..8].copy_from_slice(&nonce.to_le_bytes());
        if stamp_valid(body, &stamp, target_log2) {
            return stamp;
        }
    }
    unreachable!()
}

/// BLAKE2b-256 with a 16-byte personalization over the concatenation of `parts`.
pub fn blake2b_256(personalization: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Params::new()
        .hash_length(32)
        .personal(personalization)
        .to_state();
    for part in parts {
        state.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(state.finalize().as_bytes());
    out
}

/// Hash160, as used by transparent addresses: RIPEMD-160 of SHA-256.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let rip = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&rip);
    out
}

/// BLAKE2b Merkle root over 32-byte leaves.
///
/// An odd node at any level is paired with itself. An empty list has the
/// all-zero root.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
                blake2b_256(PERS_MERKLE, &[&pair[0], right])
            })
            .collect();
    }
    level[0]
}

/// A Merkle path from a leaf to the root built by [`merkle_root`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MerklePath {
    /// Index of the leaf.
    pub index: u32,
    /// Sibling hashes from the leaf level upward.
    pub siblings: Vec<[u8; 32]>,
}

/// Builds the Merkle path for `index` in `leaves`.
pub fn merkle_path(leaves: &[[u8; 32]], index: usize) -> Option<MerklePath> {
    if index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut i = index;
    while level.len() > 1 {
        let sibling = if i.is_multiple_of(2) {
            *level.get(i + 1).unwrap_or(&level[i])
        } else {
            level[i - 1]
        };
        siblings.push(sibling);
        level = level
            .chunks(2)
            .map(|pair| {
                let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
                blake2b_256(PERS_MERKLE, &[&pair[0], right])
            })
            .collect();
        i /= 2;
    }
    Some(MerklePath {
        index: index as u32,
        siblings,
    })
}

/// Recomputes a root from a leaf and its path.
pub fn merkle_root_from_path(leaf: &[u8; 32], path: &MerklePath) -> [u8; 32] {
    let mut node = *leaf;
    let mut i = path.index;
    for sibling in &path.siblings {
        node = if i.is_multiple_of(2) {
            blake2b_256(PERS_MERKLE, &[&node, sibling])
        } else {
            blake2b_256(PERS_MERKLE, &[sibling, &node])
        };
        i /= 2;
    }
    node
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personalizations_are_sixteen_bytes_and_distinct() {
        let all = [
            PERS_COMMIT,
            PERS_KEY_TAG,
            PERS_REG_TRANSPARENT,
            PERS_REG_NOTE,
            PERS_P2PQ,
            PERS_LANDING,
            PERS_MERKLE,
            PERS_STAMP,
            PERS_IRONWOOD_LEAF,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn hash160_matches_known_vector() {
        // Hash160 of the compressed generator point of secp256k1.
        let g = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap();
        assert_eq!(
            hex::encode(hash160(&g)),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    #[test]
    fn stamps_meet_their_target() {
        let mut h = [0u8; 32];
        assert!(below_power_of_two(&h, 232));
        h[28] = 0xff;
        assert!(below_power_of_two(&h, 232));
        h[29] = 1;
        assert!(!below_power_of_two(&h, 232));
        let mut h = [0u8; 32];
        h[29] = 0x0f;
        assert!(below_power_of_two(&h, 236));
        h[29] = 0x10;
        assert!(!below_power_of_two(&h, 236));

        let body = [0x01u8, 0x01, 0x5a, 0x5a];
        let stamp = find_stamp(&body, 244);
        assert!(stamp_valid(&body, &stamp, 244));
        assert!(below_power_of_two(&stamp_hash(&body, &stamp), 244));
    }

    #[test]
    fn merkle_paths_verify() {
        let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();
        let root = merkle_root(&leaves);
        for i in 0..leaves.len() {
            let path = merkle_path(&leaves, i).unwrap();
            assert_eq!(merkle_root_from_path(&leaves[i], &path), root);
        }
        let path = merkle_path(&leaves, 2).unwrap();
        assert_ne!(merkle_root_from_path(&leaves[3], &path), root);
    }
}
