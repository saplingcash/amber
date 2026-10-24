//! Anchors, anchor classes, recovery commitments and key tags.

use crate::hash::{blake2b_256, PERS_COMMIT, PERS_KEY_TAG};

/// The strength of an anchor. Stronger anchors win disputes over the same coin.
///
/// The ordering of the variants is the ordering of strength.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum AnchorClass {
    /// Knowledge of a public key or script that never appeared on chain.
    Preimage = 1,
    /// A registration made before the switch, authenticated by a spend.
    Registered = 2,
    /// Knowledge of a secret that maps to the funds only through hashes.
    Secret = 3,
}

/// An anchor revealed in an open claim.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Anchor {
    /// An Orchard-protocol spending key `sk` (the `use_qsk = false` branch of ZIP 2005).
    IronwoodSk([u8; 32]),
    /// The BIP 32 extended private key at the hardened node m/44'/133'.
    TransparentHd {
        /// Private key at m/44'/133'.
        key: [u8; 32],
        /// Chain code at m/44'/133'.
        chain_code: [u8; 32],
    },
    /// A public key encoding or redeem script never revealed on chain.
    TransparentPreimage(Vec<u8>),
}

impl Anchor {
    /// One byte identifying the anchor type in commitments and key tags.
    pub fn type_byte(&self) -> u8 {
        match self {
            Anchor::IronwoodSk(_) => 0x01,
            Anchor::TransparentHd { .. } => 0x02,
            Anchor::TransparentPreimage(_) => 0x03,
        }
    }

    /// The anchor class.
    pub fn class(&self) -> AnchorClass {
        match self {
            Anchor::IronwoodSk(_) | Anchor::TransparentHd { .. } => AnchorClass::Secret,
            Anchor::TransparentPreimage(_) => AnchorClass::Preimage,
        }
    }

    /// The canonical encoding of the anchor material.
    pub fn material(&self) -> Vec<u8> {
        match self {
            Anchor::IronwoodSk(sk) => sk.to_vec(),
            Anchor::TransparentHd { key, chain_code } => {
                let mut v = Vec::with_capacity(64);
                v.extend_from_slice(key);
                v.extend_from_slice(chain_code);
                v
            }
            Anchor::TransparentPreimage(s) => s.clone(),
        }
    }

    /// The key tag: a public identifier of the anchor that reveals nothing
    /// about it until the anchor itself is revealed.
    pub fn key_tag(&self) -> [u8; 32] {
        blake2b_256(PERS_KEY_TAG, &[&[self.type_byte()], &self.material()])
    }

    /// The recovery commitment to this anchor, a destination and a salt.
    pub fn commitment(&self, dest: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
        let material = self.material();
        let len = (material.len() as u32).to_le_bytes();
        blake2b_256(
            PERS_COMMIT,
            &[&[self.type_byte()], &len, &material, dest, salt],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_ordered_by_strength() {
        assert!(AnchorClass::Secret > AnchorClass::Registered);
        assert!(AnchorClass::Registered > AnchorClass::Preimage);
    }

    #[test]
    fn commitments_bind_every_input() {
        let a = Anchor::IronwoodSk([1; 32]);
        let base = a.commitment(&[2; 32], &[3; 32]);
        assert_ne!(base, a.commitment(&[9; 32], &[3; 32]));
        assert_ne!(base, a.commitment(&[2; 32], &[9; 32]));
        assert_ne!(
            base,
            Anchor::IronwoodSk([4; 32]).commitment(&[2; 32], &[3; 32])
        );
        // Same material under another anchor type gives another commitment.
        let p = Anchor::TransparentPreimage(vec![1; 32]);
        assert_ne!(base, p.commitment(&[2; 32], &[3; 32]));
        assert_ne!(a.key_tag(), p.key_tag());
    }
}
