//! Recovery rules for every kind of ZEC after a discrete logarithm break.
//!
//! This crate implements the stateless checks described in `docs/DESIGN.md`:
//! recovery commitments and key tags, open recovery checks for Ironwood notes
//! and transparent outputs, the pre-switch registry format, pay to
//! post-quantum key hash (P2PQ) landing outputs, and the canary trigger.
//!
//! Chain state (which commitments exist, which coins are spent or claimed,
//! dispute windows and turnstiles) lives in the `recovery-lab` crate.
//!
//! This is research code. It is not audited and must not be used with real funds.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod anchor;
pub mod canary;
pub mod hash;
pub mod ironwood;
pub mod landing;
pub mod p2pq;
pub mod registry;
pub mod transparent;

pub use anchor::{Anchor, AnchorClass, Terms};

/// Consensus parameters of the recovery rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Params {
    /// Minimum depth of a recovery commitment below the claim that opens it.
    pub commit_depth: u32,
    /// Maturity of pending claims backed by class R or class P anchors.
    pub dispute_window: u32,
    /// Maximum number of transparent outputs claimed per block.
    pub max_transparent_coins_per_block: u32,
    /// Maximum number of shielded notes (Ironwood, or Orchard through a type N
    /// registration) claimed per block. Each costs an open check of about 2 ms.
    pub max_shielded_notes_per_block: u32,
    /// Maximum bytes of claim data per block.
    pub max_claim_bytes_per_block: u32,
    /// Maximum commitments per block in stamped (fee free) bundles.
    pub max_stamped_commitments_per_block: u32,
    /// A stamp hash, read as a little-endian integer, must be below
    /// `2^stamp_target_log2`.
    pub stamp_target_log2: u32,
    /// Consensus claim fee per claimed coin, in zatoshis.
    pub claim_fee_per_coin: u64,
    /// Consensus claim fee per byte of claim data, in zatoshis.
    pub claim_fee_per_byte: u64,
    /// The first claim window after the switch, in blocks. Every shielded
    /// claim made in it settles together at its end, so claiming early gains
    /// nothing.
    pub claim_window: u32,
    /// Length of each later settlement epoch, in blocks. Later epochs share
    /// out only what the first window left.
    pub settlement_epoch: u32,
    /// Notes created at least this many blocks before the switch form the
    /// senior tier at settlement.
    pub senior_age: u32,
}

impl Params {
    /// The values proposed in the design, for 25-second blocks (3,456 a day):
    /// a 10 hour commitment depth, a 30 day dispute window and settlement
    /// epoch, a 180 day first claim window and a one year senior age.
    pub const PROPOSED: Params = Params {
        commit_depth: 1440,
        dispute_window: 103_680,
        max_transparent_coins_per_block: 2000,
        max_shielded_notes_per_block: 200,
        max_claim_bytes_per_block: 500_000,
        max_stamped_commitments_per_block: 2000,
        stamp_target_log2: crate::hash::STAMP_TARGET_LOG2,
        claim_fee_per_coin: 5000,
        claim_fee_per_byte: 1,
        claim_window: 622_080,
        settlement_epoch: 103_680,
        senior_age: 1_261_440,
    };

    /// The settlement epoch of a shielded claim that becomes ready (passes
    /// the commitment depth) `blocks_after_switch` blocks after the switch.
    /// Epoch 0 is the first claim window.
    pub fn settlement_epoch_of(&self, blocks_after_switch: u32) -> u32 {
        if blocks_after_switch < self.claim_window {
            0
        } else {
            1 + (blocks_after_switch - self.claim_window) / self.settlement_epoch
        }
    }

    /// The number of blocks after the switch at which `epoch` settles.
    pub fn settlement_offset(&self, epoch: u32) -> u32 {
        self.claim_window + epoch * self.settlement_epoch
    }

    /// The maturity of a claim backed by an anchor of the given class.
    pub fn maturity(&self, class: AnchorClass) -> u32 {
        match class {
            AnchorClass::Secret => self.commit_depth,
            AnchorClass::Registered | AnchorClass::Preimage => self.dispute_window,
        }
    }
}

/// Errors from the recovery checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A key is not valid for its curve or scheme.
    #[error("invalid key")]
    InvalidKey,
    /// A note opening is malformed.
    #[error("invalid note opening")]
    InvalidOpening,
    /// A derivation path is malformed.
    #[error("invalid derivation path")]
    InvalidPath,
    /// The anchor does not lead to the claimed coin.
    #[error("anchor does not match the claimed coin")]
    AnchorMismatch,
    /// A signature does not verify.
    #[error("invalid signature")]
    Signature,
    /// A canary does not verify.
    #[error("invalid canary")]
    InvalidCanary,
    /// A landing descriptor is malformed or names a landing the network has not enabled.
    #[error("invalid landing")]
    InvalidLanding,
}
