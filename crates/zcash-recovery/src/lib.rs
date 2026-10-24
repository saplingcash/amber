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
    /// Maximum number of claimed coins per block.
    pub max_claimed_coins_per_block: u32,
    /// Consensus claim fee per claimed coin, in zatoshis.
    pub claim_fee_per_coin: u64,
    /// Consensus claim fee per byte of claim data, in zatoshis.
    pub claim_fee_per_byte: u64,
}

impl Params {
    /// The values proposed in the design, for 25-second blocks.
    pub const PROPOSED: Params = Params {
        commit_depth: 1440,
        dispute_window: 103_680,
        max_claimed_coins_per_block: 2000,
        claim_fee_per_coin: 5000,
        claim_fee_per_byte: 1,
    };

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
}
