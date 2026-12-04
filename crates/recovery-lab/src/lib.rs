//! A local test chain for the recovery rules in `zcash-recovery`.
//!
//! The lab builds real Ironwood notes with the `orchard` crate and real BIP 44
//! transparent keys, runs a chain through the recovery switch, and lets tests
//! play an adversary that can compute every discrete logarithm.
//!
//! Research code. Local test data only.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod chain;
pub mod rng;
pub mod scenario;
pub mod vectors;
pub mod wallet;
