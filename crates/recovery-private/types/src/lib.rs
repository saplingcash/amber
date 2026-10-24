//! Inputs and journal outputs of the private recovery statements.
//!
//! Every journal commits the claim's destination and the key tag of the
//! anchor, so a proof cannot be reused for another destination, and the
//! "one anchor, one destination" rule applies across the open and private tiers.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Private input: knowledge of the ECDSA key behind a never revealed P2PKH output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentKeyInput {
    /// secp256k1 private key.
    pub secret: [u8; 32],
    /// Post-quantum destination.
    pub dest: [u8; 32],
}

/// Journal of the transparent key statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentKeyOutput {
    /// Public key hash of the claimed P2PKH output.
    pub pubkey_hash: [u8; 20],
    /// Post-quantum destination.
    pub dest: [u8; 32],
    /// Key tag of the preimage anchor (the public key).
    pub key_tag: [u8; 32],
}

/// Private input: a seed and the path of an HD P2PKH output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedInput {
    /// The 64-byte BIP 39 seed.
    pub seed: Vec<u8>,
    /// Account (derived hardened).
    pub account: u32,
    /// Change level.
    pub change: u32,
    /// Address index.
    pub index: u32,
    /// Post-quantum destination.
    pub dest: [u8; 32],
}

/// Journal of the seed statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedOutput {
    /// Public key hash of the claimed P2PKH output.
    pub pubkey_hash: [u8; 20],
    /// Post-quantum destination.
    pub dest: [u8; 32],
    /// Key tag of the HD anchor (the m/44'/133' node), hiding the node itself.
    pub key_tag: [u8; 32],
}

/// Private input: an Ironwood spending key, a note opening, and a path in the
/// rehashed commitment tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IronwoodInput {
    /// Spending key.
    pub sk: [u8; 32],
    /// Diversifier.
    pub diversifier: [u8; 11],
    /// Internal scope.
    pub internal: bool,
    /// Value.
    pub value: u64,
    /// rho.
    pub rho: [u8; 32],
    /// rseed.
    pub rseed: [u8; 32],
    /// Leaf index in the rehashed tree.
    pub index: u32,
    /// Sibling hashes, leaf level first.
    pub siblings: Vec<[u8; 32]>,
    /// Leaf index of the first note created less than `senior_age` blocks
    /// before the switch: notes below it are in the senior tier.
    pub senior_boundary: u32,
    /// Post-quantum destination.
    pub dest: [u8; 32],
}

/// Journal of the Ironwood statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IronwoodOutput {
    /// Root of the rehashed Ironwood commitment tree.
    pub root: [u8; 32],
    /// Nullifier (checked against the nullifier set by validators).
    pub nf: [u8; 32],
    /// Value claimed.
    pub value: u64,
    /// The senior tier boundary the proof was made against.
    pub senior_boundary: u32,
    /// Whether the note is in the senior tier (the only fact about its age
    /// the proof reveals).
    pub senior: bool,
    /// Post-quantum destination.
    pub dest: [u8; 32],
    /// Key tag of the sk anchor.
    pub key_tag: [u8; 32],
}
