//! Aggregation: one receipt that proves many private claims.
//!
//! Each claim is the journal of a receipt of an allowed guest. The guest
//! verifies every one with `env::verify`, which the prover resolves by hash
//! based recursion into a single succinct receipt, so the aggregate stays
//! post quantum: no pairing based wrapping is involved. The journal commits
//! the allowed image ids and every claim, so a validator checks one receipt
//! against this guest's image id and then reads the claims.

use risc0_zkvm::guest::env;

fn main() {
    let (allowed, claims): (Vec<[u32; 8]>, Vec<([u32; 8], Vec<u8>)>) = env::read();
    assert!(!claims.is_empty(), "no claims");
    for (id, journal) in &claims {
        assert!(allowed.contains(id), "guest not allowed");
        env::verify(*id, journal.as_slice()).unwrap();
    }
    // Every claim appears once.
    let mut journals: Vec<&Vec<u8>> = claims.iter().map(|(_, j)| j).collect();
    journals.sort();
    assert!(journals.windows(2).all(|w| w[0] != w[1]), "duplicate claim");
    env::commit(&(allowed, claims));
}
