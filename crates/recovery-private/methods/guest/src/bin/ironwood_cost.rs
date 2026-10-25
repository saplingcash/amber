//! Measurement only, never a claim: the cycle cost of each step of the
//! Ironwood statement for one key and several notes, and of the extra work
//! each option for narrowing what a private claim reveals would add. Run it
//! on the executor (`cost` in the host); it makes no proof.

use orchard::keys::{Diversifier, FullViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, RandomSeed, Rho};
use orchard::value::NoteValue;
use orchard::{Note, NoteVersion};
use recovery_guests::{blake2b_256, key_tag, merkle_root, PERS_IRONWOOD_LEAF};
use risc0_zkvm::guest::env;

/// (diversifier, internal, value, rho, rseed, leaf index, siblings)
type Opening = ([u8; 11], bool, u64, [u8; 32], [u8; 32], u32, Vec<[u8; 32]>);

fn main() {
    let (sk, notes, depth): ([u8; 32], Vec<Opening>, u32) = env::read();
    let mut marks: Vec<(u32, u64)> = Vec::new();
    let mut mark = |step: u32| marks.push((step, env::cycle_count()));
    mark(0);
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(sk)).expect("valid sk");
    let fvk = FullViewingKey::from(&sk);
    mark(1); // ak, nk, rivk from sk
    let ivk_ext = fvk.to_ivk(Scope::External);
    let ivk_int = fvk.to_ivk(Scope::Internal);
    mark(2); // ivk for both scopes
    let mut roots = Vec::new();
    for (d, internal, value, rho, rseed, index, siblings) in &notes {
        let ivk = if *internal { &ivk_int } else { &ivk_ext };
        let recipient = ivk.address(Diversifier::from_bytes(*d));
        mark(3); // pk_d
        let rho_v = Option::<Rho>::from(Rho::from_bytes(rho)).expect("rho");
        let rseed =
            Option::<RandomSeed>::from(RandomSeed::from_bytes(*rseed, &rho_v)).expect("rseed");
        let note = Option::<Note>::from(Note::from_parts(
            recipient,
            NoteValue::from_raw(*value),
            rho_v,
            rseed,
            NoteVersion::V3,
        ))
        .expect("note");
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        mark(4); // rcm and NoteCommit
        let nf = note.nullifier(&fvk).to_bytes();
        mark(5); // nullifier
        let leaf = blake2b_256(PERS_IRONWOOD_LEAF, &[rho, &cmx]);
        roots.push((merkle_root(&leaf, *index, siblings), nf));
        mark(6); // leaf and path
    }
    let tag = key_tag(0x01, &sk.to_bytes()[..]);
    mark(7); // deterministic key tag
             // Option: a hiding commitment to each value instead of the value.
    for (_, _, value, rho, _, _, _) in &notes {
        let _ = blake2b_256(b"ZcashRecov_ValCm", &[&value.to_le_bytes(), rho]);
    }
    mark(8);
    // Option: a fresh tag per claim, plus a proof that the key's tag is not
    // in the sorted tree of anchors opened in the open tier: two adjacent
    // leaves with their paths, and two comparisons.
    let fresh = blake2b_256(b"ZcashRecov_FrTag", &[&sk.to_bytes()[..], &[0u8; 32]]);
    let siblings = vec![[7u8; 32]; depth as usize];
    let lo = merkle_root(&[1u8; 32], 0, &siblings);
    let hi = merkle_root(&[2u8; 32], 1, &siblings);
    assert!([1u8; 32] < tag || tag < [2u8; 32] || lo != hi);
    mark(9);
    env::commit(&(marks, roots, tag, fresh));
}
