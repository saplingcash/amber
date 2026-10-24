//! Statement (the ZIP 2005 Recovery Statement, without the spend authorization
//! signature, with a BLAKE2b rehashed tree): I know a spending key and the
//! opening of a recoverable Ironwood note whose commitment is in the rehashed
//! tree with root `root`, and whose nullifier is `nf`.

use orchard::keys::{Diversifier, FullViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, RandomSeed, Rho};
use orchard::value::NoteValue;
use orchard::{Note, NoteVersion};
use recovery_guests::{blake2b_256, key_tag, merkle_root, PERS_IRONWOOD_LEAF};
use recovery_private_types::{IronwoodInput, IronwoodOutput};
use risc0_zkvm::guest::env;

fn main() {
    let input: IronwoodInput = env::read();
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(input.sk)).expect("valid sk");
    let fvk = FullViewingKey::from(&sk);
    let scope = if input.internal {
        Scope::Internal
    } else {
        Scope::External
    };
    let recipient = fvk.address(Diversifier::from_bytes(input.diversifier), scope);
    let rho = Option::<Rho>::from(Rho::from_bytes(&input.rho)).expect("valid rho");
    let rseed =
        Option::<RandomSeed>::from(RandomSeed::from_bytes(input.rseed, &rho)).expect("valid rseed");
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(input.value),
        rho,
        rseed,
        NoteVersion::V3,
    ))
    .expect("valid note");
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let nf = note.nullifier(&fvk).to_bytes();
    let leaf = blake2b_256(PERS_IRONWOOD_LEAF, &[&input.rho, &cmx]);
    env::commit(&IronwoodOutput {
        root: merkle_root(&leaf, input.index, &input.siblings),
        nf,
        value: input.value,
        senior_boundary: input.senior_boundary,
        senior: input.index < input.senior_boundary,
        dest: input.dest,
        key_tag: key_tag(0x01, &input.sk),
    });
}
