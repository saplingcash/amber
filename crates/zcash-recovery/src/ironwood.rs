//! Open recovery checks for Ironwood notes (DESIGN.md section 6.1).
//!
//! Given a revealed spending key and a note opening, the validator recomputes
//! the recipient address, the note commitment and the nullifier with the same
//! derivations ZIP 2005's Recovery Statement enforces. Group operations are
//! only computed forward from revealed inputs; nothing here relies on a
//! discrete logarithm being hard.

use orchard::keys::{Diversifier, FullViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, RandomSeed, Rho};
use orchard::value::NoteValue;
use orchard::{Note, NoteVersion};

use crate::Error;

/// The opening of one Ironwood note, as revealed in an open claim.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct IronwoodOpening {
    /// The 11-byte diversifier of the recipient address.
    pub diversifier: [u8; 11],
    /// Whether the address is in the internal (change) scope.
    pub internal: bool,
    /// The note value in zatoshis.
    pub value: u64,
    /// The note's rho.
    pub rho: [u8; 32],
    /// The note's rseed.
    pub rseed: [u8; 32],
}

impl IronwoodOpening {
    /// The 84-byte encoding used in registrations and claims:
    /// diversifier || internal || value (LE) || rho || rseed.
    pub fn to_bytes(&self) -> [u8; 84] {
        let mut out = [0u8; 84];
        out[..11].copy_from_slice(&self.diversifier);
        out[11] = self.internal as u8;
        out[12..20].copy_from_slice(&self.value.to_le_bytes());
        out[20..52].copy_from_slice(&self.rho);
        out[52..].copy_from_slice(&self.rseed);
        out
    }
}

/// What an opening proves once checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedIronwoodNote {
    /// The extracted note commitment, which must be in the Ironwood tree.
    pub cmx: [u8; 32],
    /// The nullifier, which must be unspent and unclaimed.
    pub nf: [u8; 32],
    /// The value being claimed.
    pub value: u64,
}

/// Rebuilds a recoverable (lead byte 0x03) note from a spending key and an opening.
pub fn rebuild_note(
    sk: &[u8; 32],
    opening: &IronwoodOpening,
) -> Result<(Note, FullViewingKey), Error> {
    rebuild_note_version(sk, opening, NoteVersion::V3)
}

/// Rebuilds an Orchard-protocol note of the given plaintext version.
///
/// Version 0x02 notes (the Orchard pool before NU6.3) are not binding against
/// a discrete logarithm adversary on their own; their openings must be fixed
/// by a type N registration made before the break (DESIGN.md section 6.6).
pub fn rebuild_note_version(
    sk: &[u8; 32],
    opening: &IronwoodOpening,
    version: NoteVersion,
) -> Result<(Note, FullViewingKey), Error> {
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(*sk)).ok_or(Error::InvalidKey)?;
    let fvk = FullViewingKey::from(&sk);
    let scope = if opening.internal {
        Scope::Internal
    } else {
        Scope::External
    };
    let recipient = fvk.address(Diversifier::from_bytes(opening.diversifier), scope);
    let rho = Option::<Rho>::from(Rho::from_bytes(&opening.rho)).ok_or(Error::InvalidOpening)?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(opening.rseed, &rho))
        .ok_or(Error::InvalidOpening)?;
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(opening.value),
        rho,
        rseed,
        version,
    ))
    .ok_or(Error::InvalidOpening)?;
    Ok((note, fvk))
}

/// Checks an Ironwood opening against a revealed spending key.
///
/// The caller must then check that `cmx` is in the Ironwood note commitment
/// tree before the switch, and that `nf` is neither spent nor claimed.
pub fn check_opening(
    sk: &[u8; 32],
    opening: &IronwoodOpening,
) -> Result<CheckedIronwoodNote, Error> {
    check_opening_version(sk, opening, NoteVersion::V3)
}

/// Checks an opening of a note of the given plaintext version.
pub fn check_opening_version(
    sk: &[u8; 32],
    opening: &IronwoodOpening,
    version: NoteVersion,
) -> Result<CheckedIronwoodNote, Error> {
    let (note, fvk) = rebuild_note_version(sk, opening, version)?;
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let nf = note.nullifier(&fvk).to_bytes();
    Ok(CheckedIronwoodNote {
        cmx,
        nf,
        value: opening.value,
    })
}

/// Size in bytes of an opening in a claim: diversifier, scope flag, value, rho, rseed.
pub const OPENING_SIZE: usize = 11 + 1 + 8 + 32 + 32;
