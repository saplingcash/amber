//! The pre-switch registry (DESIGN.md section 6.8).
//!
//! A registration is one OP_RETURN output in an ordinary transaction:
//!
//! ```text
//! OP_RETURN <push of 37 bytes: "ZQR1" || type || payload>
//! ```

use crate::hash::{blake2b_256, PERS_REG_NOTE, PERS_REG_TRANSPARENT};

/// The magic prefix of a registration.
pub const MAGIC: &[u8; 4] = b"ZQR1";
/// Type byte of a transparent registration ('T').
pub const TYPE_TRANSPARENT: u8 = 0x54;
/// Type byte of a note opening registration ('N').
pub const TYPE_NOTE: u8 = 0x4e;
/// OP_RETURN opcode.
pub const OP_RETURN: u8 = 0x6a;

/// A parsed registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Registration {
    /// Type T: binds every transparent address the transaction spends from.
    Transparent([u8; 32]),
    /// Type N: a Merkle root of note opening leaves.
    Note([u8; 32]),
}

/// The payload of a type T registration for a destination and salt.
pub fn transparent_payload(dest: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    blake2b_256(PERS_REG_TRANSPARENT, &[dest, salt])
}

/// A type N leaf. `opening` is the pool specific note opening encoding and
/// `key_tag` is the key tag of the anchor that will claim the note.
pub fn note_leaf(
    pool: u8,
    cm: &[u8; 32],
    opening: &[u8],
    nf: &[u8; 32],
    key_tag: &[u8; 32],
    dest: &[u8; 32],
    salt: &[u8; 32],
) -> [u8; 32] {
    let len = (opening.len() as u32).to_le_bytes();
    blake2b_256(
        PERS_REG_NOTE,
        &[&[pool], cm, &len, opening, nf, key_tag, dest, salt],
    )
}

impl Registration {
    /// Encodes the registration as an OP_RETURN output script.
    pub fn to_script(&self) -> Vec<u8> {
        let (t, payload) = match self {
            Registration::Transparent(p) => (TYPE_TRANSPARENT, p),
            Registration::Note(p) => (TYPE_NOTE, p),
        };
        let mut s = Vec::with_capacity(39);
        s.push(OP_RETURN);
        s.push(37);
        s.extend_from_slice(MAGIC);
        s.push(t);
        s.extend_from_slice(payload);
        s
    }

    /// Parses an OP_RETURN output script. Returns `None` for anything else.
    pub fn from_script(s: &[u8]) -> Option<Self> {
        if s.len() != 39 || s[0] != OP_RETURN || s[1] != 37 || &s[2..6] != MAGIC {
            return None;
        }
        let payload: [u8; 32] = s[7..39].try_into().ok()?;
        match s[6] {
            TYPE_TRANSPARENT => Some(Registration::Transparent(payload)),
            TYPE_NOTE => Some(Registration::Note(payload)),
            _ => None,
        }
    }
}

/// Zebra's default relay limit for OP_RETURN scripts, in bytes
/// (zebrad mempool config, DEFAULT_MAX_DATACARRIER_BYTES).
pub const RELAY_LIMIT: usize = 83;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_fits_relay_limit() {
        let r = Registration::Transparent(transparent_payload(&[1; 32], &[2; 32]));
        let s = r.to_script();
        assert!(s.len() <= RELAY_LIMIT);
        assert_eq!(Registration::from_script(&s), Some(r));
        let n = Registration::Note([5; 32]);
        assert_eq!(Registration::from_script(&n.to_script()), Some(n));
        let mut bad = s.clone();
        bad[2] = b'X';
        assert_eq!(Registration::from_script(&bad), None);
    }
}
