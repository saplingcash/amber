//! Pay to post-quantum key hash landing outputs (DESIGN.md section 8),
//! with SLH-DSA-SHA2-128s (FIPS 205).

use fips205::slh_dsa_sha2_128s::{PrivateKey, PublicKey, KG, PK_LEN, SIG_LEN};
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};

use crate::hash::{blake2b_256, PERS_P2PQ};
use crate::Error;

/// Size of an SLH-DSA-SHA2-128s public key.
pub const PUBLIC_KEY_SIZE: usize = PK_LEN;
/// Size of an SLH-DSA-SHA2-128s signature.
pub const SIGNATURE_SIZE: usize = SIG_LEN;

/// Context string bound into every P2PQ signature.
pub const SIGNATURE_CONTEXT: &[u8] = b"Zcash P2PQ v1";

/// A P2PQ key pair.
pub struct PqKeyPair {
    secret: PrivateKey,
    /// The public key bytes.
    pub public: [u8; PK_LEN],
}

impl PqKeyPair {
    /// Deterministic key generation from 48 bytes of seed material
    /// (FIPS 205 sk_seed, sk_prf, pk_seed, 16 bytes each).
    pub fn from_seed(seed: &[u8; 48]) -> Self {
        let sk_seed: [u8; 16] = seed[..16].try_into().unwrap();
        let sk_prf: [u8; 16] = seed[16..32].try_into().unwrap();
        let pk_seed: [u8; 16] = seed[32..].try_into().unwrap();
        let (pk, sk) = KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        Self {
            secret: sk,
            public: pk.into_bytes(),
        }
    }

    /// The P2PQ destination for this key.
    pub fn dest(&self) -> [u8; 32] {
        dest_for(&self.public)
    }

    /// Signs a message deterministically (hedged = false).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self
            .secret
            .try_sign(message, SIGNATURE_CONTEXT, false)
            .map_err(|_| Error::Signature)?;
        Ok(sig.to_vec())
    }
}

/// The P2PQ destination for a public key.
pub fn dest_for(public: &[u8; PK_LEN]) -> [u8; 32] {
    blake2b_256(PERS_P2PQ, &[public])
}

/// Verifies a P2PQ spend: the public key hashes to `dest` and the signature
/// on `message` is valid.
pub fn verify_spend(
    dest: &[u8; 32],
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let public: [u8; PK_LEN] = public.try_into().map_err(|_| Error::Signature)?;
    if &dest_for(&public) != dest {
        return Err(Error::AnchorMismatch);
    }
    let sig: [u8; SIG_LEN] = signature.try_into().map_err(|_| Error::Signature)?;
    let pk = PublicKey::try_from_bytes(public).map_err(|_| Error::Signature)?;
    if pk.verify(message, &sig, SIGNATURE_CONTEXT) {
        Ok(())
    } else {
        Err(Error::Signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let kp = PqKeyPair::from_seed(&[9u8; 48]);
        let msg = b"spend";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(sig.len(), SIGNATURE_SIZE);
        assert!(verify_spend(&kp.dest(), &kp.public, msg, &sig).is_ok());
        assert!(verify_spend(&kp.dest(), &kp.public, b"other", &sig).is_err());
        let other = PqKeyPair::from_seed(&[10u8; 48]);
        assert!(verify_spend(&other.dest(), &kp.public, msg, &sig).is_err());
    }
}
