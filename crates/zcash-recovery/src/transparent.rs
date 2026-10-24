//! Transparent recovery checks (DESIGN.md sections 6.3 to 6.5).
//!
//! BIP 32 private derivation is implemented here directly, and checked
//! against the BIP 32 test vectors, so that the checks depend only on
//! HMAC-SHA512, SHA-256, RIPEMD-160 and secp256k1 arithmetic.

use hmac::{Hmac, Mac};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{NonZeroScalar, Scalar, SecretKey, U256};
use sha2::Sha512;

use crate::hash::hash160;
use crate::Error;

type HmacSha512 = Hmac<Sha512>;

/// The hardened offset of BIP 32.
pub const HARDENED: u32 = 0x8000_0000;
/// The SLIP 44 coin type of Zcash.
pub const ZCASH_COIN_TYPE: u32 = 133;

/// A BIP 32 extended private key.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ExtendedPrivateKey {
    /// The private key.
    pub key: [u8; 32],
    /// The chain code.
    pub chain_code: [u8; 32],
}

impl ExtendedPrivateKey {
    /// The master key for a seed (BIP 32: HMAC-SHA512 keyed with "Bitcoin seed").
    pub fn master(seed: &[u8]) -> Result<Self, Error> {
        let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").expect("any key length");
        mac.update(seed);
        let i = mac.finalize().into_bytes();
        let key: [u8; 32] = i[..32].try_into().unwrap();
        let chain_code: [u8; 32] = i[32..].try_into().unwrap();
        scalar_from_bytes(&key)?;
        Ok(Self { key, chain_code })
    }

    /// The compressed SEC1 public key.
    pub fn public_key(&self) -> Result<[u8; 33], Error> {
        compressed_public_key(&self.key)
    }

    /// BIP 32 private child derivation (CKDpriv).
    pub fn child(&self, index: u32) -> Result<Self, Error> {
        let mut mac = HmacSha512::new_from_slice(&self.chain_code).expect("any key length");
        if index >= HARDENED {
            mac.update(&[0u8]);
            mac.update(&self.key);
        } else {
            mac.update(&self.public_key()?);
        }
        mac.update(&index.to_be_bytes());
        let i = mac.finalize().into_bytes();
        let il: [u8; 32] = i[..32].try_into().unwrap();
        let chain_code: [u8; 32] = i[32..].try_into().unwrap();
        let il = Option::<Scalar>::from(Scalar::from_repr(il.into())).ok_or(Error::InvalidKey)?;
        let parent = scalar_from_bytes(&self.key)?;
        let child = il + parent;
        if bool::from(child.is_zero()) {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            key: child.to_bytes().into(),
            chain_code,
        })
    }

    /// Derives along a path of child indices.
    pub fn derive(&self, path: &[u32]) -> Result<Self, Error> {
        let mut k = self.clone();
        for &i in path {
            k = k.child(i)?;
        }
        Ok(k)
    }

    /// The hardened coin type node m/44'/133' for a seed: the HD anchor.
    pub fn zcash_coin_type_node(seed: &[u8]) -> Result<Self, Error> {
        Self::master(seed)?.derive(&[44 | HARDENED, ZCASH_COIN_TYPE | HARDENED])
    }
}

fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Scalar, Error> {
    let s = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*bytes).into()))
        .ok_or(Error::InvalidKey)?;
    Ok(*s)
}

/// The compressed SEC1 encoding of the public key for a private key.
pub fn compressed_public_key(key: &[u8; 32]) -> Result<[u8; 33], Error> {
    let sk = SecretKey::from_bytes(key.into()).map_err(|_| Error::InvalidKey)?;
    let enc = sk.public_key().to_encoded_point(true);
    Ok(enc.as_bytes().try_into().expect("33 bytes"))
}

/// Reduces 32 bytes to a scalar. Used only by tests and the lab to make keys.
pub fn reduce_to_scalar_bytes(bytes: &[u8; 32]) -> [u8; 32] {
    let s = <Scalar as Reduce<U256>>::reduce_bytes(bytes.into());
    s.to_bytes().into()
}

/// A transparent output script, reduced to the cases recovery cares about.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Script {
    /// Pay to public key hash.
    P2pkh([u8; 20]),
    /// Pay to script hash.
    P2sh([u8; 20]),
}

/// The path suffix of an HD output below m/44'/133': (account', change, index).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct HdPath {
    /// Account index (derived hardened).
    pub account: u32,
    /// Change level: 0 external, 1 internal, 2 ephemeral (ZIP 320).
    pub change: u32,
    /// Address index.
    pub index: u32,
}

/// Checks that the HD anchor derives the public key hash of a P2PKH output.
pub fn check_hd(anchor: &ExtendedPrivateKey, path: &HdPath, script: &Script) -> Result<(), Error> {
    if path.account >= HARDENED || path.change >= HARDENED || path.index >= HARDENED {
        return Err(Error::InvalidPath);
    }
    let child = anchor.derive(&[path.account | HARDENED, path.change, path.index])?;
    let pkh = hash160(&child.public_key()?);
    match script {
        Script::P2pkh(h) if *h == pkh => Ok(()),
        _ => Err(Error::AnchorMismatch),
    }
}

/// The redeem script forms accepted as preimage anchors for P2SH outputs.
pub fn is_allowed_p2sh_redeem_script(s: &[u8]) -> bool {
    // <33-byte compressed pubkey> OP_CHECKSIG. A wrapped P2PKH script is not
    // allowed: it is the same bytes as a P2PKH output script, so anyone who
    // has seen the key hash on chain could rebuild it.
    s.len() == 35 && s[0] == 0x21 && s[34] == 0xac
}

/// Every SEC1 encoding of the point in `pk` (compressed and uncompressed).
/// A revealed key is revealed in all of them, since either one gives the other.
/// Returns just `pk` if it is not a valid point.
pub fn public_key_encodings(pk: &[u8]) -> Vec<Vec<u8>> {
    match k256::PublicKey::from_sec1_bytes(pk) {
        Ok(p) => vec![
            p.to_encoded_point(true).as_bytes().to_vec(),
            p.to_encoded_point(false).as_bytes().to_vec(),
        ],
        Err(_) => vec![pk.to_vec()],
    }
}

/// Whether `s` is a 33-byte compressed (0x02, 0x03) or 65-byte uncompressed
/// (0x04) SEC1 public key encoding. Old wallets may have used uncompressed keys.
pub fn is_public_key_encoding(s: &[u8]) -> bool {
    (s.len() == 33 && (s[0] == 0x02 || s[0] == 0x03)) || (s.len() == 65 && s[0] == 0x04)
}

/// The 65-byte uncompressed SEC1 encoding of the public key for a private key.
pub fn uncompressed_public_key(key: &[u8; 32]) -> Result<[u8; 65], Error> {
    let sk = SecretKey::from_bytes(key.into()).map_err(|_| Error::InvalidKey)?;
    let enc = sk.public_key().to_encoded_point(false);
    Ok(enc.as_bytes().try_into().expect("65 bytes"))
}

/// Checks a preimage anchor against an output script.
///
/// The caller must separately check that the preimage was never revealed on
/// chain before the switch.
pub fn check_preimage(preimage: &[u8], script: &Script) -> Result<(), Error> {
    let h = hash160(preimage);
    match script {
        Script::P2pkh(pkh) if *pkh == h && is_public_key_encoding(preimage) => Ok(()),
        Script::P2sh(sh) if *sh == h && is_allowed_p2sh_redeem_script(preimage) => Ok(()),
        _ => Err(Error::AnchorMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP 32 test vector 1, seed 000102030405060708090a0b0c0d0e0f.
    #[test]
    fn bip32_vector_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let m = ExtendedPrivateKey::master(&seed).unwrap();
        assert_eq!(
            hex::encode(m.key),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
        assert_eq!(
            hex::encode(m.chain_code),
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
        );
        // m/0'
        let c = m.child(HARDENED).unwrap();
        assert_eq!(
            hex::encode(c.key),
            "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
        );
        // m/0'/1
        let c = c.child(1).unwrap();
        assert_eq!(
            hex::encode(c.key),
            "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"
        );
        // m/0'/1/2'
        let c = c.child(2 | HARDENED).unwrap();
        assert_eq!(
            hex::encode(c.key),
            "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca"
        );
        assert_eq!(
            hex::encode(c.public_key().unwrap()),
            "0357bfe1e341d01c69fe5654309956cbea516822fba8a601743a012a7896ee8dc2"
        );
    }

    #[test]
    fn hd_check_accepts_the_right_path_only() {
        let node = ExtendedPrivateKey::zcash_coin_type_node(&[7u8; 64]).unwrap();
        let path = HdPath {
            account: 0,
            change: 0,
            index: 5,
        };
        let child = node.derive(&[HARDENED, 0, 5]).unwrap();
        let script = Script::P2pkh(hash160(&child.public_key().unwrap()));
        assert!(check_hd(&node, &path, &script).is_ok());
        let wrong = HdPath { index: 6, ..path };
        assert_eq!(check_hd(&node, &wrong, &script), Err(Error::AnchorMismatch));
        let other = ExtendedPrivateKey::zcash_coin_type_node(&[8u8; 64]).unwrap();
        assert_eq!(check_hd(&other, &path, &script), Err(Error::AnchorMismatch));
    }

    #[test]
    fn preimage_rules() {
        let pk = compressed_public_key(&reduce_to_scalar_bytes(&[3u8; 32])).unwrap();
        assert!(check_preimage(&pk, &Script::P2pkh(hash160(&pk))).is_ok());
        let mut p2pk = vec![0x21];
        p2pk.extend_from_slice(&pk);
        p2pk.push(0xac);
        assert!(check_preimage(&p2pk, &Script::P2sh(hash160(&p2pk))).is_ok());
        // An uncompressed key from an old wallet is accepted for its own P2PKH.
        let secret = reduce_to_scalar_bytes(&[3u8; 32]);
        let uncompressed = uncompressed_public_key(&secret).unwrap();
        assert!(check_preimage(&uncompressed, &Script::P2pkh(hash160(&uncompressed))).is_ok());
        assert!(check_preimage(&uncompressed, &Script::P2pkh(hash160(&pk))).is_err());
        // Both encodings of a point are known once either is.
        let both = public_key_encodings(&pk);
        assert!(both.contains(&pk.to_vec()) && both.contains(&uncompressed.to_vec()));
        // A wrapped P2PKH redeem script is not an allowed form: it equals the
        // P2PKH output script of the same key hash.
        let mut wrapped = vec![0x76, 0xa9, 0x14];
        wrapped.extend_from_slice(&hash160(&pk));
        wrapped.extend_from_slice(&[0x88, 0xac]);
        assert_eq!(
            check_preimage(&wrapped, &Script::P2sh(hash160(&wrapped))),
            Err(Error::AnchorMismatch)
        );
        // A 1 of 1 bare multisig redeem script is not an allowed form.
        let mut multisig = vec![0x51, 0x21];
        multisig.extend_from_slice(&pk);
        multisig.extend_from_slice(&[0x51, 0xae]);
        assert_eq!(
            check_preimage(&multisig, &Script::P2sh(hash160(&multisig))),
            Err(Error::AnchorMismatch)
        );
    }
}
