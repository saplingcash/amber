//! Wallet helpers that make real keys and notes for the lab.

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, RandomSeed, Rho};
use orchard::value::NoteValue;
use orchard::{Note, NoteVersion};

use zcash_recovery::hash::hash160;
use zcash_recovery::ironwood::IronwoodOpening;
use zcash_recovery::transparent::{
    compressed_public_key, reduce_to_scalar_bytes, ExtendedPrivateKey, HdPath, Script, HARDENED,
};

use crate::rng::DetRng;

/// A transparent key pair.
#[derive(Clone, Debug)]
pub struct TransparentKey {
    /// Private key.
    pub secret: [u8; 32],
    /// Compressed public key.
    pub public: [u8; 33],
}

impl TransparentKey {
    /// A random (non HD) key, like a pre 4.7.0 zcashd keypool key.
    pub fn random(rng: &mut DetRng) -> Self {
        loop {
            let s = reduce_to_scalar_bytes(&rng.bytes32());
            if let Ok(public) = compressed_public_key(&s) {
                return Self { secret: s, public };
            }
        }
    }

    /// From a BIP 32 extended key.
    pub fn from_extended(k: &ExtendedPrivateKey) -> Self {
        Self {
            secret: k.key,
            public: k.public_key().expect("valid derived key"),
        }
    }

    /// The P2PKH script for this key.
    pub fn p2pkh(&self) -> Script {
        Script::P2pkh(hash160(&self.public))
    }
}

/// An HD transparent wallet: a seed and its m/44'/133' anchor.
#[derive(Clone, Debug)]
pub struct HdWallet {
    /// The wallet seed.
    pub seed: Vec<u8>,
    /// The coin type node m/44'/133'.
    pub coin_node: ExtendedPrivateKey,
}

impl HdWallet {
    /// A new wallet with a random 64-byte seed.
    pub fn new(rng: &mut DetRng) -> Self {
        let seed = rng.bytes(64);
        let coin_node = ExtendedPrivateKey::zcash_coin_type_node(&seed).expect("valid seed");
        Self { seed, coin_node }
    }

    /// The key at m/44'/133'/account'/change/index.
    pub fn key(&self, path: HdPath) -> TransparentKey {
        let k = self
            .coin_node
            .derive(&[path.account | HARDENED, path.change, path.index])
            .expect("valid path");
        TransparentKey::from_extended(&k)
    }

    /// The account level node m/44'/133'/account', whose public key and chain
    /// code a unified full viewing key carries.
    pub fn account_node(&self, account: u32) -> ExtendedPrivateKey {
        self.coin_node
            .derive(&[account | HARDENED])
            .expect("valid path")
    }
}

/// An Ironwood account: a spending key and its full viewing key.
#[derive(Clone, Debug)]
pub struct IronwoodWallet {
    /// The spending key bytes.
    pub sk: [u8; 32],
    fvk: FullViewingKey,
}

/// A note held by a wallet, with its opening and public commitment data.
#[derive(Clone, Debug)]
pub struct HeldNote {
    /// The opening to reveal in a claim.
    pub opening: IronwoodOpening,
    /// The extracted note commitment, which goes on chain.
    pub cmx: [u8; 32],
    /// The note's nullifier.
    pub nf: [u8; 32],
}

impl IronwoodWallet {
    /// A new account with a random spending key.
    pub fn new(rng: &mut DetRng) -> Self {
        loop {
            let sk = rng.bytes32();
            if let Some(key) = Option::<SpendingKey>::from(SpendingKey::from_bytes(sk)) {
                let fvk = FullViewingKey::from(&key);
                return Self { sk, fvk };
            }
        }
    }

    /// Makes a recoverable (0x03) note of `value` to this account's address
    /// at `index`, as an Ironwood output would.
    pub fn receive(&self, rng: &mut DetRng, index: u32, internal: bool, value: u64) -> HeldNote {
        self.receive_version(rng, index, internal, value, NoteVersion::V3)
    }

    /// Makes a note of a given plaintext version: 0x02 for the Orchard pool
    /// before NU6.3, 0x03 for the Ironwood pool.
    pub fn receive_version(
        &self,
        rng: &mut DetRng,
        index: u32,
        internal: bool,
        value: u64,
        version: NoteVersion,
    ) -> HeldNote {
        let scope = if internal {
            Scope::Internal
        } else {
            Scope::External
        };
        let recipient = self.fvk.address_at(index, scope);
        loop {
            let mut rho_bytes = rng.bytes32();
            rho_bytes[31] &= 0x3f; // below 2^254, so a canonical Pallas base field element
            let Some(rho) = Option::<Rho>::from(Rho::from_bytes(&rho_bytes)) else {
                continue;
            };
            let rseed_bytes = rng.bytes32();
            let Some(rseed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(rseed_bytes, &rho))
            else {
                continue;
            };
            let Some(note) = Option::<Note>::from(Note::from_parts(
                recipient,
                NoteValue::from_raw(value),
                rho,
                rseed,
                version,
            )) else {
                continue;
            };
            let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
            let nf = note.nullifier(&self.fvk).to_bytes();
            return HeldNote {
                opening: IronwoodOpening {
                    diversifier: *recipient.diversifier().as_array(),
                    internal,
                    value,
                    rho: rho_bytes,
                    rseed: rseed_bytes,
                },
                cmx,
                nf,
            };
        }
    }
}
