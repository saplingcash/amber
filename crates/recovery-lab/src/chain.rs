//! A small local chain that applies the recovery rules.
//!
//! It models only what recovery needs: transparent outputs with ECDSA spends,
//! Ironwood note commitments and nullifiers (shielded spends before the switch
//! are taken as valid, as their proofs would be), the pre-switch registry,
//! recovery commitments, claims with dispute windows and turnstiles, P2PQ
//! landing outputs, the canary, and reorgs.

use std::collections::{BTreeMap, HashMap, HashSet};

use k256::ecdsa::signature::{Signer as _, Verifier as _};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use zcash_recovery::anchor::{Anchor, AnchorClass, Terms};
use zcash_recovery::canary::{check_canary, CanaryCurve};
use zcash_recovery::hash::{blake2b_256, hash160, merkle_root_from_path, stamp_valid, MerklePath};
use zcash_recovery::ironwood::{check_opening, check_opening_version, IronwoodOpening};
use zcash_recovery::p2pq;
use zcash_recovery::registry::{note_leaf, transparent_payload, Registration};
use zcash_recovery::transparent::{
    check_hd, check_preimage, public_key_encodings, ExtendedPrivateKey, HdPath, Script,
};
use zcash_recovery::Params;

/// A block height.
pub type Height = u32;

/// The position of an item on chain, ordered by height, then transaction,
/// then item, then leaf (the index under a Merkle root, 0 for an unrooted item).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Position {
    /// Block height.
    pub height: Height,
    /// Transaction index in the block.
    pub tx: u32,
    /// Item index in the transaction.
    pub item: u32,
    /// Leaf index under a rooted item.
    pub leaf: u32,
}

/// A reference to a transaction output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    /// Transaction id.
    pub txid: [u8; 32],
    /// Output index.
    pub index: u32,
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxOut {
    /// A transparent output.
    Transparent {
        /// Value in zatoshis.
        value: u64,
        /// Output script.
        script: Script,
    },
    /// A P2PQ landing output.
    P2pq {
        /// Value in zatoshis.
        value: u64,
        /// Destination (hash of an SLH-DSA public key).
        dest: [u8; 32],
        /// First height at which it can be spent.
        matures_at: Height,
    },
}

impl TxOut {
    /// The output value.
    pub fn value(&self) -> u64 {
        match self {
            TxOut::Transparent { value, .. } | TxOut::P2pq { value, .. } => *value,
        }
    }
}

/// A new Ironwood output: its extracted commitment and (public, for the lab's
/// accounting) value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IronwoodOutput {
    /// Extracted note commitment.
    pub cmx: [u8; 32],
    /// Value moved into the Ironwood pool.
    pub value: u64,
}

/// A transparent input spending a P2PKH output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentInput {
    /// The output spent.
    pub prevout: OutPoint,
    /// The compressed public key, revealed by the spend.
    pub public_key: Vec<u8>,
    /// ECDSA signature over the transaction's signature digest.
    pub signature: Vec<u8>,
}

/// One coin a claim reclaims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimItem {
    /// An Ironwood note, by its opening (with an Ironwood sk anchor).
    Ironwood(IronwoodOpening),
    /// A P2PKH output of an HD wallet (with an HD anchor).
    TransparentHd {
        /// The output.
        outpoint: OutPoint,
        /// Its path below m/44'/133'.
        path: HdPath,
    },
    /// A pre-NU6.3 Orchard note (plaintext version 0x02), whose opening was
    /// fixed by a type N registration before the switch (with an Ironwood sk anchor).
    OrchardRegistered {
        /// The note opening.
        opening: IronwoodOpening,
        /// The registration leaf's salt.
        leaf_salt: [u8; 32],
        /// Merkle path from the leaf to the registered root.
        path: MerklePath,
        /// The registered root.
        root: [u8; 32],
    },
    /// A transparent output whose key or script never appeared on chain (preimage anchor),
    /// or that is covered by a registration (registered anchor).
    Transparent {
        /// The output.
        outpoint: OutPoint,
    },
}

/// How a claim shows ownership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimAnchor {
    /// An open anchor, with the position of its recovery commitment.
    Open {
        /// The revealed anchor.
        anchor: Anchor,
        /// Position of the recovery commitment it opens.
        commitment: Position,
        /// The commitment's Merkle path, when it sits under a rooted item.
        path: Option<MerklePath>,
    },
    /// A private claim. On chain it is a proof whose journal shows the key
    /// tag, the destination and, per note, the nullifier, value and senior
    /// bit; it needs no commitment. The lab stands in for the proof by
    /// checking the witness here, and its rules use only what the journal shows.
    Private {
        /// The witness the proof would hide.
        anchor: Anchor,
    },
    /// A type T registration, by the id of the transaction that made it.
    Registered {
        /// The registering transaction.
        registration: [u8; 32],
    },
}

/// A claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// The anchor.
    pub anchor: ClaimAnchor,
    /// Post-quantum destination.
    pub dest: [u8; 32],
    /// Salt of the commitment or registration.
    pub salt: [u8; 32],
    /// Payment terms fixed in the commitment (none for registered claims).
    pub terms: Terms,
    /// Coins claimed.
    pub items: Vec<ClaimItem>,
}

impl Claim {
    /// The consensus claim fee: per coin plus per byte. It is not a field of
    /// the claim, so nobody who sees a revealed anchor can change it.
    pub fn fee(&self, params: &Params) -> u64 {
        let size = Tx::Claim(self.clone()).claim_size().expect("a claim") as u64;
        params.claim_fee_per_coin * self.items.len() as u64 + params.claim_fee_per_byte * size
    }
}

/// A transaction in the lab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tx {
    /// Coinbase: creates new value.
    Coinbase {
        /// Transparent or P2PQ outputs.
        outputs: Vec<TxOut>,
        /// Shielded coinbase into Ironwood.
        ironwood: Vec<IronwoodOutput>,
        /// Height tag, so every coinbase has a distinct id.
        height: Height,
    },
    /// An ordinary pre-switch transfer.
    Transfer {
        /// Transparent inputs.
        inputs: Vec<TransparentInput>,
        /// Transparent outputs.
        outputs: Vec<TxOut>,
        /// Ironwood outputs (value moved into the pool).
        ironwood_outputs: Vec<IronwoodOutput>,
        /// Ironwood nullifiers revealed by shielded spends (proofs assumed valid).
        ironwood_spends: Vec<[u8; 32]>,
        /// Value taken out of the Ironwood pool by the shielded spends.
        ironwood_value_out: u64,
        /// An optional OP_RETURN output script.
        op_return: Option<Vec<u8>>,
    },
    /// A pre-switch spend of a P2SH multisig output (m of n ECDSA signatures).
    MultisigTransfer {
        /// The P2SH output spent.
        prevout: OutPoint,
        /// The redeem script: `OP_m <pubkey>... OP_n OP_CHECKMULTISIG`.
        redeem_script: Vec<u8>,
        /// Signatures, in the order of the public keys they match.
        signatures: Vec<Vec<u8>>,
        /// Transparent outputs.
        outputs: Vec<TxOut>,
        /// An optional OP_RETURN output script.
        op_return: Option<Vec<u8>>,
    },
    /// Orchard pool outputs from before NU6.3 (plaintext version 0x02).
    OrchardLegacy {
        /// Orchard outputs (value moved into the Orchard pool).
        outputs: Vec<IronwoodOutput>,
    },
    /// A commitment bundle.
    Commit {
        /// Commitments, or Merkle roots of up to 2^16 commitments if `rooted`.
        commitments: Vec<[u8; 32]>,
        /// Whether the items are Merkle roots (an aggregator's bundle).
        rooted: bool,
        /// A proof of work stamp, for a bundle that pays no fee. The lab does
        /// not model fees, so an unstamped bundle stands for one that pays.
        stamp: Option<[u8; 32]>,
    },
    /// A recovery claim.
    Claim(Claim),
    /// A spend of a P2PQ output.
    P2pqSpend {
        /// The P2PQ output spent.
        input: OutPoint,
        /// SLH-DSA public key.
        public_key: Vec<u8>,
        /// SLH-DSA signature over the signature digest.
        signature: Vec<u8>,
        /// New P2PQ outputs: (value, dest).
        outputs: Vec<(u64, [u8; 32])>,
    },
    /// A canary.
    Canary {
        /// Curve.
        curve: CanaryCurve,
        /// The claimed discrete logarithm.
        x: [u8; 32],
        /// Where the canary bounty goes.
        bounty_dest: [u8; 32],
    },
}

impl Tx {
    /// The transaction id: a hash of its full encoding.
    pub fn txid(&self) -> [u8; 32] {
        let bytes = serde_json::to_vec(self).expect("serializable");
        blake2b_256(b"ZcashRecovLabTxI", &[&bytes])
    }

    /// The signature digest: a hash of the encoding with every signature removed.
    pub fn sighash(&self) -> [u8; 32] {
        let mut t = self.clone();
        match &mut t {
            Tx::Transfer { inputs, .. } => {
                for i in inputs {
                    i.signature.clear();
                }
            }
            Tx::P2pqSpend { signature, .. } => signature.clear(),
            Tx::MultisigTransfer { signatures, .. } => signatures.clear(),
            _ => {}
        }
        let bytes = serde_json::to_vec(&t).expect("serializable");
        blake2b_256(b"ZcashRecovLabSig", &[&bytes])
    }

    /// Bytes of reveal data a claim carries (anchor, destination, salt, references, openings).
    pub fn claim_size(&self) -> Option<usize> {
        let Tx::Claim(c) = self else { return None };
        let anchor = match &c.anchor {
            ClaimAnchor::Open { anchor, path, .. } => {
                1 + anchor.material().len()
                    + 11
                    + 40
                    + path.as_ref().map_or(0, |p| 1 + 32 * p.siblings.len())
            }
            ClaimAnchor::Registered { .. } => 32,
            // Per note the journal carries root, nf, value, boundary and
            // bit (77 bytes) in place of an opening.
            ClaimAnchor::Private { .. } => {
                // type, key tag, destination, terms, item count, then items.
                return Some(1 + 32 + 32 + 40 + 1 + 77 * c.items.len());
            }
        };
        let items: usize = c
            .items
            .iter()
            .map(|i| match i {
                ClaimItem::Ironwood(_) => zcash_recovery::ironwood::OPENING_SIZE,
                ClaimItem::OrchardRegistered { path, .. } => {
                    zcash_recovery::ironwood::OPENING_SIZE + 32 + 32 + 4 + 32 * path.siblings.len()
                }
                ClaimItem::TransparentHd { .. } => 36 + 12,
                ClaimItem::Transparent { .. } => 36,
            })
            .sum();
        Some(1 + anchor + 32 + 32 + 1 + items)
    }
}

/// The identity of a coin for claim resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Coin {
    /// A transparent output.
    Transparent(OutPoint),
    /// An Ironwood note, by nullifier.
    Ironwood([u8; 32]),
    /// A pre-NU6.3 Orchard note, by nullifier.
    Orchard([u8; 32]),
}

/// A pending or final claim on one coin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinClaim {
    /// Anchor class of the claim.
    pub class: AnchorClass,
    /// Position of its commitment or registration.
    pub position: Position,
    /// The P2PQ outputs it created for this coin (the landing, and for the
    /// first coin of a claim, any payment under its terms).
    pub landings: Vec<OutPoint>,
    /// Value of the coin.
    pub value: u64,
    /// Fees already paid to miners on this coin by this and superseded claims.
    /// They cannot be voided, so later claims on the coin receive less.
    pub fees_paid: u64,
}

/// Why the lab rejected a transaction.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    /// The rule that failed.
    #[error("{0}")]
    Rule(&'static str),
    /// A check in the recovery crate failed.
    #[error("recovery check: {0}")]
    Check(#[from] zcash_recovery::Error),
}

fn rule(r: &'static str) -> Reject {
    Reject::Rule(r)
}

/// A note commitment and the key tag of the anchor that claims it.
pub type NoteKey = ([u8; 32], [u8; 32]);

/// A registration recorded on chain.
#[derive(Clone, Debug)]
pub struct RegistrationRecord {
    /// Position of the registering transaction.
    pub position: Position,
    /// The payload.
    pub registration: Registration,
    /// Transparent addresses covered.
    pub addresses: Vec<Script>,
}

/// Chain state.
#[derive(Clone, Debug)]
pub struct State {
    /// Height of the last block.
    pub height: Height,
    /// Recovery parameters.
    pub params: Params,
    /// Height of the switch, once set.
    pub switch_height: Option<Height>,
    /// The canary target on this network: (curve, point).
    pub canary_targets: Vec<(CanaryCurve, Vec<u8>)>,
    /// Unspent outputs.
    pub utxos: BTreeMap<OutPoint, TxOut>,
    /// Voided P2PQ outputs (superseded claims).
    pub voided: HashSet<OutPoint>,
    /// Public keys and scripts revealed on chain.
    pub revealed: HashSet<Vec<u8>>,
    /// Ironwood note commitments.
    pub ironwood_cmx: HashMap<[u8; 32], Height>,
    /// Ironwood nullifiers spent before the switch.
    pub ironwood_nf: HashSet<[u8; 32]>,
    /// Transparent chain value pool balance.
    pub pool_transparent: u64,
    /// Ironwood chain value pool balance.
    pub pool_ironwood: u64,
    /// Turnstile limits fixed at the switch: (transparent, ironwood).
    pub turnstile: Option<(u64, u64)>,
    /// Value claimed so far: (transparent, ironwood).
    pub claimed: (u64, u64),
    /// Value paid out of the Orchard pool so far.
    pub claimed_orchard: u64,
    /// First position of each recovery commitment in an unrooted bundle.
    pub commitments: HashMap<[u8; 32], Position>,
    /// First position of each Merkle root in a rooted bundle.
    pub commitment_roots: HashMap<[u8; 32], Position>,
    /// Claim and stamp usage of the block being built.
    pub block_usage: BlockUsage,
    /// Registrations by transaction id.
    pub registrations: HashMap<[u8; 32], RegistrationRecord>,
    /// Earliest type T registration per address.
    pub first_registration: HashMap<Script, [u8; 32]>,
    /// Earliest opened commitment per anchor key tag: (position, destination).
    pub anchor_destination: HashMap<[u8; 32], (Position, [u8; 32], Terms)>,
    /// Claims per coin.
    pub claims: HashMap<Coin, CoinClaim>,
    /// Canary bounty pool.
    pub canary_bounty: u64,
    /// Claim fees paid to miners.
    pub claim_fees: u64,
    /// Shielded claims waiting for their settlement epoch.
    pub shielded_pending: BTreeMap<Coin, PendingShielded>,
    /// Shielded coins already settled.
    pub shielded_settled: HashSet<Coin>,
    /// Ironwood value still available for settlement (fixed at the switch).
    pub ironwood_available: Option<u64>,
    /// Orchard note commitments (0x02 notes) with their creation heights.
    pub orchard_cmx: HashMap<[u8; 32], Height>,
    /// Orchard pool balance.
    pub pool_orchard: u64,
    /// Orchard value still available for settlement.
    pub orchard_available: Option<u64>,
    /// Earliest position of each type N registration root.
    pub note_roots: HashMap<[u8; 32], Position>,
    /// Earliest registration opened per (note commitment, key tag): (position, destination).
    pub note_destination: HashMap<NoteKey, (Position, [u8; 32])>,
    /// One report per settled epoch.
    pub settlements: Vec<SettlementReport>,
}

/// A shielded claim on one note, waiting for settlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingShielded {
    /// Value of the note.
    pub value: u64,
    /// Whether the note is in the senior tier (created at least
    /// `senior_age` blocks before the switch).
    pub senior: bool,
    /// The note's pool: false for Ironwood, true for Orchard.
    pub orchard: bool,
    /// Destination.
    pub dest: [u8; 32],
    /// The claim's consensus fee, carried by its first note.
    pub fee: u64,
    /// The claim's payment terms, carried by its first note.
    pub terms: Terms,
    /// Settlement epoch.
    pub epoch: u32,
    /// Anchor class and position, for supersession before settlement.
    pub class: AnchorClass,
    /// Position of the commitment.
    pub position: Position,
    /// Key tag of the claim's anchor (none for registered claims).
    pub tag: Option<[u8; 32]>,
}

/// What one settlement epoch paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementReport {
    /// Epoch number (0 is the first claim window).
    pub epoch: u32,
    /// The pool: false for Ironwood, true for Orchard.
    pub orchard: bool,
    /// Height at which it settled.
    pub height: Height,
    /// Value claimed in the senior tier, and paid.
    pub senior: (u64, u64),
    /// Value claimed in the junior tier, and paid.
    pub junior: (u64, u64),
}

/// What the claims and stamped bundles in one block have used so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockUsage {
    /// The block's height.
    pub height: Height,
    /// Transparent outputs claimed.
    pub transparent: u32,
    /// Shielded notes claimed.
    pub shielded: u32,
    /// Bytes of claim data.
    pub bytes: u32,
    /// Commitments in stamped bundles.
    pub stamped: u32,
}

impl State {
    /// The usage of the block at `h`, reset when a new block starts.
    fn usage(&mut self, h: Height) -> &mut BlockUsage {
        if self.block_usage.height != h {
            self.block_usage = BlockUsage {
                height: h,
                ..BlockUsage::default()
            };
        }
        &mut self.block_usage
    }

    /// Marks a public key as revealed in every encoding of its point.
    fn reveal_key(&mut self, pk: &[u8]) {
        for e in public_key_encodings(pk) {
            self.revealed.insert(e);
        }
    }

    fn new(params: Params, canary_targets: Vec<(CanaryCurve, Vec<u8>)>) -> Self {
        Self {
            height: 0,
            params,
            switch_height: None,
            canary_targets,
            utxos: BTreeMap::new(),
            voided: HashSet::new(),
            revealed: HashSet::new(),
            ironwood_cmx: HashMap::new(),
            ironwood_nf: HashSet::new(),
            pool_transparent: 0,
            pool_ironwood: 0,
            turnstile: None,
            claimed: (0, 0),
            claimed_orchard: 0,
            commitments: HashMap::new(),
            commitment_roots: HashMap::new(),
            block_usage: BlockUsage::default(),
            registrations: HashMap::new(),
            first_registration: HashMap::new(),
            anchor_destination: HashMap::new(),
            claims: HashMap::new(),
            canary_bounty: 0,
            claim_fees: 0,
            shielded_pending: BTreeMap::new(),
            shielded_settled: HashSet::new(),
            ironwood_available: None,
            orchard_cmx: HashMap::new(),
            pool_orchard: 0,
            orchard_available: None,
            note_roots: HashMap::new(),
            note_destination: HashMap::new(),
            settlements: Vec::new(),
        }
    }

    /// Whether the switch is active at height `h`.
    pub fn switched(&self, h: Height) -> bool {
        matches!(self.switch_height, Some(s) if h >= s)
    }

    /// Applies a transaction at `h` as transaction number `tx_index` in its block.
    pub fn apply(&mut self, tx: &Tx, h: Height, tx_index: u32) -> Result<(), Reject> {
        let txid = tx.txid();
        let switched = self.switched(h);
        match tx {
            Tx::Coinbase {
                outputs,
                ironwood,
                height,
            } => {
                if *height != h {
                    return Err(rule("coinbase height tag"));
                }
                for (i, o) in outputs.iter().enumerate() {
                    match o {
                        TxOut::Transparent { value, .. } => {
                            if switched {
                                return Err(rule("after the switch coinbase must pay P2PQ"));
                            }
                            self.pool_transparent += value;
                        }
                        TxOut::P2pq { matures_at, .. } => {
                            if !switched {
                                return Err(rule("P2PQ outputs are not enabled before the switch"));
                            }
                            if *matures_at > h {
                                return Err(rule("coinbase P2PQ maturity"));
                            }
                        }
                    }
                    self.utxos.insert(
                        OutPoint {
                            txid,
                            index: i as u32,
                        },
                        o.clone(),
                    );
                }
                if switched && !ironwood.is_empty() {
                    return Err(rule("Ironwood outputs are disabled after the switch"));
                }
                for o in ironwood {
                    self.ironwood_cmx.entry(o.cmx).or_insert(h);
                    self.pool_ironwood += o.value;
                }
                Ok(())
            }
            Tx::Transfer {
                inputs,
                outputs,
                ironwood_outputs,
                ironwood_spends,
                ironwood_value_out,
                op_return,
            } => {
                if switched {
                    return Err(rule("elliptic curve spends are disabled after the switch"));
                }
                let sighash = tx.sighash();
                let mut value_in = *ironwood_value_out;
                let mut spent_addresses = Vec::new();
                for input in inputs {
                    let prev = self
                        .utxos
                        .get(&input.prevout)
                        .ok_or(rule("missing or spent input"))?
                        .clone();
                    let TxOut::Transparent { value, script } = prev else {
                        return Err(rule("P2PQ outputs cannot be spent by ECDSA"));
                    };
                    let Script::P2pkh(pkh) = script else {
                        return Err(rule("the lab spends P2PKH outputs only"));
                    };
                    if hash160(&input.public_key) != pkh {
                        return Err(rule("public key does not match the output"));
                    }
                    let vk = VerifyingKey::from_sec1_bytes(&input.public_key)
                        .map_err(|_| rule("bad public key"))?;
                    let sig = Signature::from_slice(&input.signature)
                        .map_err(|_| rule("bad signature"))?;
                    vk.verify(&sighash, &sig)
                        .map_err(|_| rule("bad signature"))?;
                    value_in += value;
                    spent_addresses.push(script.clone());
                    self.reveal_key(&input.public_key);
                }
                for nf in ironwood_spends {
                    if !self.ironwood_nf.insert(*nf) {
                        return Err(rule("Ironwood double spend"));
                    }
                }
                let ironwood_in: u64 = ironwood_outputs.iter().map(|o| o.value).sum();
                let value_out: u64 = outputs.iter().map(TxOut::value).sum::<u64>() + ironwood_in;
                if value_out > value_in {
                    return Err(rule("transfer creates value"));
                }
                if *ironwood_value_out > self.pool_ironwood {
                    return Err(rule("Ironwood turnstile"));
                }
                for input in inputs {
                    self.utxos.remove(&input.prevout);
                }
                let spent_value: u64 = value_in - ironwood_value_out;
                self.pool_transparent -= spent_value;
                self.pool_ironwood = self.pool_ironwood - ironwood_value_out + ironwood_in;
                for (i, o) in outputs.iter().enumerate() {
                    if let TxOut::P2pq { .. } = o {
                        return Err(rule("P2PQ outputs are not enabled before the switch"));
                    }
                    self.pool_transparent += o.value();
                    self.utxos.insert(
                        OutPoint {
                            txid,
                            index: i as u32,
                        },
                        o.clone(),
                    );
                }
                for o in ironwood_outputs {
                    self.ironwood_cmx.entry(o.cmx).or_insert(h);
                }
                self.record_registration(op_return.as_deref(), txid, h, tx_index, spent_addresses)?;
                Ok(())
            }
            Tx::MultisigTransfer {
                prevout,
                redeem_script,
                signatures,
                outputs,
                op_return,
            } => {
                if switched {
                    return Err(rule("elliptic curve spends are disabled after the switch"));
                }
                let prev = self
                    .utxos
                    .get(prevout)
                    .ok_or(rule("missing or spent input"))?
                    .clone();
                let TxOut::Transparent { value, script } = prev else {
                    return Err(rule("not a transparent output"));
                };
                if script != Script::P2sh(hash160(redeem_script)) {
                    return Err(rule("redeem script does not match the output"));
                }
                let (m, keys) =
                    parse_multisig(redeem_script).ok_or(rule("not a multisig redeem script"))?;
                // CHECKMULTISIG semantics: signatures match keys in order.
                let sighash = tx.sighash();
                let mut k = 0usize;
                let mut matched = 0usize;
                for sig in signatures {
                    let sig = Signature::from_slice(sig).map_err(|_| rule("bad signature"))?;
                    while k < keys.len() {
                        let vk = VerifyingKey::from_sec1_bytes(&keys[k])
                            .map_err(|_| rule("bad public key"))?;
                        k += 1;
                        if vk.verify(&sighash, &sig).is_ok() {
                            matched += 1;
                            break;
                        }
                    }
                }
                if matched < m || signatures.len() < m {
                    return Err(rule("not enough valid multisig signatures"));
                }
                let out: u64 = outputs.iter().map(TxOut::value).sum();
                if out > value {
                    return Err(rule("transfer creates value"));
                }
                self.utxos.remove(prevout);
                self.pool_transparent -= value;
                self.revealed.insert(redeem_script.clone());
                for key in &keys {
                    self.reveal_key(key);
                }
                for (i, o) in outputs.iter().enumerate() {
                    if let TxOut::P2pq { .. } = o {
                        return Err(rule("P2PQ outputs are not enabled before the switch"));
                    }
                    self.pool_transparent += o.value();
                    self.utxos.insert(
                        OutPoint {
                            txid,
                            index: i as u32,
                        },
                        o.clone(),
                    );
                }
                self.record_registration(op_return.as_deref(), txid, h, tx_index, vec![script])?;
                Ok(())
            }
            Tx::OrchardLegacy { outputs } => {
                if switched {
                    return Err(rule("Orchard outputs are disabled after the switch"));
                }
                for o in outputs {
                    self.orchard_cmx.entry(o.cmx).or_insert(h);
                    self.pool_orchard += o.value;
                }
                Ok(())
            }
            Tx::Commit {
                commitments,
                rooted,
                stamp,
            } => {
                if commitments.is_empty() || commitments.len() > 8 {
                    return Err(rule("a commitment bundle carries 1 to 8 commitments"));
                }
                if let Some(stamp) = stamp {
                    let flags = (*rooted as u8) | 0b10;
                    let mut body = vec![flags, commitments.len() as u8];
                    for c in commitments {
                        body.extend_from_slice(c);
                    }
                    if !stamp_valid(&body, stamp, self.params.stamp_target_log2) {
                        return Err(rule("stamp does not meet the target"));
                    }
                    let cap = self.params.max_stamped_commitments_per_block;
                    let usage = self.usage(h);
                    usage.stamped += commitments.len() as u32;
                    if usage.stamped > cap {
                        return Err(rule("block cap on stamped commitments reached"));
                    }
                }
                let map = if *rooted {
                    &mut self.commitment_roots
                } else {
                    &mut self.commitments
                };
                for (i, c) in commitments.iter().enumerate() {
                    map.entry(*c).or_insert(Position {
                        height: h,
                        tx: tx_index,
                        item: i as u32,
                        leaf: 0,
                    });
                }
                Ok(())
            }
            Tx::Claim(claim) => self.apply_claim(claim, txid, h, tx_index),
            Tx::P2pqSpend {
                input,
                public_key,
                signature,
                outputs,
            } => {
                if !switched {
                    return Err(rule("P2PQ spends are not enabled before the switch"));
                }
                if self.voided.contains(input) {
                    return Err(rule("superseded landing output"));
                }
                let prev = self
                    .utxos
                    .get(input)
                    .ok_or(rule("missing or spent input"))?
                    .clone();
                let TxOut::P2pq {
                    value,
                    dest,
                    matures_at,
                } = prev
                else {
                    return Err(rule("not a P2PQ output"));
                };
                if h < matures_at {
                    return Err(rule("landing output has not matured"));
                }
                p2pq::verify_spend(&dest, public_key, &tx.sighash(), signature)?;
                let out: u64 = outputs.iter().map(|o| o.0).sum();
                if out > value {
                    return Err(rule("P2PQ spend creates value"));
                }
                self.utxos.remove(input);
                for (i, (v, d)) in outputs.iter().enumerate() {
                    self.utxos.insert(
                        OutPoint {
                            txid,
                            index: i as u32,
                        },
                        TxOut::P2pq {
                            value: *v,
                            dest: *d,
                            matures_at: h,
                        },
                    );
                }
                Ok(())
            }
            Tx::Canary {
                curve,
                x,
                bounty_dest,
            } => {
                let ok = self
                    .canary_targets
                    .iter()
                    .filter(|(c, _)| c == curve)
                    .any(|(c, p)| check_canary(*c, x, p).is_ok());
                if !ok {
                    return Err(Reject::Check(zcash_recovery::Error::InvalidCanary));
                }
                if self.switch_height.is_none() {
                    self.switch_height = Some(h + 1);
                }
                if self.canary_bounty > 0 {
                    let v = self.canary_bounty;
                    self.canary_bounty = 0;
                    self.utxos.insert(
                        OutPoint { txid, index: 0 },
                        TxOut::P2pq {
                            value: v,
                            dest: *bounty_dest,
                            matures_at: h + 1,
                        },
                    );
                }
                Ok(())
            }
        }
    }

    fn apply_claim(
        &mut self,
        claim: &Claim,
        txid: [u8; 32],
        h: Height,
        tx_index: u32,
    ) -> Result<(), Reject> {
        if !self.switched(h) {
            return Err(rule("claims are valid only after the switch"));
        }
        if claim.items.is_empty() {
            return Err(rule("empty claim"));
        }
        let shielded = claim
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i,
                    ClaimItem::Ironwood(_) | ClaimItem::OrchardRegistered { .. }
                )
            })
            .count() as u32;
        let transparent = claim.items.len() as u32 - shielded;
        let bytes = Tx::Claim(claim.clone()).claim_size().expect("a claim") as u32;
        let p = self.params;
        let usage = self.usage(h);
        usage.shielded += shielded;
        usage.transparent += transparent;
        usage.bytes += bytes;
        if usage.shielded > p.max_shielded_notes_per_block
            || usage.transparent > p.max_transparent_coins_per_block
            || usage.bytes > p.max_claim_bytes_per_block
        {
            return Err(rule("block cap on claims reached"));
        }
        let switch = self.switch_height.expect("switched");
        let (class, position) = match &claim.anchor {
            ClaimAnchor::Open {
                anchor,
                commitment,
                path,
            } => {
                let c = anchor.commitment(&claim.dest, &claim.salt, &claim.terms);
                let pos = match path {
                    None => *self
                        .commitments
                        .get(&c)
                        .ok_or(rule("commitment not found"))?,
                    Some(path) => {
                        if path.siblings.len() > 16 || (path.index >> path.siblings.len()) != 0 {
                            return Err(rule("a root covers at most 2^16 commitments, and the leaf index must fit the path"));
                        }
                        let root = merkle_root_from_path(&c, path);
                        let item = *self
                            .commitment_roots
                            .get(&root)
                            .ok_or(rule("commitment not found under a root"))?;
                        Position {
                            leaf: path.index,
                            ..item
                        }
                    }
                };
                if pos != *commitment {
                    return Err(rule("commitment position does not match"));
                }
                if pos.height + self.params.commit_depth > h {
                    return Err(rule("commitment is not deep enough"));
                }
                self.bind_destination(anchor.key_tag(), pos, claim.dest, claim.terms)?;
                (anchor.class(), pos)
            }
            ClaimAnchor::Private { anchor } => {
                let pos = Position {
                    height: h,
                    tx: tx_index,
                    item: 0,
                    leaf: 0,
                };
                self.bind_destination(anchor.key_tag(), pos, claim.dest, claim.terms)?;
                (anchor.class(), pos)
            }
            ClaimAnchor::Registered { registration } => {
                let rec = self
                    .registrations
                    .get(registration)
                    .ok_or(rule("registration not found"))?;
                if rec.position.height >= switch {
                    return Err(rule("registration made after the switch"));
                }
                if rec.registration
                    != Registration::Transparent(transparent_payload(&claim.dest, &claim.salt))
                {
                    return Err(rule("registration does not open to this destination"));
                }
                if claim.terms != Terms::NONE {
                    return Err(rule("registered claims carry no payment terms"));
                }
                (AnchorClass::Registered, rec.position)
            }
        };

        // Check every item and collect (coin, value, pool).
        let mut coins: Vec<(Coin, u64, bool)> = Vec::new();
        let mut shielded_meta: Vec<Height> = Vec::new();
        for item in &claim.items {
            match (&claim.anchor, item) {
                (
                    ClaimAnchor::Open {
                        anchor: Anchor::IronwoodSk(sk),
                        ..
                    }
                    | ClaimAnchor::Private {
                        anchor: Anchor::IronwoodSk(sk),
                    },
                    ClaimItem::Ironwood(opening),
                ) => {
                    let n = check_opening(sk, opening)?;
                    if !self.ironwood_cmx.contains_key(&n.cmx) {
                        return Err(rule("note commitment not in the Ironwood tree"));
                    }
                    if self.ironwood_nf.contains(&n.nf) {
                        return Err(rule("note was spent before the switch"));
                    }
                    coins.push((Coin::Ironwood(n.nf), n.value, true));
                    shielded_meta.push(self.ironwood_cmx[&n.cmx]);
                }
                (
                    ClaimAnchor::Open {
                        anchor: anchor @ Anchor::IronwoodSk(sk),
                        ..
                    },
                    ClaimItem::OrchardRegistered {
                        opening,
                        leaf_salt,
                        path,
                        root,
                    },
                ) => {
                    let n = check_opening_version(sk, opening, orchard::NoteVersion::V2)?;
                    if !self.orchard_cmx.contains_key(&n.cmx) {
                        return Err(rule("note commitment not in the Orchard tree"));
                    }
                    if self.ironwood_nf.contains(&n.nf) {
                        return Err(rule("note was spent before the switch"));
                    }
                    let tag = anchor.key_tag();
                    let leaf = note_leaf(
                        0x02,
                        &n.cmx,
                        &opening.to_bytes(),
                        &n.nf,
                        &tag,
                        &claim.dest,
                        leaf_salt,
                    );
                    if merkle_root_from_path(&leaf, path) != *root {
                        return Err(rule("opening is not in the registered root"));
                    }
                    let reg_pos = *self
                        .note_roots
                        .get(root)
                        .ok_or(rule("root was never registered"))?;
                    if reg_pos.height >= switch {
                        return Err(rule("registration made after the switch"));
                    }
                    match self.note_destination.get(&(n.cmx, tag)) {
                        Some((p, d)) if *p < reg_pos && *d != claim.dest => {
                            return Err(rule(
                                "an earlier registration fixes this note's destination",
                            ));
                        }
                        Some((p, _)) if *p <= reg_pos => {}
                        _ => {
                            self.note_destination
                                .insert((n.cmx, tag), (reg_pos, claim.dest));
                        }
                    }
                    coins.push((Coin::Orchard(n.nf), n.value, true));
                    shielded_meta.push(self.orchard_cmx[&n.cmx]);
                }
                (
                    ClaimAnchor::Open {
                        anchor: Anchor::TransparentHd { key, chain_code },
                        ..
                    },
                    ClaimItem::TransparentHd { outpoint, path },
                ) => {
                    let (value, script) = self.transparent_coin(outpoint, switch)?;
                    let node = ExtendedPrivateKey {
                        key: *key,
                        chain_code: *chain_code,
                    };
                    check_hd(&node, path, &script)?;
                    coins.push((Coin::Transparent(*outpoint), value, false));
                }
                (
                    ClaimAnchor::Open {
                        anchor: Anchor::TransparentPreimage(pre),
                        ..
                    },
                    ClaimItem::Transparent { outpoint },
                ) => {
                    let (value, script) = self.transparent_coin(outpoint, switch)?;
                    if self.revealed.contains(pre) {
                        return Err(rule("preimage was revealed on chain before the switch"));
                    }
                    // P2SH-wrapped P2PK: the key inside must not be revealed either.
                    if pre.len() == 35
                        && pre[0] == 0x21
                        && pre[34] == 0xac
                        && self.revealed.contains(&pre[1..34])
                    {
                        return Err(rule("the key inside the redeem script was revealed"));
                    }
                    check_preimage(pre, &script)?;
                    coins.push((Coin::Transparent(*outpoint), value, false));
                }
                (ClaimAnchor::Registered { registration }, ClaimItem::Transparent { outpoint }) => {
                    let (value, script) = self.transparent_coin(outpoint, switch)?;
                    let rec = &self.registrations[registration];
                    if !rec.addresses.contains(&script) {
                        return Err(rule("registration does not cover this address"));
                    }
                    if self.first_registration.get(&script) != Some(registration) {
                        return Err(rule("an earlier registration covers this address"));
                    }
                    coins.push((Coin::Transparent(*outpoint), value, false));
                }
                _ => return Err(rule("claim item does not fit the anchor type")),
            }
        }

        if !shielded_meta.is_empty() {
            return self.queue_shielded(claim, class, position, &coins, &shielded_meta, h);
        }

        // Resolution against existing claims, per coin.
        for (coin, _, _) in &coins {
            if let Some(existing) = self.claims.get(coin) {
                let landing = existing.landings.last().and_then(|l| self.utxos.get(l));
                let matured = match landing {
                    Some(TxOut::P2pq { matures_at, .. }) => h >= *matures_at,
                    _ => true, // already spent: final
                };
                if matured {
                    return Err(rule("coin already claimed and final"));
                }
                let stronger = class > existing.class
                    || (class == existing.class && position < existing.position);
                if !stronger {
                    return Err(rule("an equal or stronger claim exists for this coin"));
                }
            }
        }

        // Fees and turnstiles. What a coin can still pay out is its value
        // minus fees already paid on it by superseded claims.
        let fee = claim.fee(&self.params);
        let available = |c: &Coin, v: u64| v - self.claims.get(c).map(|x| x.fees_paid).unwrap_or(0);
        let first_available = available(&coins[0].0, coins[0].1);
        if fee + claim.terms.pay_amount > first_available {
            return Err(rule("first coin does not cover the fee and payment"));
        }
        let availables: Vec<u64> = coins.iter().map(|(c, v, _)| available(c, *v)).collect();
        let (lim_t, lim_i) = self.turnstile.expect("fixed at the switch");
        let mut add_t = 0u64;
        let mut add_i = 0u64;
        for (coin, value, ironwood) in &coins {
            let replaced = self.claims.get(coin).map(|c| c.value).unwrap_or(0);
            if *ironwood {
                add_i += value - replaced;
            } else {
                add_t += value - replaced;
            }
        }
        if self.claimed.0 + add_t > lim_t || self.claimed.1 + add_i > lim_i {
            return Err(rule("claims would exceed the pool's turnstile"));
        }

        // Apply: void superseded landings, create new ones.
        let maturity = h + self.params.maturity(class);
        let mut next_index = 0u32;
        for (i, (coin, value, ironwood)) in coins.iter().enumerate() {
            let mut fees_paid = 0;
            if let Some(old) = self.claims.get(coin) {
                for l in &old.landings {
                    self.utxos.remove(l);
                    self.voided.insert(*l);
                }
                fees_paid = old.fees_paid;
                if *ironwood {
                    self.claimed.1 -= old.value;
                } else {
                    self.claimed.0 -= old.value;
                }
            }
            let mut landings = vec![];
            let mut out_value = availables[i];
            if i == 0 {
                out_value -= fee + claim.terms.pay_amount;
                fees_paid += fee;
                self.claim_fees += fee;
                if claim.terms.pay_amount > 0 {
                    let pay = OutPoint {
                        txid,
                        index: next_index,
                    };
                    next_index += 1;
                    self.utxos.insert(
                        pay,
                        TxOut::P2pq {
                            value: claim.terms.pay_amount,
                            dest: claim.terms.pay_dest,
                            matures_at: maturity,
                        },
                    );
                    landings.push(pay);
                }
            }
            let landing = OutPoint {
                txid,
                index: next_index,
            };
            next_index += 1;
            self.utxos.insert(
                landing,
                TxOut::P2pq {
                    value: out_value,
                    dest: claim.dest,
                    matures_at: maturity,
                },
            );
            landings.push(landing);
            if *ironwood {
                self.claimed.1 += value;
            } else {
                self.claimed.0 += value;
            }
            self.claims.insert(
                *coin,
                CoinClaim {
                    class,
                    position,
                    landings,
                    value: *value,
                    fees_paid,
                },
            );
        }
        let _ = tx_index;
        Ok(())
    }

    /// Records a registration carried by a transaction's OP_RETURN output.
    fn record_registration(
        &mut self,
        op_return: Option<&[u8]>,
        txid: [u8; 32],
        h: Height,
        tx_index: u32,
        spent_addresses: Vec<Script>,
    ) -> Result<(), Reject> {
        let Some(script) = op_return else {
            return Ok(());
        };
        let Some(reg) = Registration::from_script(script) else {
            return Ok(());
        };
        if let Registration::Note(root) = reg {
            self.note_roots.entry(root).or_insert(Position {
                height: h,
                tx: tx_index,
                item: 0,
                leaf: 0,
            });
        }
        if let Registration::Transparent(_) = reg {
            if spent_addresses.is_empty() {
                return Err(rule("a type T registration must spend a transparent input"));
            }
            for a in &spent_addresses {
                self.first_registration.entry(a.clone()).or_insert(txid);
            }
        }
        self.registrations.insert(
            txid,
            RegistrationRecord {
                position: Position {
                    height: h,
                    tx: tx_index,
                    item: 0,
                    leaf: 0,
                },
                registration: reg,
                addresses: spent_addresses,
            },
        );
        Ok(())
    }

    /// Queues a shielded claim for settlement. Shielded pools can hold
    /// counterfeit value made before the switch, which no check can tell
    /// from honest value, so claims are not paid in arrival order. They are
    /// settled per epoch: senior notes first, pro rata within each tier
    /// (DESIGN.md section 5.7).
    /// One anchor, one destination: the earliest commitment or private claim
    /// under a key tag fixes the destination and terms of every claim under
    /// it. A later claim to another destination is rejected. If an earlier one
    /// arrives after a later one (a private claim mined before the open claim
    /// whose commitment precedes it), the later one's pending notes are voided.
    fn bind_destination(
        &mut self,
        tag: [u8; 32],
        pos: Position,
        dest: [u8; 32],
        terms: Terms,
    ) -> Result<(), Reject> {
        match self.anchor_destination.get(&tag) {
            Some((p, d, t)) if *p < pos && (*d != dest || *t != terms) => Err(rule(
                "an earlier commitment or claim fixes this anchor's destination",
            )),
            Some((p, _, _)) if *p <= pos => Ok(()),
            _ => {
                self.shielded_pending
                    .retain(|_, p| p.tag != Some(tag) || p.dest == dest);
                self.anchor_destination.insert(tag, (pos, dest, terms));
                Ok(())
            }
        }
    }

    fn queue_shielded(
        &mut self,
        claim: &Claim,
        class: AnchorClass,
        position: Position,
        coins: &[(Coin, u64, bool)],
        created: &[Height],
        h: Height,
    ) -> Result<(), Reject> {
        let switch = self.switch_height.expect("switched");
        let tag = match &claim.anchor {
            ClaimAnchor::Open { anchor, .. } | ClaimAnchor::Private { anchor } => {
                Some(anchor.key_tag())
            }
            ClaimAnchor::Registered { .. } => None,
        };
        for (coin, _, _) in coins {
            if self.shielded_settled.contains(coin) {
                return Err(rule("coin already claimed and final"));
            }
            if let Some(p) = self.shielded_pending.get(coin) {
                let stronger = class > p.class || (class == p.class && position < p.position);
                if !stronger {
                    return Err(rule("an equal or stronger claim exists for this coin"));
                }
            }
        }
        let fee = claim.fee(&self.params);
        if fee + claim.terms.pay_amount > coins[0].1 {
            return Err(rule("first coin does not cover the fee and payment"));
        }
        // A claim settles in the epoch in which it has passed the commitment
        // depth, so a holder's earlier commitment can still supersede it.
        let ready = h + self.params.commit_depth;
        let epoch = self.params.settlement_epoch_of(ready - switch);
        let senior_before = switch.saturating_sub(self.params.senior_age);
        for (i, ((coin, value, _), made)) in coins.iter().zip(created).enumerate() {
            self.shielded_pending.insert(
                *coin,
                PendingShielded {
                    value: *value,
                    senior: *made < senior_before,
                    orchard: matches!(coin, Coin::Orchard(_)),
                    dest: claim.dest,
                    fee: if i == 0 { fee } else { 0 },
                    terms: if i == 0 { claim.terms } else { Terms::NONE },
                    epoch,
                    class,
                    position,
                    tag,
                },
            );
        }
        Ok(())
    }

    /// Settles every shielded claim of `epoch` at height `h`: the senior tier
    /// first, then the junior tier, each paid in full if the pool's remaining
    /// value covers it, and pro rata otherwise.
    fn settle(&mut self, epoch: u32, h: Height) {
        for orchard in [false, true] {
            self.settle_pool(epoch, h, orchard);
        }
    }

    fn settle_pool(&mut self, epoch: u32, h: Height, orchard: bool) {
        let mut available = if orchard {
            self.orchard_available.expect("fixed at the switch")
        } else {
            self.ironwood_available.expect("fixed at the switch")
        };
        let due: Vec<(Coin, PendingShielded)> = self
            .shielded_pending
            .iter()
            .filter(|(_, p)| p.epoch == epoch && p.orchard == orchard)
            .map(|(c, p)| (*c, p.clone()))
            .collect();
        let mut report = SettlementReport {
            epoch,
            height: h,
            orchard,
            senior: (0, 0),
            junior: (0, 0),
        };
        for senior in [true, false] {
            let tier: Vec<&(Coin, PendingShielded)> =
                due.iter().filter(|(_, p)| p.senior == senior).collect();
            let total: u64 = tier.iter().map(|(_, p)| p.value).sum();
            let mut paid_tier = 0u64;
            for (coin, p) in &tier {
                let payout = if total <= available {
                    p.value
                } else {
                    ((p.value as u128 * available as u128) / total as u128) as u64
                };
                paid_tier += payout;
                let fee = p.fee.min(payout);
                let pay = p.terms.pay_amount.min(payout - fee);
                let nf = match coin {
                    Coin::Ironwood(nf) | Coin::Orchard(nf) => *nf,
                    Coin::Transparent(_) => unreachable!("shielded only"),
                };
                let txid = blake2b_256(
                    b"ZcashRecovLabStl",
                    &[&epoch.to_le_bytes(), &[orchard as u8], &nf],
                );
                self.utxos.insert(
                    OutPoint { txid, index: 0 },
                    TxOut::P2pq {
                        value: payout - fee - pay,
                        dest: p.dest,
                        matures_at: h,
                    },
                );
                if pay > 0 {
                    self.utxos.insert(
                        OutPoint { txid, index: 1 },
                        TxOut::P2pq {
                            value: pay,
                            dest: p.terms.pay_dest,
                            matures_at: h,
                        },
                    );
                }
                self.claim_fees += fee;
                if orchard {
                    self.claimed_orchard += payout;
                } else {
                    self.claimed.1 += payout;
                }
                self.shielded_settled.insert(*coin);
                self.shielded_pending.remove(coin);
            }
            available -= paid_tier;
            if senior {
                report.senior = (total, paid_tier);
            } else {
                report.junior = (total, paid_tier);
            }
        }
        if orchard {
            self.orchard_available = Some(available);
        } else {
            self.ironwood_available = Some(available);
        }
        if report.senior.0 + report.junior.0 > 0 {
            self.settlements.push(report);
        }
    }

    /// A transparent coin that was unspent at the switch. After the switch no
    /// transparent output can be spent, so claimed originals stay in the
    /// unspent set, frozen, and competing claims can still check them.
    fn transparent_coin(
        &self,
        outpoint: &OutPoint,
        _switch: Height,
    ) -> Result<(u64, Script), Reject> {
        match self.utxos.get(outpoint) {
            Some(TxOut::Transparent { value, script }) => Ok((*value, script.clone())),
            _ => Err(rule("no such unspent transparent output")),
        }
    }
}

/// A block.
#[derive(Clone, Debug)]
pub struct Block {
    /// Height.
    pub height: Height,
    /// Transactions, coinbase first.
    pub txs: Vec<Tx>,
}

/// The lab chain: blocks, a state snapshot per height, and a mempool.
pub struct Lab {
    states: Vec<State>,
    blocks: Vec<Block>,
    mempool: Vec<Tx>,
}

impl Lab {
    /// A new chain with a genesis state.
    pub fn new(params: Params, canary_targets: Vec<(CanaryCurve, Vec<u8>)>) -> Self {
        Self {
            states: vec![State::new(params, canary_targets)],
            blocks: Vec::new(),
            mempool: Vec::new(),
        }
    }

    /// The current state.
    pub fn state(&self) -> &State {
        self.states.last().expect("genesis")
    }

    /// Height of the tip.
    pub fn height(&self) -> Height {
        self.state().height
    }

    /// Transactions waiting in the mempool.
    pub fn mempool(&self) -> &[Tx] {
        &self.mempool
    }

    /// Adds a transaction to the mempool if it would be valid in the next block.
    pub fn submit(&mut self, tx: Tx) -> Result<(), Reject> {
        // Replay the mempool as mining would: each transaction on a copy, kept
        // only if it applies.
        let mut trial = self.next_state();
        let h = trial.height;
        let mut index = 1u32;
        for t in &self.mempool {
            let mut next = trial.clone();
            if next.apply(t, h, index).is_ok() {
                trial = next;
                index += 1;
            }
        }
        trial.apply(&tx, h, index)?;
        self.mempool.push(tx);
        Ok(())
    }

    fn next_state(&self) -> State {
        let mut s = self.state().clone();
        s.height += 1;
        if s.switch_height == Some(s.height) && s.turnstile.is_none() {
            s.turnstile = Some((s.pool_transparent, s.pool_ironwood));
            s.ironwood_available = Some(s.pool_ironwood);
            s.orchard_available = Some(s.pool_orchard);
        }
        // Shielded claims settle at the first block after each epoch.
        if let Some(switch) = s.switch_height {
            let since = s.height.saturating_sub(switch);
            if s.height > switch && since >= s.params.claim_window {
                let past = since - s.params.claim_window;
                if past.is_multiple_of(s.params.settlement_epoch) {
                    let epoch = past / s.params.settlement_epoch;
                    debug_assert_eq!(s.params.settlement_offset(epoch), since);
                    let h = s.height;
                    s.settle(epoch, h);
                }
            }
        }
        s
    }

    /// Mines a block with a coinbase and the given transactions in order.
    /// Invalid transactions are dropped; the ids of the rejected ones are returned.
    pub fn mine_with(&mut self, coinbase_outputs: Vec<TxOut>, txs: Vec<Tx>) -> Vec<(Tx, Reject)> {
        let mut s = self.next_state();
        let h = s.height;
        let coinbase = Tx::Coinbase {
            outputs: coinbase_outputs,
            ironwood: vec![],
            height: h,
        };
        let mut included = vec![];
        let mut rejected = vec![];
        match s.apply(&coinbase, h, 0) {
            Ok(()) => included.push(coinbase),
            Err(e) => rejected.push((coinbase, e)),
        }
        for tx in txs {
            let mut trial = s.clone();
            match trial.apply(&tx, h, included.len() as u32) {
                Ok(()) => {
                    s = trial;
                    included.push(tx);
                }
                Err(e) => rejected.push((tx, e)),
            }
        }
        self.blocks.push(Block {
            height: h,
            txs: included,
        });
        self.states.push(s);
        rejected
    }

    /// Mines a block from the mempool.
    pub fn mine(&mut self) -> Vec<(Tx, Reject)> {
        let txs = std::mem::take(&mut self.mempool);
        self.mine_with(vec![], txs)
    }

    /// Mines a block whose coinbase also creates Ironwood outputs.
    pub fn mine_funding(&mut self, outputs: Vec<TxOut>, ironwood: Vec<IronwoodOutput>) -> [u8; 32] {
        let mut s = self.next_state();
        let h = s.height;
        let coinbase = Tx::Coinbase {
            outputs,
            ironwood,
            height: h,
        };
        s.apply(&coinbase, h, 0).expect("valid funding");
        let txid = coinbase.txid();
        self.blocks.push(Block {
            height: h,
            txs: vec![coinbase],
        });
        self.states.push(s);
        txid
    }

    /// Mines `n` empty blocks.
    pub fn mine_empty(&mut self, n: u32) {
        for _ in 0..n {
            let rejected = self.mine_with(vec![], vec![]);
            debug_assert!(rejected.is_empty());
        }
    }

    /// Removes the last `n` blocks and returns their non coinbase transactions.
    pub fn reorg(&mut self, n: u32) -> Vec<Tx> {
        let mut out = vec![];
        for _ in 0..n {
            self.states.pop();
            if let Some(b) = self.blocks.pop() {
                out.extend(
                    b.txs
                        .into_iter()
                        .filter(|t| !matches!(t, Tx::Coinbase { .. })),
                );
            }
        }
        out
    }

    /// Where a transaction was mined: (height, index).
    pub fn find(&self, txid: &[u8; 32]) -> Option<(Height, u32)> {
        for b in &self.blocks {
            for (i, t) in b.txs.iter().enumerate() {
                if &t.txid() == txid {
                    return Some((b.height, i as u32));
                }
            }
        }
        None
    }

    /// Sets the switch height, as a network upgrade would.
    pub fn schedule_switch(&mut self, height: Height) {
        let s = self.states.last_mut().expect("genesis");
        if s.switch_height.is_none() {
            s.switch_height = Some(height);
        }
    }

    /// Adds donations to the canary bounty pool.
    pub fn fund_canary_bounty(&mut self, value: u64) {
        self.states.last_mut().expect("genesis").canary_bounty += value;
    }
}

/// Signs every transparent input of a transfer with the given private keys (by input order).
pub fn sign_transfer(tx: &mut Tx, keys: &[[u8; 32]]) {
    let sighash = tx.sighash();
    if let Tx::Transfer { inputs, .. } = tx {
        for (input, key) in inputs.iter_mut().zip(keys) {
            let sk = SigningKey::from_bytes(key.into()).expect("valid key");
            let sig: Signature = sk.sign(&sighash);
            input.signature = sig.to_bytes().to_vec();
        }
    }
}

/// Parses `OP_m <33-byte key>... OP_n OP_CHECKMULTISIG`, returning m and the keys.
pub fn parse_multisig(script: &[u8]) -> Option<(usize, Vec<Vec<u8>>)> {
    let op_n = |b: u8| {
        if (0x51..=0x60).contains(&b) {
            Some((b - 0x50) as usize)
        } else {
            None
        }
    };
    let m = op_n(*script.first()?)?;
    let mut keys = vec![];
    let mut i = 1;
    while i < script.len() && script[i] == 0x21 {
        keys.push(script.get(i + 1..i + 34)?.to_vec());
        i += 34;
    }
    let n = op_n(*script.get(i)?)?;
    if script.get(i + 1) != Some(&0xae)
        || i + 2 != script.len()
        || n != keys.len()
        || m == 0
        || m > n
    {
        return None;
    }
    Some((m, keys))
}

/// A multisig redeem script for m of the given compressed public keys.
pub fn multisig_script(m: usize, keys: &[[u8; 33]]) -> Vec<u8> {
    let mut s = vec![0x50 + m as u8];
    for k in keys {
        s.push(0x21);
        s.extend_from_slice(k);
    }
    s.push(0x50 + keys.len() as u8);
    s.push(0xae);
    s
}

/// Signs a multisig transfer with the given private keys (in key order).
pub fn sign_multisig(tx: &mut Tx, keys: &[[u8; 32]]) {
    let sighash = tx.sighash();
    if let Tx::MultisigTransfer { signatures, .. } = tx {
        signatures.clear();
        for key in keys {
            let sk = SigningKey::from_bytes(key.into()).expect("valid key");
            let sig: Signature = sk.sign(&sighash);
            signatures.push(sig.to_bytes().to_vec());
        }
    }
}
