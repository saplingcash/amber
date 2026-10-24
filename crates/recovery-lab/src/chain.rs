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
use zcash_recovery::hash::{blake2b_256, hash160};
use zcash_recovery::ironwood::{check_opening, IronwoodOpening};
use zcash_recovery::p2pq;
use zcash_recovery::registry::{transparent_payload, Registration};
use zcash_recovery::transparent::{check_hd, check_preimage, ExtendedPrivateKey, HdPath, Script};
use zcash_recovery::Params;

/// A block height.
pub type Height = u32;

/// The position of an item on chain, ordered by height, then transaction, then item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Position {
    /// Block height.
    pub height: Height,
    /// Transaction index in the block.
    pub tx: u32,
    /// Item index in the transaction.
    pub item: u32,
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
    /// Recovery commitments.
    Commit {
        /// The commitments.
        commitments: Vec<[u8; 32]>,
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
            _ => {}
        }
        let bytes = serde_json::to_vec(&t).expect("serializable");
        blake2b_256(b"ZcashRecovLabSig", &[&bytes])
    }

    /// Bytes of reveal data a claim carries (anchor, destination, salt, references, openings).
    pub fn claim_size(&self) -> Option<usize> {
        let Tx::Claim(c) = self else { return None };
        let anchor = match &c.anchor {
            ClaimAnchor::Open { anchor, .. } => 1 + anchor.material().len() + 11 + 40,
            ClaimAnchor::Registered { .. } => 32,
        };
        let items: usize = c
            .items
            .iter()
            .map(|i| match i {
                ClaimItem::Ironwood(_) => zcash_recovery::ironwood::OPENING_SIZE,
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
    pub ironwood_cmx: HashSet<[u8; 32]>,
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
    /// First position of each recovery commitment.
    pub commitments: HashMap<[u8; 32], Position>,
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
}

impl State {
    fn new(params: Params, canary_targets: Vec<(CanaryCurve, Vec<u8>)>) -> Self {
        Self {
            height: 0,
            params,
            switch_height: None,
            canary_targets,
            utxos: BTreeMap::new(),
            voided: HashSet::new(),
            revealed: HashSet::new(),
            ironwood_cmx: HashSet::new(),
            ironwood_nf: HashSet::new(),
            pool_transparent: 0,
            pool_ironwood: 0,
            turnstile: None,
            claimed: (0, 0),
            commitments: HashMap::new(),
            registrations: HashMap::new(),
            first_registration: HashMap::new(),
            anchor_destination: HashMap::new(),
            claims: HashMap::new(),
            canary_bounty: 0,
            claim_fees: 0,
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
                    self.ironwood_cmx.insert(o.cmx);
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
                    self.revealed.insert(input.public_key.clone());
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
                    self.ironwood_cmx.insert(o.cmx);
                }
                if let Some(script) = op_return {
                    if let Some(reg) = Registration::from_script(script) {
                        if let Registration::Transparent(_) = reg {
                            if spent_addresses.is_empty() {
                                return Err(rule(
                                    "a type T registration must spend a transparent input",
                                ));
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
                                },
                                registration: reg,
                                addresses: spent_addresses,
                            },
                        );
                    }
                }
                Ok(())
            }
            Tx::Commit { commitments } => {
                if commitments.is_empty() || commitments.len() > 8 {
                    return Err(rule("a commitment bundle carries 1 to 8 commitments"));
                }
                for (i, c) in commitments.iter().enumerate() {
                    self.commitments.entry(*c).or_insert(Position {
                        height: h,
                        tx: tx_index,
                        item: i as u32,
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
        if claim.items.len() as u32 > self.params.max_claimed_coins_per_block {
            return Err(rule("too many coins in one claim"));
        }
        let switch = self.switch_height.expect("switched");
        let (class, position) = match &claim.anchor {
            ClaimAnchor::Open { anchor, commitment } => {
                let c = anchor.commitment(&claim.dest, &claim.salt, &claim.terms);
                let pos = *self
                    .commitments
                    .get(&c)
                    .ok_or(rule("commitment not found"))?;
                if pos != *commitment {
                    return Err(rule("commitment position does not match"));
                }
                if pos.height + self.params.commit_depth > h {
                    return Err(rule("commitment is not deep enough"));
                }
                let tag = anchor.key_tag();
                match self.anchor_destination.get(&tag) {
                    Some((p, d, t)) if *p < pos && (*d != claim.dest || *t != claim.terms) => {
                        return Err(rule(
                            "an earlier commitment fixes this anchor's destination",
                        ));
                    }
                    Some((p, _, _)) if *p <= pos => {}
                    _ => {
                        self.anchor_destination
                            .insert(tag, (pos, claim.dest, claim.terms));
                    }
                }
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
        for item in &claim.items {
            match (&claim.anchor, item) {
                (
                    ClaimAnchor::Open {
                        anchor: Anchor::IronwoodSk(sk),
                        ..
                    },
                    ClaimItem::Ironwood(opening),
                ) => {
                    let n = check_opening(sk, opening)?;
                    if !self.ironwood_cmx.contains(&n.cmx) {
                        return Err(rule("note commitment not in the Ironwood tree"));
                    }
                    if self.ironwood_nf.contains(&n.nf) {
                        return Err(rule("note was spent before the switch"));
                    }
                    coins.push((Coin::Ironwood(n.nf), n.value, true));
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
        let mut trial = self.next_state();
        let h = trial.height;
        for (i, t) in self.mempool.iter().enumerate() {
            let _ = trial.apply(t, h, i as u32 + 1);
        }
        trial.apply(&tx, h, self.mempool.len() as u32 + 1)?;
        self.mempool.push(tx);
        Ok(())
    }

    fn next_state(&self) -> State {
        let mut s = self.state().clone();
        s.height += 1;
        if s.switch_height == Some(s.height) && s.turnstile.is_none() {
            s.turnstile = Some((s.pool_transparent, s.pool_ironwood));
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
