//! A standard world shared by the demo and the tests.
//!
//! Before the switch:
//! * Alice holds two Ironwood notes (one external, one change) and spends a third.
//! * Bob runs an HD transparent wallet. One address has spent, so its key is
//!   revealed; one has not. His account level viewing key has leaked.
//! * Carol holds a non HD key that never spent.
//! * Dave is an exchange hot wallet: a non HD key that spent, and registered.
//! * Erin holds a non HD key that spent and never registered.
//! * Frank finds a discrete logarithm and throws the canary.

use zcash_recovery::canary::{generator_times, CanaryCurve};
use zcash_recovery::p2pq::PqKeyPair;
use zcash_recovery::registry::{transparent_payload, Registration};
use zcash_recovery::transparent::{reduce_to_scalar_bytes, HdPath, Script};
use zcash_recovery::Params;

use crate::chain::{sign_transfer, IronwoodOutput, Lab, OutPoint, TransparentInput, Tx, TxOut};
use crate::rng::DetRng;
use crate::wallet::{HdWallet, HeldNote, IronwoodWallet, TransparentKey};

/// Small parameters so a full run takes a few hundred blocks.
pub const LAB_PARAMS: Params = Params {
    commit_depth: 6,
    dispute_window: 30,
    max_transparent_coins_per_block: 2000,
    max_shielded_notes_per_block: 200,
    max_claim_bytes_per_block: 500_000,
    max_stamped_commitments_per_block: 2000,
    // An easy target, so stamps are quick to find in tests.
    stamp_target_log2: 244,
    claim_fee_per_coin: 5000,
    claim_fee_per_byte: 1,
    claim_window: 200,
    settlement_epoch: 40,
    senior_age: 100,
};

/// One zatoshi based unit for readability.
pub const ZEC: u64 = 100_000_000;

/// A holder's post-quantum landing key.
pub struct Landing {
    /// The key pair.
    pub key: PqKeyPair,
    /// Its destination.
    pub dest: [u8; 32],
}

impl Landing {
    /// A landing key from a label.
    pub fn new(rng: &mut DetRng) -> Self {
        let mut seed = [0u8; 48];
        seed.copy_from_slice(&rng.bytes(48));
        let key = PqKeyPair::from_seed(&seed);
        let dest = key.dest();
        Self { key, dest }
    }
}

/// The world after the pre-switch history and the canary.
pub struct World {
    /// The chain.
    pub lab: Lab,
    /// Deterministic randomness.
    pub rng: DetRng,
    /// Alice's Ironwood account.
    pub alice: IronwoodWallet,
    /// Alice's unspent notes.
    pub alice_notes: Vec<HeldNote>,
    /// A note Alice spent before the switch.
    pub alice_spent_note: HeldNote,
    /// Alice's landing key.
    pub alice_landing: Landing,
    /// Bob's HD wallet.
    pub bob: HdWallet,
    /// Bob's revealed output (key on chain) and its path.
    pub bob_revealed: (OutPoint, HdPath),
    /// Bob's unrevealed output and its path.
    pub bob_unrevealed: (OutPoint, HdPath),
    /// Bob's landing key.
    pub bob_landing: Landing,
    /// Carol's never spent key and output.
    pub carol: (TransparentKey, OutPoint),
    /// Carol's landing key.
    pub carol_landing: Landing,
    /// Dave's key, his current output, and his registration (txid, dest, salt).
    pub dave: (TransparentKey, OutPoint),
    /// Dave's registration.
    pub dave_registration: ([u8; 32], [u8; 32], [u8; 32]),
    /// Dave's landing key.
    pub dave_landing: Landing,
    /// Erin's key and output.
    pub erin: (TransparentKey, OutPoint),
    /// Frank's canary bounty landing.
    pub frank_landing: Landing,
    /// The regtest canary logarithm.
    pub canary_x: [u8; 32],
    /// Value of each funded output.
    pub amounts: Amounts,
}

/// Amounts used in the world.
#[derive(Clone, Copy, Debug)]
pub struct Amounts {
    /// Alice's notes.
    pub alice: [u64; 2],
    /// Bob's outputs: (revealed change, unrevealed).
    pub bob: [u64; 2],
    /// Carol.
    pub carol: u64,
    /// Dave.
    pub dave: u64,
    /// Erin.
    pub erin: u64,
    /// Canary bounty.
    pub bounty: u64,
}

fn spend_p2pkh(
    lab: &mut Lab,
    key: &TransparentKey,
    prevout: OutPoint,
    outputs: Vec<TxOut>,
    op_return: Option<Vec<u8>>,
) -> OutPoint {
    let mut tx = Tx::Transfer {
        inputs: vec![TransparentInput {
            prevout,
            public_key: key.public.to_vec(),
            signature: vec![],
        }],
        outputs,
        ironwood_outputs: vec![],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return,
    };
    sign_transfer(&mut tx, &[key.secret]);
    let txid = tx.txid();
    let rejected = lab.mine_with(vec![], vec![tx]);
    assert!(
        rejected.is_empty(),
        "setup transfer rejected: {:?}",
        rejected
    );
    OutPoint { txid, index: 0 }
}

impl World {
    /// Builds the world with the given parameters. The switch is not yet thrown.
    pub fn before_switch(params: Params) -> World {
        let mut rng = DetRng::new("zcash-recovery lab world v1");
        let canary_x = reduce_to_scalar_bytes(&rng.bytes32());
        let canary_target =
            generator_times(CanaryCurve::Secp256k1, &canary_x).expect("valid scalar");
        let mut lab = Lab::new(params, vec![(CanaryCurve::Secp256k1, canary_target)]);
        let amounts = Amounts {
            alice: [12 * ZEC, 3 * ZEC],
            bob: [7 * ZEC, 5 * ZEC],
            carol: 4 * ZEC,
            dave: 1_000 * ZEC,
            erin: 2 * ZEC,
            bounty: 50 * ZEC,
        };

        // Alice: Ironwood notes from a shielded coinbase.
        let alice = IronwoodWallet::new(&mut rng);
        let n0 = alice.receive(&mut rng, 0, false, amounts.alice[0]);
        let n1 = alice.receive(&mut rng, 1, true, amounts.alice[1]);
        let n2 = alice.receive(&mut rng, 2, false, 9 * ZEC);
        lab.mine_funding(
            vec![],
            [&n0, &n1, &n2]
                .iter()
                .map(|n| IronwoodOutput {
                    cmx: n.cmx,
                    value: n.opening.value,
                })
                .collect(),
        );
        // Alice spends n2 before the switch: its nullifier goes on chain.
        let spend = Tx::Transfer {
            inputs: vec![],
            outputs: vec![],
            ironwood_outputs: vec![],
            ironwood_spends: vec![n2.nf],
            ironwood_value_out: 0,
            op_return: None,
        };
        assert!(lab.mine_with(vec![], vec![spend]).is_empty());

        // Bob: HD wallet. /0/0 is funded and then spent to change /1/0; /0/1 never spends.
        let bob = HdWallet::new(&mut rng);
        let p00 = HdPath {
            account: 0,
            change: 0,
            index: 0,
        };
        let p10 = HdPath {
            account: 0,
            change: 1,
            index: 0,
        };
        let p01 = HdPath {
            account: 0,
            change: 0,
            index: 1,
        };
        let k00 = bob.key(p00);
        let k10 = bob.key(p10);
        let k01 = bob.key(p01);

        // Carol, Dave, Erin: non HD keys.
        let carol = TransparentKey::random(&mut rng);
        let dave = TransparentKey::random(&mut rng);
        let erin = TransparentKey::random(&mut rng);

        let fund = lab.mine_funding(
            vec![
                TxOut::Transparent {
                    value: amounts.bob[0],
                    script: k00.p2pkh(),
                },
                TxOut::Transparent {
                    value: amounts.bob[1],
                    script: k01.p2pkh(),
                },
                TxOut::Transparent {
                    value: amounts.carol,
                    script: carol.p2pkh(),
                },
                TxOut::Transparent {
                    value: amounts.dave,
                    script: dave.p2pkh(),
                },
                TxOut::Transparent {
                    value: amounts.erin,
                    script: erin.p2pkh(),
                },
            ],
            vec![],
        );
        let op = |i| OutPoint {
            txid: fund,
            index: i,
        };

        // Bob spends /0/0 to his change address /1/0, revealing the /0/0 key.
        let bob_change = spend_p2pkh(
            &mut lab,
            &k00,
            op(0),
            vec![TxOut::Transparent {
                value: amounts.bob[0],
                script: k10.p2pkh(),
            }],
            None,
        );
        // Bob also spends the change once more, back to itself, so /1/0's key is revealed too.
        let bob_revealed = spend_p2pkh(
            &mut lab,
            &k10,
            bob_change,
            vec![TxOut::Transparent {
                value: amounts.bob[0],
                script: k10.p2pkh(),
            }],
            None,
        );

        // Dave registers: a self spend with a type T OP_RETURN.
        let dave_landing = Landing::new(&mut rng);
        let dave_salt = rng.bytes32();
        let reg = Registration::Transparent(transparent_payload(&dave_landing.dest, &dave_salt));
        let dave_out = spend_p2pkh(
            &mut lab,
            &dave,
            op(3),
            vec![TxOut::Transparent {
                value: amounts.dave,
                script: dave.p2pkh(),
            }],
            Some(reg.to_script()),
        );
        let dave_reg_txid = dave_out.txid;

        // Erin spends to herself once, revealing her key, and never registers.
        let erin_out = spend_p2pkh(
            &mut lab,
            &erin,
            op(4),
            vec![TxOut::Transparent {
                value: amounts.erin,
                script: erin.p2pkh(),
            }],
            None,
        );

        lab.fund_canary_bounty(amounts.bounty);
        let alice_landing = Landing::new(&mut rng);
        let bob_landing = Landing::new(&mut rng);
        let carol_landing = Landing::new(&mut rng);
        let frank_landing = Landing::new(&mut rng);

        World {
            lab,
            rng,
            alice,
            alice_notes: vec![n0, n1],
            alice_spent_note: n2,
            alice_landing,
            bob,
            bob_revealed: (bob_revealed, p10),
            bob_unrevealed: (op(1), p01),
            bob_landing,
            carol: (carol, op(2)),
            carol_landing,
            dave: (dave, dave_out),
            dave_registration: (dave_reg_txid, dave_landing.dest, dave_salt),
            dave_landing,
            erin: (erin, erin_out),
            frank_landing,
            canary_x,
            amounts,
        }
    }

    /// Frank throws the canary; the switch is active from the next block.
    pub fn throw_canary(&mut self) {
        let tx = Tx::Canary {
            curve: CanaryCurve::Secp256k1,
            x: self.canary_x,
            bounty_dest: self.frank_landing.dest,
        };
        let rejected = self.lab.mine_with(vec![], vec![tx]);
        assert!(rejected.is_empty(), "canary rejected: {:?}", rejected);
        // The block that makes the switch active.
        self.lab.mine_empty(1);
    }

    /// The world with the switch active.
    pub fn after_switch(params: Params) -> World {
        let mut w = World::before_switch(params);
        w.throw_canary();
        w
    }

    /// A commitment transaction for an anchor and destination with a fresh salt.
    pub fn commit(&mut self, anchor: &zcash_recovery::Anchor, dest: [u8; 32]) -> (Tx, [u8; 32]) {
        let salt = self.rng.bytes32();
        (
            Tx::Commit {
                commitments: vec![anchor.commitment(&dest, &salt, &zcash_recovery::Terms::NONE)],
                rooted: false,
                stamp: None,
            },
            salt,
        )
    }
}

/// The P2PKH script for a key, for tests.
pub fn p2pkh(key: &TransparentKey) -> Script {
    key.p2pkh()
}
