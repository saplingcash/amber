//! The attacks in DESIGN.md section 10 that a lab can play (censorship and
//! spam are bounded by the caps tested here, not simulated), by an adversary
//! that can compute discrete logarithms: it is handed the private key of every public
//! key that appeared, and the account node behind Bob's leaked viewing key.

use recovery_lab::chain::{
    sign_transfer, Claim, ClaimAnchor, ClaimItem, Position, Reject, TransparentInput, Tx, TxOut,
};
use recovery_lab::scenario::{Landing, World, LAB_PARAMS, ZEC};
use recovery_lab::wallet::TransparentKey;
use zcash_recovery::canary::CanaryCurve;
use zcash_recovery::hash::{find_stamp, hash160, merkle_path, merkle_root, stamp_valid};
use zcash_recovery::ironwood::IronwoodOpening;
use zcash_recovery::registry::{transparent_payload, Registration};
use zcash_recovery::transparent::{uncompressed_public_key, ExtendedPrivateKey, Script, HARDENED};
use zcash_recovery::{Anchor, Params, Terms};

fn commit_and_wait(w: &mut World, anchor: &Anchor, dest: [u8; 32]) -> ([u8; 32], Position) {
    let (tx, salt) = w.commit(anchor, dest);
    let txid = tx.txid();
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    let (h, i) = w.lab.find(&txid).unwrap();
    w.lab.mine_empty(w.lab.state().params.commit_depth);
    (
        salt,
        Position {
            height: h,
            tx: i,
            item: 0,
            leaf: 0,
        },
    )
}

fn claim(
    anchor: Anchor,
    commitment: Position,
    dest: [u8; 32],
    salt: [u8; 32],
    items: Vec<ClaimItem>,
) -> Tx {
    Tx::Claim(Claim {
        anchor: ClaimAnchor::Open {
            anchor,
            commitment,
            path: None,
        },
        dest,
        salt,
        items,
        terms: Terms::NONE,
    })
}

fn rejected_with(r: Vec<(Tx, Reject)>, text: &str) {
    assert_eq!(r.len(), 1, "expected one rejection, got {r:?}");
    let msg = r[0].1.to_string();
    assert!(msg.contains(text), "expected `{text}`, got `{msg}`");
}

/// Mines until every queued shielded claim has settled.
fn settle(w: &mut World) {
    w.lab
        .mine_empty(LAB_PARAMS.claim_window + LAB_PARAMS.commit_depth);
}

fn landed(w: &World, d: [u8; 32]) -> u64 {
    w.lab
        .state()
        .utxos
        .values()
        .filter_map(|o| match o {
            TxOut::P2pq { dest, value, .. } if *dest == d => Some(*value),
            _ => None,
        })
        .sum()
}

fn alice_claim(w: &mut World) -> (Tx, Position, [u8; 32]) {
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let dest = w.alice_landing.dest;
    let (salt, pos) = commit_and_wait(w, &anchor, dest);
    let items = w
        .alice_notes
        .iter()
        .map(|n| ClaimItem::Ironwood(n.opening.clone()))
        .collect();
    (claim(anchor, pos, dest, salt, items), pos, salt)
}

#[test]
fn honest_holders_recover_everything_recoverable() {
    let mut w = World::after_switch(LAB_PARAMS);

    // Alice, Ironwood.
    let (tx, _, _) = alice_claim(&mut w);
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());

    // Bob, HD anchor, both outputs (one revealed, one not).
    let anchor = Anchor::TransparentHd {
        key: w.bob.coin_node.key,
        chain_code: w.bob.coin_node.chain_code,
    };
    let dest = w.bob_landing.dest;
    let (salt, pos) = commit_and_wait(&mut w, &anchor, dest);
    let items = vec![
        ClaimItem::TransparentHd {
            outpoint: w.bob_revealed.0,
            path: w.bob_revealed.1,
        },
        ClaimItem::TransparentHd {
            outpoint: w.bob_unrevealed.0,
            path: w.bob_unrevealed.1,
        },
    ];
    assert!(w
        .lab
        .mine_with(vec![], vec![claim(anchor, pos, dest, salt, items)])
        .is_empty());

    // Carol, never spent: preimage anchor.
    let anchor = Anchor::TransparentPreimage(w.carol.0.public.to_vec());
    let dest = w.carol_landing.dest;
    let (salt, pos) = commit_and_wait(&mut w, &anchor, dest);
    let items = vec![ClaimItem::Transparent {
        outpoint: w.carol.1,
    }];
    assert!(w
        .lab
        .mine_with(vec![], vec![claim(anchor, pos, dest, salt, items)])
        .is_empty());

    // Dave, registered: no commitment needed.
    let (reg, dest, salt) = w.dave_registration;
    let tx = Tx::Claim(Claim {
        anchor: ClaimAnchor::Registered { registration: reg },
        dest,
        salt,
        items: vec![ClaimItem::Transparent { outpoint: w.dave.1 }],
        terms: Terms::NONE,
    });
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());

    // Every landing matures and can be spent with SLH-DSA.
    settle(&mut w);
    w.lab.mine_empty(LAB_PARAMS.dispute_window);
    let s = w.lab.state();
    let landings: Vec<_> = s
        .utxos
        .iter()
        .filter_map(|(op, o)| match o {
            TxOut::P2pq { dest, value, .. } => Some((*op, *dest, *value)),
            _ => None,
        })
        .collect();
    let total: u64 = landings.iter().map(|l| l.2).sum();
    let a = w.amounts;
    let gross = a.alice[0] + a.alice[1] + a.bob[0] + a.bob[1] + a.carol + a.dave + a.bounty;
    assert_eq!(total + s.claim_fees, gross);
    assert!(s.claim_fees > 0);

    let (op, _, value) = *landings
        .iter()
        .find(|l| l.1 == w.alice_landing.dest)
        .unwrap();
    let new_dest = Landing::new(&mut w.rng).dest;
    let mut spend = Tx::P2pqSpend {
        input: op,
        public_key: w.alice_landing.key.public.to_vec(),
        signature: vec![],
        outputs: vec![(value - 10_000, new_dest)],
    };
    let sig = w.alice_landing.key.sign(&spend.sighash()).unwrap();
    if let Tx::P2pqSpend { signature, .. } = &mut spend {
        *signature = sig;
    }
    assert!(w.lab.mine_with(vec![], vec![spend]).is_empty());
}

#[test]
fn ironwood_theft_and_inflation_fail() {
    let mut w = World::after_switch(LAB_PARAMS);
    let attacker_dest = Landing::new(&mut w.rng).dest;

    // A random sk cannot reproduce Alice's address, so the note does not rebuild.
    let fake = Anchor::IronwoodSk(w.rng.bytes32());
    let (salt, pos) = commit_and_wait(&mut w, &fake, attacker_dest);
    let items = vec![ClaimItem::Ironwood(w.alice_notes[0].opening.clone())];
    let r = w
        .lab
        .mine_with(vec![], vec![claim(fake, pos, attacker_dest, salt, items)]);
    assert_eq!(r.len(), 1, "theft must fail: {r:?}");

    // Alice cannot inflate her own note.
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let (salt, pos) = {
        let d = w.alice_landing.dest;
        commit_and_wait(&mut w, &anchor, d)
    };
    let mut inflated = w.alice_notes[0].opening.clone();
    inflated.value += ZEC;
    let r = w.lab.mine_with(
        vec![],
        vec![claim(
            anchor,
            pos,
            w.alice_landing.dest,
            salt,
            vec![ClaimItem::Ironwood(inflated)],
        )],
    );
    rejected_with(r, "not in the Ironwood tree");
}

#[test]
fn double_recovery_and_spent_notes_fail() {
    let mut w = World::after_switch(LAB_PARAMS);
    let (tx, pos, salt) = alice_claim(&mut w);
    assert!(w.lab.mine_with(vec![], vec![tx.clone()]).is_empty());
    let r = w.lab.mine_with(vec![], vec![tx]);
    rejected_with(r, "an equal or stronger claim exists");

    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let items = vec![ClaimItem::Ironwood(w.alice_spent_note.opening.clone())];
    let r = w.lab.mine_with(
        vec![],
        vec![claim(anchor, pos, w.alice_landing.dest, salt, items)],
    );
    rejected_with(r, "spent before the switch");
}

#[test]
fn front_running_a_reveal_fails() {
    let mut w = World::after_switch(LAB_PARAMS);
    let (tx, _, _) = alice_claim(&mut w);
    w.lab.submit(tx).unwrap();

    // The adversary reads sk from the mempool and races with its own commitment.
    let seen = w.lab.mempool()[0].clone();
    let Tx::Claim(Claim {
        anchor: ClaimAnchor::Open { anchor, .. },
        items,
        ..
    }) = seen
    else {
        panic!()
    };
    let thief = Landing::new(&mut w.rng).dest;
    let (ctx, csalt) = w.commit(&anchor, thief);
    let ctxid = ctx.txid();
    // A miner on the adversary's side puts its commitment first, then the claim.
    let alice_tx = w.lab.mempool()[0].clone();
    assert!(w.lab.mine_with(vec![], vec![ctx, alice_tx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    let cpos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };

    // Too young now.
    let r = w.lab.mine_with(
        vec![],
        vec![claim(anchor.clone(), cpos, thief, csalt, items.clone())],
    );
    rejected_with(r, "not deep enough");
    // Deep enough later, but Alice's earlier commitment fixed the destination.
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let r = w
        .lab
        .mine_with(vec![], vec![claim(anchor, cpos, thief, csalt, items)]);
    rejected_with(r, "fixes this anchor's destination");
}

#[test]
fn a_shallow_reorg_does_not_help_a_front_runner() {
    let mut w = World::after_switch(LAB_PARAMS);
    let (tx, _, _) = alice_claim(&mut w);
    assert!(w.lab.mine_with(vec![], vec![tx.clone()]).is_empty());
    let Tx::Claim(Claim {
        anchor: ClaimAnchor::Open { anchor, .. },
        items,
        ..
    }) = tx.clone()
    else {
        panic!()
    };

    // The adversary rewrites the last block, which held Alice's claim, and
    // puts its own commitment and claim first.
    let orphaned = w.lab.reorg(1);
    assert_eq!(orphaned.len(), 1);
    let thief = Landing::new(&mut w.rng).dest;
    let (ctx, csalt) = w.commit(&anchor, thief);
    let ctxid = ctx.txid();
    assert!(w.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    let cpos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };
    let r = w.lab.mine_with(
        vec![],
        vec![claim(anchor, cpos, thief, csalt, items), tx.clone()],
    );
    rejected_with(r, "not deep enough");
    // Alice's claim, re-included in the same block, settles for her.
    settle(&mut w);
    let paid = landed(&w, w.alice_landing.dest);
    let Tx::Claim(c) = &tx else { panic!() };
    assert_eq!(
        paid,
        w.amounts.alice[0] + w.amounts.alice[1] - c.fee(&LAB_PARAMS)
    );
}

#[test]
fn a_leaked_viewing_key_gives_only_a_weak_claim_that_the_holder_overrides() {
    let mut w = World::after_switch(LAB_PARAMS);
    let thief = Landing::new(&mut w.rng).dest;

    // From Bob's leaked account viewing key, discrete logs give the account node.
    let account = w.bob.account_node(0);
    let leaked_child = account.derive(&[0, 1]).unwrap();
    let leaked_key = TransparentKey::from_extended(&leaked_child);

    // The account node is not an HD anchor: derivation from it misses the outputs.
    let wrong = Anchor::TransparentHd {
        key: account.key,
        chain_code: account.chain_code,
    };
    let (salt, pos) = commit_and_wait(&mut w, &wrong, thief);
    let item = ClaimItem::TransparentHd {
        outpoint: w.bob_unrevealed.0,
        path: w.bob_unrevealed.1,
    };
    let r = w
        .lab
        .mine_with(vec![], vec![claim(wrong, pos, thief, salt, vec![item])]);
    rejected_with(r, "anchor does not match");

    // The unrevealed child key works as a class P preimage claim...
    let pre = Anchor::TransparentPreimage(leaked_key.public.to_vec());
    let (salt, pos) = commit_and_wait(&mut w, &pre, thief);
    let item = ClaimItem::Transparent {
        outpoint: w.bob_unrevealed.0,
    };
    assert!(w
        .lab
        .mine_with(vec![], vec![claim(pre, pos, thief, salt, vec![item])])
        .is_empty());

    // ...but Bob's HD anchor overrides it inside the dispute window.
    let anchor = Anchor::TransparentHd {
        key: w.bob.coin_node.key,
        chain_code: w.bob.coin_node.chain_code,
    };
    let (salt, pos) = {
        let d = w.bob_landing.dest;
        commit_and_wait(&mut w, &anchor, d)
    };
    let item = ClaimItem::TransparentHd {
        outpoint: w.bob_unrevealed.0,
        path: w.bob_unrevealed.1,
    };
    assert!(w
        .lab
        .mine_with(
            vec![],
            vec![claim(anchor, pos, w.bob_landing.dest, salt, vec![item])]
        )
        .is_empty());

    w.lab.mine_empty(LAB_PARAMS.dispute_window);
    let s = w.lab.state();
    let to = |d: [u8; 32]| -> u64 {
        s.utxos
            .values()
            .filter_map(|o| match o {
                TxOut::P2pq { dest, value, .. } if *dest == d => Some(*value),
                _ => None,
            })
            .sum()
    };
    assert_eq!(to(thief), 0);
    // Bob receives the coin minus both claim fees: the weak claim's fee went
    // to its miner and cannot be voided, so the coin bears it.
    assert_eq!(to(w.bob_landing.dest) + s.claim_fees, w.amounts.bob[1]);
}

#[test]
fn a_preimage_already_on_chain_is_not_an_anchor() {
    let mut w = World::after_switch(LAB_PARAMS);
    let thief = Landing::new(&mut w.rng).dest;
    // Erin's and Dave's keys were revealed by their spends.
    for (key, out) in [w.erin.clone(), w.dave.clone()] {
        let pre = Anchor::TransparentPreimage(key.public.to_vec());
        let (salt, pos) = commit_and_wait(&mut w, &pre, thief);
        let r = w.lab.mine_with(
            vec![],
            vec![claim(
                pre,
                pos,
                thief,
                salt,
                vec![ClaimItem::Transparent { outpoint: out }],
            )],
        );
        rejected_with(r, "revealed on chain");
    }
}

#[test]
fn a_later_forged_registration_loses_to_the_holders_earlier_one() {
    let mut w = World::before_switch(LAB_PARAMS);
    let thief_landing = Landing::new(&mut w.rng);
    let thief_salt = w.rng.bytes32();

    // The adversary sends dust to Dave's address, then forges a spend of it
    // (Dave's key is revealed, so a discrete log gives his private key) that
    // carries its own registration.
    let attacker = TransparentKey::random(&mut w.rng);
    let fund = w.lab.mine_funding(
        vec![TxOut::Transparent {
            value: ZEC,
            script: attacker.p2pkh(),
        }],
        vec![],
    );
    let mut dust = Tx::Transfer {
        inputs: vec![TransparentInput {
            prevout: recovery_lab::chain::OutPoint {
                txid: fund,
                index: 0,
            },
            public_key: attacker.public.to_vec(),
            signature: vec![],
        }],
        outputs: vec![TxOut::Transparent {
            value: 1_000,
            script: w.dave.0.p2pkh(),
        }],
        ironwood_outputs: vec![],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: None,
    };
    sign_transfer(&mut dust, &[attacker.secret]);
    let dust_txid = dust.txid();
    assert!(w.lab.mine_with(vec![], vec![dust]).is_empty());
    let forged_key = w.dave.0.secret; // what the discrete log oracle returns
    let reg = Registration::Transparent(transparent_payload(&thief_landing.dest, &thief_salt));
    let mut forged = Tx::Transfer {
        inputs: vec![TransparentInput {
            prevout: recovery_lab::chain::OutPoint {
                txid: dust_txid,
                index: 0,
            },
            public_key: w.dave.0.public.to_vec(),
            signature: vec![],
        }],
        outputs: vec![],
        ironwood_outputs: vec![],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: Some(reg.to_script()),
    };
    sign_transfer(&mut forged, &[forged_key]);
    let forged_txid = forged.txid();
    assert!(w.lab.mine_with(vec![], vec![forged]).is_empty());

    w.throw_canary();
    let tx = Tx::Claim(Claim {
        anchor: ClaimAnchor::Registered {
            registration: forged_txid,
        },
        dest: thief_landing.dest,
        salt: thief_salt,
        items: vec![ClaimItem::Transparent { outpoint: w.dave.1 }],
        terms: Terms::NONE,
    });
    let r = w.lab.mine_with(vec![], vec![tx]);
    rejected_with(r, "an earlier registration covers this address");
}

#[test]
fn an_unregistered_revealed_non_hd_key_is_recoverable_by_nobody() {
    let mut w = World::after_switch(LAB_PARAMS);
    let thief = Landing::new(&mut w.rng).dest;
    // No HD anchor exists for Erin's random key, her key is on chain, and she
    // never registered. The only remaining route, a registration, must predate the switch.
    let reg = Registration::Transparent(transparent_payload(&thief, &[0; 32]));
    let mut late = Tx::Transfer {
        inputs: vec![TransparentInput {
            prevout: w.erin.1,
            public_key: w.erin.0.public.to_vec(),
            signature: vec![],
        }],
        outputs: vec![TxOut::Transparent {
            value: w.amounts.erin,
            script: w.erin.0.p2pkh(),
        }],
        ironwood_outputs: vec![],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: Some(reg.to_script()),
    };
    sign_transfer(&mut late, &[w.erin.0.secret]);
    let r = w.lab.mine_with(vec![], vec![late]);
    rejected_with(r, "elliptic curve spends are disabled after the switch");
    assert!(w.lab.state().utxos.contains_key(&w.erin.1));
}

#[test]
fn the_switch_disables_elliptic_curve_spends_even_with_valid_signatures() {
    let mut w = World::after_switch(LAB_PARAMS);
    let mut tx = Tx::Transfer {
        inputs: vec![TransparentInput {
            prevout: w.carol.1,
            public_key: w.carol.0.public.to_vec(),
            signature: vec![],
        }],
        outputs: vec![TxOut::Transparent {
            value: w.amounts.carol,
            script: w.carol.0.p2pkh(),
        }],
        ironwood_outputs: vec![],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: None,
    };
    sign_transfer(&mut tx, &[w.carol.0.secret]);
    let r = w.lab.mine_with(vec![], vec![tx]);
    rejected_with(r, "disabled after the switch");
    let shielded = Tx::Transfer {
        inputs: vec![],
        outputs: vec![],
        ironwood_outputs: vec![],
        ironwood_spends: vec![w.alice_notes[0].nf],
        ironwood_value_out: 0,
        op_return: None,
    };
    let r = w.lab.mine_with(vec![], vec![shielded]);
    rejected_with(r, "disabled after the switch");
}

#[test]
fn canaries_and_landings_check_their_cryptography() {
    let mut w = World::before_switch(LAB_PARAMS);
    let mut wrong = w.canary_x;
    wrong[31] ^= 1;
    let r = w.lab.mine_with(
        vec![],
        vec![Tx::Canary {
            curve: CanaryCurve::Secp256k1,
            x: wrong,
            bounty_dest: [0; 32],
        }],
    );
    rejected_with(r, "invalid canary");
    // Claims are not valid before the switch.
    let (tx, _, _) = alice_claim(&mut w);
    let r = w.lab.mine_with(vec![], vec![tx]);
    rejected_with(r, "only after the switch");

    w.throw_canary();
    // Carol's class P claim lands with the dispute window as maturity.
    let pre = Anchor::TransparentPreimage(w.carol.0.public.to_vec());
    let (salt, pos) = {
        let d = w.carol_landing.dest;
        commit_and_wait(&mut w, &pre, d)
    };
    let item = ClaimItem::Transparent {
        outpoint: w.carol.1,
    };
    assert!(w
        .lab
        .mine_with(
            vec![],
            vec![claim(pre, pos, w.carol_landing.dest, salt, vec![item])]
        )
        .is_empty());
    let (op, value) = w
        .lab
        .state()
        .utxos
        .iter()
        .find_map(|(op, o)| match o {
            TxOut::P2pq { dest, value, .. } if *dest == w.carol_landing.dest => Some((*op, *value)),
            _ => None,
        })
        .unwrap();
    let sign = |key: &zcash_recovery::p2pq::PqKeyPair, mut spend: Tx| -> Tx {
        let sig = key.sign(&spend.sighash()).unwrap();
        if let Tx::P2pqSpend { signature, .. } = &mut spend {
            *signature = sig;
        }
        spend
    };
    let next = Landing::new(&mut w.rng).dest;
    let own = sign(
        &w.carol_landing.key,
        Tx::P2pqSpend {
            input: op,
            public_key: w.carol_landing.key.public.to_vec(),
            signature: vec![],
            outputs: vec![(value, next)],
        },
    );
    // Before maturity even the holder's own key cannot spend it.
    let r = w.lab.mine_with(vec![], vec![own.clone()]);
    rejected_with(r, "not matured");
    // After maturity another key cannot, and the holder's can.
    w.lab.mine_empty(LAB_PARAMS.dispute_window);
    let thief = Landing::new(&mut w.rng);
    let stolen = sign(
        &thief.key,
        Tx::P2pqSpend {
            input: op,
            public_key: thief.key.public.to_vec(),
            signature: vec![],
            outputs: vec![(value, thief.dest)],
        },
    );
    let r = w.lab.mine_with(vec![], vec![stolen]);
    rejected_with(r, "anchor does not match");
    assert!(w.lab.mine_with(vec![], vec![own]).is_empty());
}

/// A fresh chain whose Ironwood pool holds old (senior) and recent (junior)
/// notes, and a counterfeit made before the switch: its commitment is in the
/// tree but no value entered the pool for it. Real value: 15 + 9 + 6 = 30 ZEC.
/// Claimed value: 45 ZEC.
struct CounterfeitWorld {
    lab: recovery_lab::chain::Lab,
    rng: recovery_lab::rng::DetRng,
    alice: (
        recovery_lab::wallet::IronwoodWallet,
        recovery_lab::wallet::HeldNote,
    ),
    carla: (
        recovery_lab::wallet::IronwoodWallet,
        recovery_lab::wallet::HeldNote,
    ),
    ben: (
        recovery_lab::wallet::IronwoodWallet,
        recovery_lab::wallet::HeldNote,
    ),
    mallory: (
        recovery_lab::wallet::IronwoodWallet,
        recovery_lab::wallet::HeldNote,
    ),
}

fn counterfeit_world() -> CounterfeitWorld {
    use recovery_lab::chain::{IronwoodOutput, Lab};
    use recovery_lab::rng::DetRng;
    use recovery_lab::wallet::IronwoodWallet;
    use zcash_recovery::canary::generator_times;
    use zcash_recovery::transparent::reduce_to_scalar_bytes;
    let mut rng = DetRng::new("counterfeit world");
    let x = reduce_to_scalar_bytes(&rng.bytes32());
    let target = generator_times(CanaryCurve::Secp256k1, &x).unwrap();
    let mut lab = Lab::new(LAB_PARAMS, vec![(CanaryCurve::Secp256k1, target)]);
    let note = |rng: &mut DetRng, v: u64| {
        let wallet = IronwoodWallet::new(rng);
        let n = wallet.receive(rng, 0, false, v);
        (wallet, n)
    };
    let alice = note(&mut rng, 15 * ZEC);
    let carla = note(&mut rng, 9 * ZEC);
    lab.mine_funding(
        vec![],
        vec![
            IronwoodOutput {
                cmx: alice.1.cmx,
                value: 15 * ZEC,
            },
            IronwoodOutput {
                cmx: carla.1.cmx,
                value: 9 * ZEC,
            },
        ],
    );
    lab.mine_empty(LAB_PARAMS.senior_age + 10);
    let ben = note(&mut rng, 6 * ZEC);
    let mallory = note(&mut rng, 15 * ZEC);
    lab.mine_funding(
        vec![],
        vec![IronwoodOutput {
            cmx: ben.1.cmx,
            value: 6 * ZEC,
        }],
    );
    let counterfeit = Tx::Transfer {
        inputs: vec![],
        outputs: vec![],
        ironwood_outputs: vec![IronwoodOutput {
            cmx: mallory.1.cmx,
            value: 0,
        }],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: None,
    };
    assert!(lab.mine_with(vec![], vec![counterfeit]).is_empty());
    let canary = Tx::Canary {
        curve: CanaryCurve::Secp256k1,
        x,
        bounty_dest: [0; 32],
    };
    assert!(lab.mine_with(vec![], vec![canary]).is_empty());
    lab.mine_empty(1);
    CounterfeitWorld {
        lab,
        rng,
        alice,
        carla,
        ben,
        mallory,
    }
}

fn claim_note(
    cw: &mut CounterfeitWorld,
    holder: &(
        recovery_lab::wallet::IronwoodWallet,
        recovery_lab::wallet::HeldNote,
    ),
) -> ([u8; 32], u64) {
    let anchor = Anchor::IronwoodSk(holder.0.sk);
    let dest = Landing::new(&mut cw.rng).dest;
    let salt = cw.rng.bytes32();
    let ctx = Tx::Commit {
        commitments: vec![anchor.commitment(&dest, &salt, &Terms::NONE)],
        rooted: false,
        stamp: None,
    };
    let ctxid = ctx.txid();
    assert!(cw.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = cw.lab.find(&ctxid).unwrap();
    cw.lab.mine_empty(LAB_PARAMS.commit_depth);
    let pos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };
    let tx = claim(
        anchor,
        pos,
        dest,
        salt,
        vec![ClaimItem::Ironwood(holder.1.opening.clone())],
    );
    let Tx::Claim(c) = &tx else { unreachable!() };
    let fee = c.fee(&LAB_PARAMS);
    assert!(cw.lab.mine_with(vec![], vec![tx]).is_empty());
    (dest, fee)
}

fn landed_in(lab: &recovery_lab::chain::Lab, d: [u8; 32]) -> u64 {
    lab.state()
        .utxos
        .values()
        .filter_map(|o| match o {
            TxOut::P2pq { dest, value, .. } if *dest == d => Some(*value),
            _ => None,
        })
        .sum()
}

fn settle_lab(lab: &mut recovery_lab::chain::Lab) {
    lab.mine_empty(LAB_PARAMS.claim_window + LAB_PARAMS.commit_depth);
}

#[test]
fn a_counterfeit_that_claims_first_no_longer_takes_an_older_holders_value() {
    let mut cw = counterfeit_world();
    let pool = cw.lab.state().ironwood_available.unwrap();
    assert_eq!(pool, 30 * ZEC);
    // Mallory claims first, then Ben, then the older holders.
    let (mallory, ben, alice, carla) = (
        cw.mallory.clone(),
        cw.ben.clone(),
        cw.alice.clone(),
        cw.carla.clone(),
    );
    let (m_dest, m_fee) = claim_note(&mut cw, &mallory);
    let (b_dest, b_fee) = claim_note(&mut cw, &ben);
    let (a_dest, a_fee) = claim_note(&mut cw, &alice);
    let (c_dest, c_fee) = claim_note(&mut cw, &carla);
    settle_lab(&mut cw.lab);

    // Under first come, first served, Mallory would take 15, Ben 6, Alice
    // only the 9 left, and Carla nothing. Now the senior tier (Alice, Carla)
    // is paid in full despite claiming last.
    assert_eq!(landed_in(&cw.lab, a_dest), 15 * ZEC - a_fee);
    assert_eq!(landed_in(&cw.lab, c_dest), 9 * ZEC - c_fee);
    // The junior tier shares what is left, 6 ZEC, pro rata: Mallory gets
    // 15 x 6/21 instead of 15, and Ben 6 x 6/21.
    assert_eq!(landed_in(&cw.lab, m_dest) + m_fee, 15 * ZEC * 6 / 21);
    assert_eq!(landed_in(&cw.lab, b_dest) + b_fee, 6 * ZEC * 6 / 21);
    let s = cw.lab.state();
    assert!(s.claimed.1 <= pool);
    let report = s.settlements.iter().find(|r| r.senior.0 > 0).unwrap();
    assert_eq!(report.senior, (24 * ZEC, 24 * ZEC));
    assert_eq!(report.junior.0, 21 * ZEC);
    assert!(report.junior.1 <= 6 * ZEC && report.junior.1 + 1 >= 6 * ZEC);
}

#[test]
fn settlement_does_not_depend_on_claim_order() {
    let run = |order: [usize; 4]| -> Vec<u64> {
        let mut cw = counterfeit_world();
        let holders = [
            cw.alice.clone(),
            cw.carla.clone(),
            cw.ben.clone(),
            cw.mallory.clone(),
        ];
        let mut dests = [[0u8; 32]; 4];
        let mut fees = [0u64; 4];
        for i in order {
            let (d, f) = claim_note(&mut cw, &holders[i]);
            dests[i] = d;
            fees[i] = f;
        }
        settle_lab(&mut cw.lab);
        (0..4)
            .map(|i| landed_in(&cw.lab, dests[i]) + fees[i])
            .collect()
    };
    assert_eq!(run([3, 2, 0, 1]), run([0, 1, 2, 3]));
}

#[test]
fn a_claim_after_the_first_window_shares_only_what_is_left() {
    // The residual the first claim window leaves: a holder who claims only
    // after it shares what the window left. Here the window pays Carla, Ben
    // and Mallory in full (30 ZEC of real value covers their 30 ZEC), and
    // Alice, claiming late, finds nothing left.
    let mut cw = counterfeit_world();
    let (mallory, ben, alice, carla) = (
        cw.mallory.clone(),
        cw.ben.clone(),
        cw.alice.clone(),
        cw.carla.clone(),
    );
    claim_note(&mut cw, &mallory);
    claim_note(&mut cw, &ben);
    claim_note(&mut cw, &carla);
    settle_lab(&mut cw.lab);
    let (a_dest, _) = claim_note(&mut cw, &alice);
    cw.lab
        .mine_empty(LAB_PARAMS.settlement_epoch + LAB_PARAMS.commit_depth);
    assert_eq!(landed_in(&cw.lab, a_dest), 0);
    assert_eq!(cw.lab.state().ironwood_available, Some(0));
}

#[test]
fn proposed_parameters_open_a_commitment_exactly_at_its_depth() {
    // The full settlement under the proposed 180 day window is exercised with
    // LAB_PARAMS; here the proposed commitment depth is checked to the block.
    let p = Params::PROPOSED;
    let mut w = World::after_switch(p);
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let dest = w.alice_landing.dest;
    let (ctx, salt) = w.commit(&anchor, dest);
    let ctxid = ctx.txid();
    assert!(w.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    let pos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };
    let items: Vec<ClaimItem> = w
        .alice_notes
        .iter()
        .map(|n| ClaimItem::Ironwood(n.opening.clone()))
        .collect();
    let tx = claim(anchor, pos, dest, salt, items);
    w.lab.mine_empty(p.commit_depth - 2);
    // The next block is one short of the depth.
    rejected_with(w.lab.mine_with(vec![], vec![tx.clone()]), "not deep enough");
    let r = w.lab.mine_with(vec![], vec![tx]);
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(w.lab.height(), h + p.commit_depth);
}

#[test]
fn per_block_caps_bound_the_claims_in_a_block() {
    // Alice's claim has two Ironwood notes and 318 bytes of claim data.
    let p = Params {
        max_shielded_notes_per_block: 1,
        ..LAB_PARAMS
    };
    let mut w = World::after_switch(p);
    let (tx, _, _) = alice_claim(&mut w);
    rejected_with(w.lab.mine_with(vec![], vec![tx]), "block cap on claims");

    let p = Params {
        max_claim_bytes_per_block: 300,
        ..LAB_PARAMS
    };
    let mut w = World::after_switch(p);
    let (tx, _, _) = alice_claim(&mut w);
    rejected_with(w.lab.mine_with(vec![], vec![tx]), "block cap on claims");

    // Two transparent outputs per block: Bob's two outputs fill the block, so
    // Carol's claim waits for the next one.
    let p = Params {
        max_transparent_coins_per_block: 2,
        ..LAB_PARAMS
    };
    let mut w = World::after_switch(p);
    let bob = Anchor::TransparentHd {
        key: w.bob.coin_node.key,
        chain_code: w.bob.coin_node.chain_code,
    };
    let bob_dest = w.bob_landing.dest;
    let (bob_salt, bob_pos) = commit_and_wait(&mut w, &bob, bob_dest);
    let carol = Anchor::TransparentPreimage(w.carol.0.public.to_vec());
    let carol_dest = w.carol_landing.dest;
    let (carol_salt, carol_pos) = commit_and_wait(&mut w, &carol, carol_dest);
    let bob_tx = claim(
        bob,
        bob_pos,
        bob_dest,
        bob_salt,
        vec![
            ClaimItem::TransparentHd {
                outpoint: w.bob_revealed.0,
                path: w.bob_revealed.1,
            },
            ClaimItem::TransparentHd {
                outpoint: w.bob_unrevealed.0,
                path: w.bob_unrevealed.1,
            },
        ],
    );
    let carol_tx = claim(
        carol,
        carol_pos,
        carol_dest,
        carol_salt,
        vec![ClaimItem::Transparent {
            outpoint: w.carol.1,
        }],
    );
    rejected_with(
        w.lab.mine_with(vec![], vec![bob_tx, carol_tx.clone()]),
        "block cap on claims",
    );
    assert!(w.lab.mine_with(vec![], vec![carol_tx]).is_empty());
}

#[test]
fn an_aggregators_rooted_bundle_opens_with_a_merkle_path() {
    let mut w = World::after_switch(LAB_PARAMS);
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let dest = w.alice_landing.dest;
    let salt = w.rng.bytes32();
    let mine = anchor.commitment(&dest, &salt, &Terms::NONE);
    // The aggregator sees only commitments: Alice's and three other holders'.
    let leaves = vec![mine, w.rng.bytes32(), w.rng.bytes32(), w.rng.bytes32()];
    let root = merkle_root(&leaves);
    let ctx = Tx::Commit {
        commitments: vec![root],
        rooted: true,
        stamp: None,
    };
    let ctxid = ctx.txid();
    assert!(w.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let pos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };
    let items: Vec<ClaimItem> = w
        .alice_notes
        .iter()
        .map(|n| ClaimItem::Ironwood(n.opening.clone()))
        .collect();
    let with_path = |path| {
        Tx::Claim(Claim {
            anchor: ClaimAnchor::Open {
                anchor: anchor.clone(),
                commitment: pos,
                path,
            },
            dest,
            salt,
            terms: Terms::NONE,
            items: items.clone(),
        })
    };
    // Without the path, or with another leaf's path, the commitment is not found.
    rejected_with(
        w.lab.mine_with(vec![], vec![with_path(None)]),
        "commitment not found",
    );
    rejected_with(
        w.lab
            .mine_with(vec![], vec![with_path(merkle_path(&leaves, 1))]),
        "commitment not found under a root",
    );
    // An index with bits above the path's depth would name another position.
    let mut wide = merkle_path(&leaves, 0).unwrap();
    wide.index |= 1 << wide.siblings.len();
    rejected_with(
        w.lab.mine_with(vec![], vec![with_path(Some(wide))]),
        "leaf index must fit the path",
    );
    let r = w
        .lab
        .mine_with(vec![], vec![with_path(merkle_path(&leaves, 0))]);
    assert!(r.is_empty(), "{r:?}");
}

#[test]
fn fee_free_bundles_need_a_stamp_that_meets_the_target() {
    let p = Params {
        max_stamped_commitments_per_block: 1,
        ..LAB_PARAMS
    };
    let mut w = World::after_switch(p);
    let bundle = |w: &mut World| {
        let c = w.rng.bytes32();
        let mut body = vec![0b10u8, 1];
        body.extend_from_slice(&c);
        (c, body)
    };
    let (c, body) = bundle(&mut w);
    let mut bad = [0u8; 32];
    for n in 0u64.. {
        bad[..8].copy_from_slice(&n.to_le_bytes());
        if !stamp_valid(&body, &bad, p.stamp_target_log2) {
            break;
        }
    }
    let stamped = |c, stamp| Tx::Commit {
        commitments: vec![c],
        rooted: false,
        stamp: Some(stamp),
    };
    rejected_with(
        w.lab.mine_with(vec![], vec![stamped(c, bad)]),
        "stamp does not meet the target",
    );
    let good = find_stamp(&body, p.stamp_target_log2);
    let (c2, body2) = bundle(&mut w);
    let good2 = find_stamp(&body2, p.stamp_target_log2);
    // One stamped commitment per block here: the second waits.
    rejected_with(
        w.lab
            .mine_with(vec![], vec![stamped(c, good), stamped(c2, good2)]),
        "block cap on stamped commitments",
    );
    assert!(w.lab.mine_with(vec![], vec![stamped(c2, good2)]).is_empty());
    assert!(w.lab.state().commitments.contains_key(&c));
}

#[test]
fn a_revealed_key_is_not_an_anchor_in_any_encoding_or_wrapping() {
    let mut w = World::before_switch(LAB_PARAMS);
    // Erin's compressed key was revealed by a P2PKH spend. Coins also sit
    // under her uncompressed key's P2PKH, a P2SH-wrapped P2PK of her key, a
    // P2SH-wrapped P2PKH of it, and a P2SH-wrapped P2PK of a key that never
    // appeared.
    let erin_pk = w.erin.0.public.to_vec();
    let erin_full = uncompressed_public_key(&w.erin.0.secret).unwrap().to_vec();
    let fresh = TransparentKey::random(&mut w.rng);
    let p2pk = |pk: &[u8]| {
        let mut s = vec![0x21];
        s.extend_from_slice(pk);
        s.push(0xac);
        s
    };
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&hash160(&erin_pk));
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    // (anchor material, the output it would claim, the expected rejection)
    let cases: Vec<(Vec<u8>, Script, Option<&str>)> = vec![
        (
            erin_full.clone(),
            Script::P2pkh(hash160(&erin_full)),
            Some("revealed on chain"),
        ),
        (
            p2pk(&erin_pk),
            Script::P2sh(hash160(&p2pk(&erin_pk))),
            Some("the key inside the redeem script was revealed"),
        ),
        (p2pkh.clone(), Script::P2sh(hash160(&p2pkh)), Some("anchor")),
        (
            p2pk(&fresh.public),
            Script::P2sh(hash160(&p2pk(&fresh.public))),
            None,
        ),
    ];
    let fund = w.lab.mine_funding(
        cases
            .iter()
            .map(|(_, script, _)| TxOut::Transparent {
                value: ZEC,
                script: script.clone(),
            })
            .collect(),
        vec![],
    );
    w.throw_canary();
    let dest = Landing::new(&mut w.rng).dest;
    for (index, (material, _, expected)) in cases.into_iter().enumerate() {
        let anchor = Anchor::TransparentPreimage(material);
        let (salt, pos) = commit_and_wait(&mut w, &anchor, dest);
        let tx = claim(
            anchor,
            pos,
            dest,
            salt,
            vec![ClaimItem::Transparent {
                outpoint: recovery_lab::chain::OutPoint {
                    txid: fund,
                    index: index as u32,
                },
            }],
        );
        let r = w.lab.mine_with(vec![], vec![tx]);
        match expected {
            Some(text) => rejected_with(r, text),
            None => assert!(r.is_empty(), "{r:?}"),
        }
    }
}

#[test]
fn hd_anchor_node_is_m_44h_133h() {
    let w = World::before_switch(LAB_PARAMS);
    let direct = ExtendedPrivateKey::master(&w.bob.seed)
        .unwrap()
        .derive(&[44 | HARDENED, 133 | HARDENED])
        .unwrap();
    assert_eq!(direct, w.bob.coin_node);
}

#[test]
fn claims_cannot_be_malleated_and_payment_terms_are_bound() {
    let mut w = World::after_switch(LAB_PARAMS);
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let dest = w.alice_landing.dest;
    let aggregator = Landing::new(&mut w.rng).dest;
    let terms = Terms {
        pay_dest: aggregator,
        pay_amount: 20_000,
    };
    let salt = w.rng.bytes32();
    let ctx = Tx::Commit {
        commitments: vec![anchor.commitment(&dest, &salt, &terms)],
        rooted: false,
        stamp: None,
    };
    let ctxid = ctx.txid();
    assert!(w.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    let pos = Position {
        height: h,
        tx: i,
        item: 0,
        leaf: 0,
    };
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let honest = Claim {
        anchor: ClaimAnchor::Open {
            anchor: anchor.clone(),
            commitment: pos,
            path: None,
        },
        dest,
        salt,
        terms,
        items: vec![ClaimItem::Ironwood(w.alice_notes[0].opening.clone())],
    };

    // A relayer or miner who changes the destination or the payment no longer
    // opens the commitment.
    let thief = Landing::new(&mut w.rng).dest;
    for bad in [
        Claim {
            dest: thief,
            ..honest.clone()
        },
        Claim {
            terms: Terms {
                pay_dest: thief,
                ..terms
            },
            ..honest.clone()
        },
        Claim {
            terms: Terms {
                pay_amount: 9 * ZEC,
                ..terms
            },
            ..honest.clone()
        },
    ] {
        let r = w.lab.mine_with(vec![], vec![Tx::Claim(bad)]);
        rejected_with(r, "commitment not found");
    }

    // The honest claim pays the aggregator exactly its terms, and the fee is
    // fixed by consensus.
    assert!(w
        .lab
        .mine_with(vec![], vec![Tx::Claim(honest.clone())])
        .is_empty());
    // A later claim under the same anchor for the other note, with a fresh
    // commitment to another destination, is bound to the first destination.
    let (salt2, pos2) = commit_and_wait(&mut w, &anchor, thief);
    let late = claim(
        anchor.clone(),
        pos2,
        thief,
        salt2,
        vec![ClaimItem::Ironwood(w.alice_notes[1].opening.clone())],
    );
    let r = w.lab.mine_with(vec![], vec![late]);
    rejected_with(r, "fixes this anchor's destination");
    settle(&mut w);
    let s = w.lab.state();
    let to = |d: [u8; 32]| -> u64 {
        s.utxos
            .values()
            .filter_map(|o| match o {
                TxOut::P2pq { dest, value, .. } if *dest == d => Some(*value),
                _ => None,
            })
            .sum()
    };
    assert_eq!(to(aggregator), 20_000);
    assert_eq!(
        to(dest),
        w.amounts.alice[0] - 20_000 - honest.fee(&LAB_PARAMS)
    );
}

#[test]
fn a_multisig_registers_with_its_own_signatures_and_a_single_cosigner_cannot_take_it() {
    use recovery_lab::chain::{multisig_script, sign_multisig, OutPoint};
    use zcash_recovery::hash::hash160;
    use zcash_recovery::transparent::Script;
    let mut w = World::before_switch(LAB_PARAMS);
    let keys: Vec<TransparentKey> = (0..3).map(|_| TransparentKey::random(&mut w.rng)).collect();
    let publics: Vec<[u8; 33]> = keys.iter().map(|k| k.public).collect();
    let redeem = multisig_script(2, &publics);
    let p2sh = Script::P2sh(hash160(&redeem));
    let fund = w.lab.mine_funding(
        vec![TxOut::Transparent {
            value: 50 * ZEC,
            script: p2sh.clone(),
        }],
        vec![],
    );
    let landing = Landing::new(&mut w.rng);
    let salt = w.rng.bytes32();
    let reg = Registration::Transparent(transparent_payload(&landing.dest, &salt));
    let spend = |sigs: &[[u8; 32]]| {
        let mut tx = Tx::MultisigTransfer {
            prevout: OutPoint {
                txid: fund,
                index: 0,
            },
            redeem_script: redeem.clone(),
            signatures: vec![],
            outputs: vec![TxOut::Transparent {
                value: 50 * ZEC,
                script: p2sh.clone(),
            }],
            op_return: Some(reg.to_script()),
        };
        sign_multisig(&mut tx, sigs);
        tx
    };
    // One cosigner alone cannot register.
    let r = w.lab.mine_with(vec![], vec![spend(&[keys[0].secret])]);
    rejected_with(r, "not enough valid multisig signatures");
    // Two of three register, before the switch, with today's script rules.
    let ok = spend(&[keys[0].secret, keys[2].secret]);
    let reg_txid = ok.txid();
    assert!(w.lab.mine_with(vec![], vec![ok]).is_empty());
    let out = OutPoint {
        txid: reg_txid,
        index: 0,
    };
    w.throw_canary();

    // A single cosigner knows the redeem script, but a multisig script is
    // not a preimage anchor (and this one is revealed on chain anyway).
    let thief = Landing::new(&mut w.rng).dest;
    let pre = Anchor::TransparentPreimage(redeem.clone());
    let (csalt, pos) = commit_and_wait(&mut w, &pre, thief);
    let r = w.lab.mine_with(
        vec![],
        vec![claim(
            pre,
            pos,
            thief,
            csalt,
            vec![ClaimItem::Transparent { outpoint: out }],
        )],
    );
    assert_eq!(r.len(), 1);

    // The registration recovers it for the multisig's chosen destination.
    let tx = Tx::Claim(Claim {
        anchor: ClaimAnchor::Registered {
            registration: reg_txid,
        },
        dest: landing.dest,
        salt,
        terms: Terms::NONE,
        items: vec![ClaimItem::Transparent { outpoint: out }],
    });
    let Tx::Claim(c) = &tx else { unreachable!() };
    let fee = c.fee(&LAB_PARAMS);
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    assert_eq!(landed(&w, landing.dest), 50 * ZEC - fee);
}

#[test]
fn orchard_0x02_notes_recover_through_a_type_n_registration_that_their_sender_cannot_preempt() {
    use recovery_lab::chain::IronwoodOutput;
    use recovery_lab::wallet::IronwoodWallet;
    use zcash_recovery::hash::{merkle_path, merkle_root};
    use zcash_recovery::registry::note_leaf;
    let mut w = World::before_switch(LAB_PARAMS);
    // Alice holds two pre-NU6.3 Orchard notes (plaintext 0x02).
    let alice = IronwoodWallet::new(&mut w.rng);
    let kept = alice.receive_version(&mut w.rng, 0, false, 8 * ZEC, orchard::NoteVersion::V2);
    let unregistered =
        alice.receive_version(&mut w.rng, 1, false, 2 * ZEC, orchard::NoteVersion::V2);
    let legacy = Tx::OrchardLegacy {
        outputs: vec![
            IronwoodOutput {
                cmx: kept.cmx,
                value: 8 * ZEC,
            },
            IronwoodOutput {
                cmx: unregistered.cmx,
                value: 2 * ZEC,
            },
        ],
    };
    assert!(w.lab.mine_with(vec![], vec![legacy]).is_empty());
    let post = |w: &mut World, root: [u8; 32]| {
        let tx = Tx::Transfer {
            inputs: vec![],
            outputs: vec![],
            ironwood_outputs: vec![],
            ironwood_spends: vec![],
            ironwood_value_out: 0,
            op_return: Some(Registration::Note(root).to_script()),
        };
        assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    };

    // The sender knows the full opening and registers it first, for himself,
    // under a key tag he can produce. He does not have Alice's key.
    let bob_anchor = Anchor::IronwoodSk(w.rng.bytes32());
    let bob = Landing::new(&mut w.rng).dest;
    let bob_salt = w.rng.bytes32();
    let bob_leaf = note_leaf(
        0x02,
        &kept.cmx,
        &kept.opening.to_bytes(),
        &kept.nf,
        &bob_anchor.key_tag(),
        &bob,
        &bob_salt,
    );
    post(&mut w, merkle_root(&[bob_leaf]));

    // Alice registers later, under her own key tag, in a root with other leaves.
    let anchor = Anchor::IronwoodSk(alice.sk);
    let dest = w.alice_landing.dest;
    let leaf_salt = w.rng.bytes32();
    let leaf = note_leaf(
        0x02,
        &kept.cmx,
        &kept.opening.to_bytes(),
        &kept.nf,
        &anchor.key_tag(),
        &dest,
        &leaf_salt,
    );
    let leaves = vec![w.rng.bytes32(), leaf, w.rng.bytes32()];
    let root = merkle_root(&leaves);
    post(&mut w, root);
    w.throw_canary();

    let (salt, pos) = commit_and_wait(&mut w, &anchor, dest);
    let item = |opening: IronwoodOpening| ClaimItem::OrchardRegistered {
        opening,
        leaf_salt,
        path: merkle_path(&leaves, 1).unwrap(),
        root,
    };
    // A changed opening is not the registered one.
    let mut inflated = kept.opening.clone();
    inflated.value += ZEC;
    let r = w.lab.mine_with(
        vec![],
        vec![claim(anchor.clone(), pos, dest, salt, vec![item(inflated)])],
    );
    assert_eq!(r.len(), 1);
    // The note that was never registered cannot be claimed.
    let r = w.lab.mine_with(
        vec![],
        vec![claim(
            anchor.clone(),
            pos,
            dest,
            salt,
            vec![item(unregistered.opening.clone())],
        )],
    );
    rejected_with(r, "not in the registered root");
    // Alice's registered note is recovered to her destination, despite the
    // sender's earlier registration, which is keyed to another anchor.
    let tx = claim(anchor, pos, dest, salt, vec![item(kept.opening.clone())]);
    let Tx::Claim(c) = &tx else { unreachable!() };
    let fee = c.fee(&LAB_PARAMS);
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    settle(&mut w);
    assert_eq!(landed(&w, dest), 8 * ZEC - fee);
    // Orchard payouts are tallied against the Orchard pool, not Ironwood.
    assert_eq!(w.lab.state().claimed_orchard, 8 * ZEC);
    // The sender cannot use his registration: it needs a key whose
    // derivations produce Alice's address.
    let (bsalt, bpos) = commit_and_wait(&mut w, &bob_anchor, bob);
    let r = w.lab.mine_with(
        vec![],
        vec![claim(
            bob_anchor,
            bpos,
            bob,
            bsalt,
            vec![ClaimItem::OrchardRegistered {
                opening: kept.opening.clone(),
                leaf_salt: bob_salt,
                path: merkle_path(&[bob_leaf], 0).unwrap(),
                root: merkle_root(&[bob_leaf]),
            }],
        )],
    );
    assert_eq!(r.len(), 1);
    assert_eq!(landed(&w, bob), 0);
}

fn private_claim(sk: [u8; 32], dest: [u8; 32], notes: &[&recovery_lab::wallet::HeldNote]) -> Tx {
    Tx::Claim(Claim {
        anchor: ClaimAnchor::Private {
            anchor: Anchor::IronwoodSk(sk),
        },
        dest,
        salt: [0; 32],
        terms: Terms::NONE,
        items: notes
            .iter()
            .map(|n| ClaimItem::Ironwood(n.opening.clone()))
            .collect(),
    })
}

fn claim_fee(tx: &Tx) -> u64 {
    match tx {
        Tx::Claim(c) => c.fee(&LAB_PARAMS),
        _ => 0,
    }
}

#[test]
fn a_late_found_note_joins_its_keys_private_claim_at_the_same_destination() {
    // Alice claims one note privately, then a late scan finds her second.
    // Notes cannot appear after the switch (Ironwood outputs are off), so the
    // set to find is fixed; a second claim under the same key is allowed,
    // must use the same destination, and shows only that the new note is
    // the same holder's.
    let mut w = World::after_switch(LAB_PARAMS);
    let sk = w.alice.sk;
    let d = w.alice_landing.dest;
    let other = Landing::new(&mut w.rng).dest;
    let (n0, n1) = (w.alice_notes[0].clone(), w.alice_notes[1].clone());
    let first = private_claim(sk, d, &[&n0]);
    let fee0 = claim_fee(&first);
    assert!(w.lab.mine_with(vec![], vec![first]).is_empty());
    // The same key cannot send the late note elsewhere.
    rejected_with(
        w.lab
            .mine_with(vec![], vec![private_claim(sk, other, &[&n1])]),
        "fixes this anchor's destination",
    );
    // Nor claim the first note again.
    rejected_with(
        w.lab.mine_with(vec![], vec![private_claim(sk, d, &[&n0])]),
        "an equal or stronger claim exists",
    );
    let late = private_claim(sk, d, &[&n1]);
    let fee1 = claim_fee(&late);
    assert!(w.lab.mine_with(vec![], vec![late]).is_empty());
    settle(&mut w);
    let a = w.amounts;
    assert_eq!(landed(&w, d), a.alice[0] + a.alice[1] - fee0 - fee1);
    assert_eq!(landed(&w, other), 0);
}

#[test]
fn a_private_claim_cannot_race_an_open_reveal_for_a_note_it_left_out() {
    // Alice opens a claim for one note only, revealing sk. The adversary
    // reads sk and privately claims her other note, and a colluding miner
    // puts that private claim in the block before Alice's open claim.
    let mut w = World::after_switch(LAB_PARAMS);
    let sk = w.alice.sk;
    let anchor = Anchor::IronwoodSk(sk);
    let d = w.alice_landing.dest;
    let thief = Landing::new(&mut w.rng).dest;
    let (n0, n1) = (w.alice_notes[0].clone(), w.alice_notes[1].clone());
    let (salt, pos) = commit_and_wait(&mut w, &anchor, d);
    let open = claim(
        anchor,
        pos,
        d,
        salt,
        vec![ClaimItem::Ironwood(n0.opening.clone())],
    );
    let open_fee = claim_fee(&open);
    let race = private_claim(sk, thief, &[&n1]);
    // Both are mined; Alice's earlier commitment fixes the key's destination,
    // so the private claim's pending note is voided.
    assert!(w.lab.mine_with(vec![], vec![race, open]).is_empty());
    // A later private claim to the thief is rejected outright.
    rejected_with(
        w.lab
            .mine_with(vec![], vec![private_claim(sk, thief, &[&n1])]),
        "fixes this anchor's destination",
    );
    // Alice claims her other note to her own destination.
    let late = private_claim(sk, d, &[&n1]);
    let late_fee = claim_fee(&late);
    assert!(w.lab.mine_with(vec![], vec![late]).is_empty());
    settle(&mut w);
    let a = w.amounts;
    assert_eq!(landed(&w, thief), 0);
    assert_eq!(landed(&w, d), a.alice[0] + a.alice[1] - open_fee - late_fee);
}
