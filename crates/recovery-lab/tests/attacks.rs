//! Every attack in DESIGN.md section 10, played by an adversary that can
//! compute discrete logarithms: it is handed the private key of every public
//! key that appeared, and the account node behind Bob's leaked viewing key.

use recovery_lab::chain::{
    sign_transfer, Claim, ClaimAnchor, ClaimItem, Position, Reject, TransparentInput, Tx, TxOut,
};
use recovery_lab::scenario::{Landing, World, LAB_PARAMS, ZEC};
use recovery_lab::wallet::TransparentKey;
use zcash_recovery::canary::CanaryCurve;
use zcash_recovery::registry::{transparent_payload, Registration};
use zcash_recovery::transparent::{ExtendedPrivateKey, HARDENED};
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
        anchor: ClaimAnchor::Open { anchor, commitment },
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
    rejected_with(r, "earlier commitment fixes this anchor's destination");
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
    };
    let r = w.lab.mine_with(
        vec![],
        vec![claim(anchor, cpos, thief, csalt, items), tx.clone()],
    );
    rejected_with(r, "not deep enough");
    // Alice's claim, re-included, landed in the same block.
    let paid: u64 = w
        .lab
        .state()
        .utxos
        .values()
        .filter_map(|o| match o {
            TxOut::P2pq { dest, value, .. } if *dest == w.alice_landing.dest => Some(*value),
            _ => None,
        })
        .sum();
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
    let (tx, _, _) = alice_claim(&mut w);
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    let (op, value) = w
        .lab
        .state()
        .utxos
        .iter()
        .find_map(|(op, o)| match o {
            TxOut::P2pq { dest, value, .. } if *dest == w.alice_landing.dest => Some((*op, *value)),
            _ => None,
        })
        .unwrap();
    let thief = Landing::new(&mut w.rng);
    // Before maturity, and with the wrong key, the landing cannot be spent.
    let mut spend = Tx::P2pqSpend {
        input: op,
        public_key: thief.key.public.to_vec(),
        signature: vec![],
        outputs: vec![(value, thief.dest)],
    };
    let sig = thief.key.sign(&spend.sighash()).unwrap();
    if let Tx::P2pqSpend { signature, .. } = &mut spend {
        *signature = sig;
    }
    let r = w.lab.mine_with(vec![], vec![spend.clone()]);
    rejected_with(r, "not matured");
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let r = w.lab.mine_with(vec![], vec![spend]);
    rejected_with(r, "anchor does not match");
}

#[test]
fn turnstile_bounds_claims_and_shows_the_open_problem() {
    // A counterfeit Ironwood note, forged before the switch: its commitment is
    // in the tree but no value entered the pool for it.
    let mut w = World::before_switch(LAB_PARAMS);
    let mallory = recovery_lab::wallet::IronwoodWallet::new(&mut w.rng);
    let fake = mallory.receive(
        &mut w.rng,
        0,
        false,
        w.amounts.alice[0] + w.amounts.alice[1],
    );
    let counterfeit = Tx::Transfer {
        inputs: vec![],
        outputs: vec![],
        ironwood_outputs: vec![recovery_lab::chain::IronwoodOutput {
            cmx: fake.cmx,
            value: 0,
        }],
        ironwood_spends: vec![],
        ironwood_value_out: 0,
        op_return: None,
    };
    assert!(w.lab.mine_with(vec![], vec![counterfeit]).is_empty());
    w.throw_canary();

    // Mallory claims first and takes the pool's whole remaining balance.
    let anchor = Anchor::IronwoodSk(mallory.sk);
    let dest = Landing::new(&mut w.rng).dest;
    let (salt, pos) = commit_and_wait(&mut w, &anchor, dest);
    let r = w.lab.mine_with(
        vec![],
        vec![claim(
            anchor,
            pos,
            dest,
            salt,
            vec![ClaimItem::Ironwood(fake.opening.clone())],
        )],
    );
    assert!(r.is_empty());
    // Alice, an honest late claimer, is stopped by the turnstile. This is the
    // open problem in DESIGN.md section 14, item 9: the turnstile caps total
    // loss, but first come, first served decides who bears it.
    let (tx, _, _) = alice_claim(&mut w);
    let r = w.lab.mine_with(vec![], vec![tx]);
    rejected_with(r, "exceed the pool's turnstile");
    let s = w.lab.state();
    assert!(s.claimed.1 <= s.turnstile.unwrap().1);
}

#[test]
fn proposed_parameters_work_end_to_end() {
    let mut w = World::after_switch(Params::PROPOSED);
    let (tx, _, _) = alice_claim(&mut w);
    let r = w.lab.mine_with(vec![], vec![tx]);
    assert!(r.is_empty(), "{r:?}");
    assert!(w.lab.height() > Params::PROPOSED.commit_depth);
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
    };
    let ctxid = ctx.txid();
    assert!(w.lab.mine_with(vec![], vec![ctx]).is_empty());
    let (h, i) = w.lab.find(&ctxid).unwrap();
    let pos = Position {
        height: h,
        tx: i,
        item: 0,
    };
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let honest = Claim {
        anchor: ClaimAnchor::Open {
            anchor: anchor.clone(),
            commitment: pos,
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

    // A later claim under the same anchor for the other note, with a fresh
    // commitment to another destination, is bound to the first destination.
    let (salt2, pos2) = commit_and_wait(&mut w, &anchor, thief);
    let late = claim(
        anchor,
        pos2,
        thief,
        salt2,
        vec![ClaimItem::Ironwood(w.alice_notes[1].opening.clone())],
    );
    let r = w.lab.mine_with(vec![], vec![late]);
    rejected_with(r, "earlier commitment fixes this anchor's destination");
}
