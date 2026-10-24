//! Runs the full scenario and prints what happens, with sizes and timings.
//!
//! `cargo run --release -p recovery-lab --bin recovery-demo`

use std::time::Instant;

use recovery_lab::chain::{Claim, ClaimAnchor, ClaimItem, Position, Tx, TxOut};
use recovery_lab::scenario::{Landing, World, LAB_PARAMS, ZEC};
use zcash_recovery::ironwood::check_opening;
use zcash_recovery::p2pq;
use zcash_recovery::transparent::{check_hd, HdPath, Script, HARDENED};
use zcash_recovery::{Anchor, Terms};

fn zec(v: u64) -> String {
    format!("{}.{:08} ZEC", v / ZEC, v % ZEC)
}

fn step(n: &mut u32, text: &str) {
    *n += 1;
    println!("{:>2}. {text}", n);
}

fn commit(w: &mut World, anchor: &Anchor, dest: [u8; 32]) -> ([u8; 32], Position) {
    let (tx, salt) = w.commit(anchor, dest);
    let txid = tx.txid();
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    let (h, i) = w.lab.find(&txid).unwrap();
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

fn claim_tx(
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

fn landed(w: &World, dest: [u8; 32]) -> u64 {
    w.lab
        .state()
        .utxos
        .values()
        .filter_map(|o| match o {
            TxOut::P2pq { dest: d, value, .. } if *d == dest => Some(*value),
            _ => None,
        })
        .sum()
}

fn main() {
    let mut n = 0;
    println!("Every ZEC Recoverable: local lab run (simulated chain, test keys only)\n");
    println!(
        "Parameters: commitment depth {} blocks, dispute window {} blocks, first claim window {} blocks\n",
        LAB_PARAMS.commit_depth, LAB_PARAMS.dispute_window, LAB_PARAMS.claim_window
    );

    let mut w = World::before_switch(LAB_PARAMS);
    let a = w.amounts;
    step(
        &mut n,
        &format!("Before the switch, at height {}:", w.lab.height()),
    );
    println!(
        "    Alice holds two Ironwood notes ({} and {}) and spent a third.",
        zec(a.alice[0]),
        zec(a.alice[1])
    );
    println!("    Bob's HD wallet holds {} at a revealed key and {} at an unrevealed one; his account viewing key leaked.", zec(a.bob[0]), zec(a.bob[1]));
    println!(
        "    Carol holds {} at a non HD key that never spent.",
        zec(a.carol)
    );
    println!("    Dave, an exchange hot wallet, holds {} at a revealed non HD key and registered with one self spend.", zec(a.dave));
    println!(
        "    Erin holds {} at a revealed non HD key and never registered.",
        zec(a.erin)
    );
    let s = w.lab.state();
    println!(
        "    Pools: transparent {}, Ironwood {}.",
        zec(s.pool_transparent),
        zec(s.pool_ironwood)
    );

    w.throw_canary();
    step(&mut n, &format!("Frank shows a discrete logarithm of the canary point. The switch is active from height {}.", w.lab.state().switch_height.unwrap()));

    // Alice.
    let anchor = Anchor::IronwoodSk(w.alice.sk);
    let (salt, pos) = {
        let d = w.alice_landing.dest;
        commit(&mut w, &anchor, d)
    };
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    let items: Vec<_> = w
        .alice_notes
        .iter()
        .map(|x| ClaimItem::Ironwood(x.opening.clone()))
        .collect();
    let tx = claim_tx(anchor, pos, w.alice_landing.dest, salt, items);
    let size = tx.claim_size().unwrap();
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    step(&mut n, &format!("Alice commits, waits {} blocks, and reveals her spending key and both openings ({} bytes of claim data). Shielded claims settle together at the end of the first claim window, so claiming early gains nothing.", LAB_PARAMS.commit_depth, size));

    // Bob, attacked first by the leaked viewing key.
    let thief = Landing::new(&mut w.rng).dest;
    let leaked = recovery_lab::wallet::TransparentKey::from_extended(
        &w.bob.account_node(0).derive(&[0, 1]).unwrap(),
    );
    let pre = Anchor::TransparentPreimage(leaked.public.to_vec());
    let (s1, p1) = commit(&mut w, &pre, thief);
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    assert!(w
        .lab
        .mine_with(
            vec![],
            vec![claim_tx(
                pre,
                p1,
                thief,
                s1,
                vec![ClaimItem::Transparent {
                    outpoint: w.bob_unrevealed.0
                }]
            )]
        )
        .is_empty());
    step(&mut n, "The adversary turns Bob's leaked account viewing key into keys, and files a weak claim (class P) on his unrevealed output.");
    let anchor = Anchor::TransparentHd {
        key: w.bob.coin_node.key,
        chain_code: w.bob.coin_node.chain_code,
    };
    let (salt, pos) = {
        let d = w.bob_landing.dest;
        commit(&mut w, &anchor, d)
    };
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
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
        .mine_with(
            vec![],
            vec![claim_tx(anchor, pos, w.bob_landing.dest, salt, items)]
        )
        .is_empty());
    step(&mut n, &format!("Bob reveals his m/44'/133' node. His class S claim overrides the weak one. He lands {}; the adversary lands {}.", zec(landed(&w, w.bob_landing.dest)), zec(landed(&w, thief))));

    // Carol.
    let pre = Anchor::TransparentPreimage(w.carol.0.public.to_vec());
    let (salt, pos) = {
        let d = w.carol_landing.dest;
        commit(&mut w, &pre, d)
    };
    w.lab.mine_empty(LAB_PARAMS.commit_depth);
    assert!(w
        .lab
        .mine_with(
            vec![],
            vec![claim_tx(
                pre,
                pos,
                w.carol_landing.dest,
                salt,
                vec![ClaimItem::Transparent {
                    outpoint: w.carol.1
                }]
            )]
        )
        .is_empty());
    step(&mut n, &format!("Carol reveals her never seen public key and lands {} (matures after the dispute window).", zec(landed(&w, w.carol_landing.dest))));

    // Dave.
    let (reg, dest, salt) = w.dave_registration;
    let tx = Tx::Claim(Claim {
        anchor: ClaimAnchor::Registered { registration: reg },
        dest,
        salt,
        items: vec![ClaimItem::Transparent { outpoint: w.dave.1 }],
        terms: Terms::NONE,
    });
    assert!(w.lab.mine_with(vec![], vec![tx]).is_empty());
    step(
        &mut n,
        &format!(
            "Dave opens his pre-switch registration, with no commitment needed, and lands {}.",
            zec(landed(&w, w.dave_landing.dest))
        ),
    );

    step(&mut n, &format!("Erin has no anchor: her key is public and she never registered. Her {} stays frozen; nobody can take it.", zec(a.erin)));
    step(
        &mut n,
        &format!(
            "Frank's canary bounty: {}.",
            zec(landed(&w, w.frank_landing.dest))
        ),
    );

    w.lab
        .mine_empty(LAB_PARAMS.claim_window + LAB_PARAMS.commit_depth);
    step(
        &mut n,
        &format!(
            "The first claim window ends and shielded claims settle: Alice lands {}.",
            zec(landed(&w, w.alice_landing.dest))
        ),
    );
    let s = w.lab.state();
    let (lt, li) = s.turnstile.unwrap();
    step(&mut n, &format!("After the dispute window every landing is final. Claimed {} of {} transparent and {} of {} Ironwood.", zec(s.claimed.0), zec(lt), zec(s.claimed.1), zec(li)));

    // Measurements.
    println!("\nMeasurements (this machine, release build):");
    let iters = 50u32;
    let t = Instant::now();
    for _ in 0..iters {
        check_opening(&w.alice.sk, &w.alice_notes[0].opening).unwrap();
    }
    println!(
        "    Ironwood open check (key derivation, note commitment, nullifier): {:.2} ms per note",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    );
    let child = w.bob.coin_node.derive(&[HARDENED, 0, 1]).unwrap();
    let script = Script::P2pkh(zcash_recovery::hash::hash160(&child.public_key().unwrap()));
    let path = HdPath {
        account: 0,
        change: 0,
        index: 1,
    };
    let t = Instant::now();
    for _ in 0..iters {
        check_hd(&w.bob.coin_node, &path, &script).unwrap();
    }
    println!(
        "    HD transparent check (three BIP 32 steps, Hash160): {:.2} ms per output",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    );
    let msg = [7u8; 32];
    let t = Instant::now();
    let sig = w.alice_landing.key.sign(&msg).unwrap();
    println!(
        "    SLH-DSA-SHA2-128s sign: {:.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );
    let t = Instant::now();
    for _ in 0..iters {
        p2pq::verify_spend(
            &w.alice_landing.dest,
            &w.alice_landing.key.public,
            &msg,
            &sig,
        )
        .unwrap();
    }
    println!(
        "    SLH-DSA-SHA2-128s verify: {:.2} ms",
        t.elapsed().as_secs_f64() * 1000.0 / iters as f64
    );
    // Proof of work stamps for fee free commitment bundles: measure the
    // BLAKE2b rate and the expected time of a stamp at the proposed target.
    let bundle = [0x5au8; 1 + 1 + 8 * 32];
    let n = 2_000_000u64;
    let t = Instant::now();
    let mut best = [0xffu8; 32];
    let mut stamp = [0u8; 32];
    for nonce in 0..n {
        stamp[..8].copy_from_slice(&nonce.to_le_bytes());
        let h = zcash_recovery::hash::stamp_hash(&bundle, &stamp);
        if h < best {
            best = h;
        }
    }
    let rate = n as f64 / t.elapsed().as_secs_f64();
    let target = zcash_recovery::hash::STAMP_TARGET_LOG2;
    let expected_hashes = 2f64.powi(256 - target as i32);
    println!(
        "    Stamp hashing: {:.2} M BLAKE2b per second; at StampTarget 2^{} a stamp takes 2^{} hashes, about {:.1} s on this core",
        rate / 1e6,
        target,
        256 - target,
        expected_hashes / rate
    );
    println!("    Sizes: commitment 32 B; Ironwood opening {} B; SLH-DSA public key {} B; signature {} B; registration OP_RETURN 39 B", zcash_recovery::ironwood::OPENING_SIZE, p2pq::PUBLIC_KEY_SIZE, p2pq::SIGNATURE_SIZE);
    println!("\nAll steps behaved as designed. The attack catalogue runs with `cargo test -p recovery-lab`.");
}
