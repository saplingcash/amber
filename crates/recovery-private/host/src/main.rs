//! Proves each private recovery statement, verifies the receipt, and checks
//! that the journal matches what the open checks in `zcash-recovery` compute.
//!
//! `cargo run --release -p recovery-private -- <transparent-key | seed | ironwood | all>`
//!
//! With `RISC0_DEV_MODE=1` the prover makes fake receipts, to check the
//! plumbing quickly. Real receipts are succinct STARKs: hash based, with no
//! elliptic curve wrapping.

use std::time::Instant;

use recovery_lab::rng::DetRng;
use recovery_lab::wallet::{HdWallet, IronwoodWallet};
use recovery_methods::{IRONWOOD_ELF, IRONWOOD_ID, SEED_ELF, SEED_ID, TRANSPARENT_KEY_ELF, TRANSPARENT_KEY_ID};
use recovery_private_types::*;
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts, Receipt};
use serde::{de::DeserializeOwned, Serialize};
use zcash_recovery::hash::{hash160, ironwood_leaf, merkle_path, merkle_root};
use zcash_recovery::ironwood::check_opening;
use zcash_recovery::transparent::{HdPath, HARDENED};
use zcash_recovery::Anchor;

struct Report {
    name: &'static str,
    cycles: u64,
    prove_s: f64,
    verify_ms: f64,
    receipt_bytes: usize,
}

fn prove<I: Serialize, O: DeserializeOwned>(name: &'static str, elf: &[u8], id: [u32; 8], input: &I) -> (O, Report) {
    let env = ExecutorEnv::builder().write(input).expect("write").build().expect("env");
    let t = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, elf, &ProverOpts::succinct())
        .expect("prove");
    let prove_s = t.elapsed().as_secs_f64();
    let receipt: Receipt = info.receipt;
    let t = Instant::now();
    receipt.verify(id).expect("receipt verifies");
    let verify_ms = t.elapsed().as_secs_f64() * 1000.0;
    let out: O = receipt.journal.decode().expect("journal");
    let receipt_bytes = bincode::serialize(&receipt).expect("serialize").len();
    (out, Report { name, cycles: info.stats.total_cycles, prove_s, verify_ms, receipt_bytes })
}

fn transparent_key(rng: &mut DetRng) -> Report {
    let key = recovery_lab::wallet::TransparentKey::random(rng);
    let dest = rng.bytes32();
    let (out, r): (TransparentKeyOutput, _) = prove(
        "transparent-key",
        TRANSPARENT_KEY_ELF,
        TRANSPARENT_KEY_ID,
        &TransparentKeyInput { secret: key.secret, dest },
    );
    assert_eq!(out.pubkey_hash, hash160(&key.public));
    assert_eq!(out.dest, dest);
    assert_eq!(out.key_tag, Anchor::TransparentPreimage(key.public.to_vec()).key_tag());
    r
}

fn seed(rng: &mut DetRng) -> Report {
    let w = HdWallet::new(rng);
    let path = HdPath { account: 0, change: 0, index: 3 };
    let dest = rng.bytes32();
    let (out, r): (SeedOutput, _) = prove(
        "seed",
        SEED_ELF,
        SEED_ID,
        &SeedInput { seed: w.seed.clone(), account: path.account, change: path.change, index: path.index, dest },
    );
    let leaf = w.coin_node.derive(&[path.account | HARDENED, path.change, path.index]).unwrap();
    assert_eq!(out.pubkey_hash, hash160(&leaf.public_key().unwrap()));
    assert_eq!(
        out.key_tag,
        Anchor::TransparentHd { key: w.coin_node.key, chain_code: w.coin_node.chain_code }.key_tag()
    );
    r
}

fn ironwood(rng: &mut DetRng) -> Report {
    let w = IronwoodWallet::new(rng);
    let note = w.receive(rng, 4, false, 123_456_789);
    // A rehashed tree of 1,024 leaves with the note at index 700, and the
    // senior boundary at index 900, so the note is senior.
    let mut leaves: Vec<[u8; 32]> = (0..1024).map(|_| rng.bytes32()).collect();
    leaves[700] = ironwood_leaf(&note.opening.rho, &note.cmx);
    let root = merkle_root(&leaves);
    let path = merkle_path(&leaves, 700).unwrap();
    let dest = rng.bytes32();
    let o = &note.opening;
    let (out, r): (IronwoodOutput, _) = prove(
        "ironwood",
        IRONWOOD_ELF,
        IRONWOOD_ID,
        &IronwoodInput {
            sk: w.sk,
            diversifier: o.diversifier,
            internal: o.internal,
            value: o.value,
            rho: o.rho,
            rseed: o.rseed,
            index: path.index,
            siblings: path.siblings.clone(),
            senior_boundary: 900,
            dest,
        },
    );
    let open = check_opening(&w.sk, o).unwrap();
    assert_eq!(out.root, root);
    assert_eq!(out.nf, open.nf);
    assert_eq!(out.value, o.value);
    assert!(out.senior && out.senior_boundary == 900);
    assert_eq!(out.key_tag, Anchor::IronwoodSk(w.sk).key_tag());
    r
}

fn main() {
    let which = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let mut rng = DetRng::new("zcash-recovery private tier v1");
    let mut reports = vec![];
    if which == "transparent-key" || which == "all" {
        reports.push(transparent_key(&mut rng));
    }
    if which == "seed" || which == "all" {
        reports.push(seed(&mut rng));
    }
    if which == "ironwood" || which == "all" {
        reports.push(ironwood(&mut rng));
    }
    let dev = std::env::var("RISC0_DEV_MODE").map(|v| v == "1" || v == "true").unwrap_or(false);
    println!("Private recovery statements{}:", if dev { " (DEV MODE: fake receipts, timings meaningless)" } else { "" });
    println!("{:<16} {:>14} {:>12} {:>12} {:>14}", "statement", "cycles", "prove (s)", "verify (ms)", "receipt (B)");
    for r in reports {
        println!("{:<16} {:>14} {:>12.1} {:>12.1} {:>14}", r.name, r.cycles, r.prove_s, r.verify_ms, r.receipt_bytes);
    }
    println!("All journals match the open checks.");
}
