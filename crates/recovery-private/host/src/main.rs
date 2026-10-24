//! Proves each private recovery statement, verifies the receipt, and checks
//! that the journal matches what the open checks in `zcash-recovery` compute.
//!
//! Real proofs:
//! `cargo run --release -p recovery-private -- <transparent-key | seed | ironwood | all>`
//!
//! Real runs refuse to start if `RISC0_DEV_MODE` is set to anything, and fail
//! if any receipt is not a succinct receipt. Real receipts are succinct
//! STARKs: hash based, with no elliptic curve wrapping.
//!
//! Plumbing check with fake receipts:
//! `RISC0_DEV_MODE=1 cargo run --release -p recovery-private -- dev`
//!
//! `RECOVERY_SEGMENT_PO2` (optional, 16 to 22) sets the segment size, to
//! lower the prover's memory use.

use std::time::Instant;

use recovery_lab::rng::DetRng;
use recovery_lab::wallet::{HdWallet, IronwoodWallet};
use recovery_methods::{
    IRONWOOD_ELF, IRONWOOD_ID, SEED_ELF, SEED_ID, TRANSPARENT_KEY_ELF, TRANSPARENT_KEY_ID,
};
use recovery_private_types::*;
use risc0_zkvm::{default_prover, ExecutorEnv, InnerReceipt, ProverOpts, Receipt};
use serde::{de::DeserializeOwned, Serialize};
use zcash_recovery::hash::{hash160, ironwood_leaf, merkle_path, merkle_root};
use zcash_recovery::ironwood::check_opening;
use zcash_recovery::transparent::{HdPath, HARDENED};
use zcash_recovery::Anchor;

struct Report {
    name: &'static str,
    kind: &'static str,
    segments: usize,
    cycles: u64,
    prove_s: f64,
    verify_ms: f64,
    receipt_bytes: usize,
}

/// The receipt's kind, failing loudly on a fake receipt in a real run.
fn receipt_kind(receipt: &Receipt, real: bool) -> &'static str {
    let kind = match &receipt.inner {
        InnerReceipt::Succinct(_) => "succinct",
        InnerReceipt::Composite(_) => "composite",
        InnerReceipt::Groth16(_) => "groth16",
        InnerReceipt::Fake(_) => "FAKE",
        _ => "unknown",
    };
    if real && kind != "succinct" {
        eprintln!("ERROR: a real run produced a {kind} receipt, not a succinct one. Dev mode or the wrong prover options are in effect; these numbers are not valid.");
        std::process::exit(3);
    }
    kind
}

fn prove<I: Serialize, O: DeserializeOwned>(
    name: &'static str,
    elf: &[u8],
    id: [u32; 8],
    input: &I,
    real: bool,
) -> (O, Report) {
    let mut builder = ExecutorEnv::builder();
    builder.write(input).expect("write");
    if let Ok(po2) = std::env::var("RECOVERY_SEGMENT_PO2") {
        let po2: u32 = po2.parse().expect("RECOVERY_SEGMENT_PO2 is a number");
        assert!(
            (16..=22).contains(&po2),
            "RECOVERY_SEGMENT_PO2 must be 16 to 22"
        );
        builder.segment_limit_po2(po2);
    }
    let env = builder.build().expect("env");
    let t = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, elf, &ProverOpts::succinct())
        .expect("prove");
    let prove_s = t.elapsed().as_secs_f64();
    let receipt: Receipt = info.receipt;
    let kind = receipt_kind(&receipt, real);
    let t = Instant::now();
    receipt.verify(id).expect("receipt verifies");
    let verify_ms = t.elapsed().as_secs_f64() * 1000.0;
    let out: O = receipt.journal.decode().expect("journal");
    let receipt_bytes = bincode::serialize(&receipt).expect("serialize").len();
    (
        out,
        Report {
            name,
            kind,
            segments: info.stats.segments,
            cycles: info.stats.total_cycles,
            prove_s,
            verify_ms,
            receipt_bytes,
        },
    )
}

fn transparent_key(rng: &mut DetRng, real: bool) -> Report {
    let key = recovery_lab::wallet::TransparentKey::random(rng);
    let dest = rng.bytes32();
    let (out, r): (TransparentKeyOutput, _) = prove(
        "transparent-key",
        TRANSPARENT_KEY_ELF,
        TRANSPARENT_KEY_ID,
        &TransparentKeyInput {
            secret: key.secret,
            dest,
        },
        real,
    );
    assert_eq!(out.pubkey_hash, hash160(&key.public));
    assert_eq!(out.dest, dest);
    assert_eq!(
        out.key_tag,
        Anchor::TransparentPreimage(key.public.to_vec()).key_tag()
    );
    r
}

fn seed(rng: &mut DetRng, real: bool) -> Report {
    let w = HdWallet::new(rng);
    let path = HdPath {
        account: 0,
        change: 0,
        index: 3,
    };
    let dest = rng.bytes32();
    let (out, r): (SeedOutput, _) = prove(
        "seed",
        SEED_ELF,
        SEED_ID,
        &SeedInput {
            seed: w.seed.clone(),
            account: path.account,
            change: path.change,
            index: path.index,
            dest,
        },
        real,
    );
    let leaf = w
        .coin_node
        .derive(&[path.account | HARDENED, path.change, path.index])
        .unwrap();
    assert_eq!(out.pubkey_hash, hash160(&leaf.public_key().unwrap()));
    assert_eq!(
        out.key_tag,
        Anchor::TransparentHd {
            key: w.coin_node.key,
            chain_code: w.coin_node.chain_code
        }
        .key_tag()
    );
    r
}

fn ironwood(rng: &mut DetRng, real: bool) -> Report {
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
        real,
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
    let dev_env = std::env::var_os("RISC0_DEV_MODE");
    let real = which != "dev";
    if real && dev_env.is_some() {
        eprintln!("ERROR: RISC0_DEV_MODE is set ({:?}). Real runs need it unset: run `unset RISC0_DEV_MODE` or prefix the command with `env -u RISC0_DEV_MODE`.", dev_env.unwrap());
        std::process::exit(2);
    }
    if !real && dev_env.is_none() {
        eprintln!("ERROR: `dev` makes fake receipts and needs RISC0_DEV_MODE=1.");
        std::process::exit(2);
    }
    if !["transparent-key", "seed", "ironwood", "all", "dev"].contains(&which.as_str()) {
        eprintln!("usage: recovery-private <transparent-key | seed | ironwood | all | dev>");
        std::process::exit(2);
    }
    let all = which == "all" || which == "dev";
    let mut rng = DetRng::new("zcash-recovery private tier v1");
    let mut reports = vec![];
    if which == "transparent-key" || all {
        reports.push(transparent_key(&mut rng, real));
    }
    if which == "seed" || all {
        reports.push(seed(&mut rng, real));
    }
    if which == "ironwood" || all {
        reports.push(ironwood(&mut rng, real));
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    if real {
        println!(
            "Private recovery statements, REAL succinct receipts ({threads} threads available):"
        );
    } else {
        println!("Private recovery statements, DEV MODE: fake receipts, timings meaningless:");
    }
    println!(
        "{:<16} {:>10} {:>14} {:>9} {:>12} {:>12} {:>14}",
        "statement", "receipt", "cycles", "segments", "prove (s)", "verify (ms)", "receipt (B)"
    );
    for r in reports {
        println!(
            "{:<16} {:>10} {:>14} {:>9} {:>12.1} {:>12.1} {:>14}",
            r.name, r.kind, r.cycles, r.segments, r.prove_s, r.verify_ms, r.receipt_bytes
        );
    }
    println!("All journals match the open checks.");
}
