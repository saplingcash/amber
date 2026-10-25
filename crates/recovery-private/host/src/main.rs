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
//! Aggregation, hash based recursion of many claims into one succinct receipt:
//! `cargo run --release -p recovery-private -- inner <N>` proves N transparent
//! key claims with distinct keys and saves their receipts, then
//! `cargo run --release -p recovery-private -- aggregate <N>` proves one
//! receipt for the first N of them.
//!
//! Cycle costs of each step of the Ironwood statement, on the executor, with
//! no proof: `cargo run --release -p recovery-private -- cost <notes>`.
//!
//! Every run prints the guests' image ids first, and every real run keeps
//! its receipts in `RECOVERY_RECEIPT_DIR` (default `receipts`), so a
//! measurement can always be tied to a build. `RECOVERY_KEEP_RECEIPTS=0`
//! turns keeping off. `aggregate` reads the receipts that `inner` kept.
//!
//! `RECOVERY_SEGMENT_PO2` (optional, 16 to 22) sets the segment size, to
//! lower the prover's memory use.

use std::time::Instant;

use recovery_lab::rng::DetRng;
use recovery_lab::wallet::{HdWallet, IronwoodWallet};
use recovery_methods::{
    AGGREGATE_ELF, AGGREGATE_ID, IRONWOOD_COST_ELF, IRONWOOD_ELF, IRONWOOD_ID, SEED_ELF, SEED_ID,
    TRANSPARENT_KEY_ELF, TRANSPARENT_KEY_ID,
};
use recovery_private_types::*;
use risc0_zkvm::sha::Digestible;
use risc0_zkvm::{
    default_executor, default_prover, ExecutorEnv, InnerReceipt, ProverOpts, Receipt,
};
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
    let (out, _, report) = prove_with(name, elf, id, input, &[], real);
    (out, report)
}

/// Proves with `assumptions`: receipts whose claims the guest verifies with
/// `env::verify`. The prover resolves them into one unconditional receipt.
fn prove_with<I: Serialize, O: DeserializeOwned>(
    name: &'static str,
    elf: &[u8],
    id: [u32; 8],
    input: &I,
    assumptions: &[Receipt],
    real: bool,
) -> (O, Receipt, Report) {
    let mut builder = ExecutorEnv::builder();
    builder.write(input).expect("write");
    for a in assumptions {
        builder.add_assumption(a.clone());
    }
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
    let bytes = bincode::serialize(&receipt).expect("serialize");
    let receipt_bytes = bytes.len();
    if real && keep_receipts() {
        let dir = receipt_dir();
        std::fs::create_dir_all(&dir).expect("receipt directory");
        let file = dir.join(format!(
            "{}-{}.bin",
            name.replace(' ', "-"),
            receipt.claim().expect("claim").digest()
        ));
        std::fs::write(&file, &bytes).expect("keep receipt");
        println!("kept {}", file.display());
    }
    (
        out,
        receipt,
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

fn keep_receipts() -> bool {
    std::env::var("RECOVERY_KEEP_RECEIPTS")
        .map(|v| v != "0")
        .unwrap_or(true)
}

/// Cycles of each step of the Ironwood statement for `n` notes of one key,
/// and of the options for narrowing what a private claim reveals.
fn cost(n: usize) {
    let mut rng = DetRng::new("zcash-recovery cost v1");
    let w = IronwoodWallet::new(&mut rng);
    let depth = 32u32;
    let notes: Vec<_> = (0..n)
        .map(|i| {
            let note = w.receive(&mut rng, i as u32, i % 2 == 1, 1_000 + i as u64);
            let o = note.opening;
            let siblings: Vec<[u8; 32]> = (0..depth).map(|_| rng.bytes32()).collect();
            (
                o.diversifier,
                o.internal,
                o.value,
                o.rho,
                o.rseed,
                i as u32,
                siblings,
            )
        })
        .collect();
    let mut builder = ExecutorEnv::builder();
    builder.write(&(w.sk, notes.clone(), depth)).expect("write");
    let env = builder.build().expect("env");
    let info = default_executor()
        .execute(env, IRONWOOD_COST_ELF)
        .expect("execute");
    type Out = (
        Vec<(u32, u64)>,
        Vec<([u8; 32], [u8; 32])>,
        [u8; 32],
        [u8; 32],
    );
    let (marks, roots, tag, _fresh): Out = info.journal.decode().expect("journal");
    // The guest's nullifiers equal the open checks'.
    for (i, (_, nf)) in roots.iter().enumerate() {
        let (d, internal, value, rho, rseed, _, _) = &notes[i];
        let o = zcash_recovery::ironwood::IronwoodOpening {
            diversifier: *d,
            internal: *internal,
            value: *value,
            rho: *rho,
            rseed: *rseed,
        };
        assert_eq!(*nf, check_opening(&w.sk, &o).unwrap().nf);
    }
    assert_eq!(tag, Anchor::IronwoodSk(w.sk).key_tag());
    let mut sums = [0u64; 10];
    for pair in marks.windows(2) {
        sums[pair[1].0 as usize] += pair[1].1 - pair[0].1;
    }
    let per = |s: usize| sums[s] / n as u64;
    println!("Ironwood statement cycles, executor only, {n} notes of one key (user cycles, before padding):");
    println!("  per key:  spending key to ak, nk, rivk  {:>12}", sums[1]);
    println!("            ivk for both scopes           {:>12}", sums[2]);
    println!("            deterministic key tag         {:>12}", sums[7]);
    println!("  per note: pk_d = [ivk] g_d               {:>12}", per(3));
    println!("            rcm and NoteCommit             {:>12}", per(4));
    println!("            nullifier                      {:>12}", per(5));
    println!(
        "            leaf and depth {depth} path         {:>12}",
        per(6)
    );
    println!(
        "  options:  value commitment, per note     {:>12}",
        sums[8] / n as u64
    );
    println!("            fresh tag and non membership   {:>12}", sums[9]);
    println!(
        "  total user cycles {:>12}; segments {}",
        marks.last().unwrap().1,
        info.segments.len()
    );
}

fn receipt_dir() -> std::path::PathBuf {
    std::env::var_os("RECOVERY_RECEIPT_DIR")
        .map(Into::into)
        .unwrap_or_else(|| "receipts".into())
}

/// Proves `n` transparent key claims with distinct keys, checks each journal,
/// and returns the receipts (saved to the receipt directory if `save`).
fn inner(n: usize, real: bool, save: bool) -> (Vec<Receipt>, Vec<Report>) {
    let mut rng = DetRng::new("zcash-recovery aggregation claims v1");
    let dir = receipt_dir();
    if save {
        std::fs::create_dir_all(&dir).expect("receipt directory");
    }
    let mut receipts = vec![];
    let mut reports = vec![];
    for i in 0..n {
        let key = recovery_lab::wallet::TransparentKey::random(&mut rng);
        let dest = rng.bytes32();
        let (out, receipt, report): (TransparentKeyOutput, _, _) = prove_with(
            "inner claim",
            TRANSPARENT_KEY_ELF,
            TRANSPARENT_KEY_ID,
            &TransparentKeyInput {
                secret: key.secret,
                dest,
            },
            &[],
            real,
        );
        assert_eq!(out.pubkey_hash, hash160(&key.public));
        assert_eq!(out.dest, dest);
        if save {
            let bytes = bincode::serialize(&receipt).expect("serialize");
            std::fs::write(dir.join(format!("claim-{i}.bin")), bytes).expect("save receipt");
        }
        receipts.push(receipt);
        reports.push(report);
    }
    (receipts, reports)
}

/// Loads the first `n` saved claim receipts, checking each one.
fn load_inner(n: usize, real: bool) -> Vec<Receipt> {
    let dir = receipt_dir();
    (0..n)
        .map(|i| {
            let path = dir.join(format!("claim-{i}.bin"));
            let bytes = std::fs::read(&path).unwrap_or_else(|_| {
                eprintln!(
                    "ERROR: {} is missing; run `inner {n}` first.",
                    path.display()
                );
                std::process::exit(2);
            });
            let r: Receipt = bincode::deserialize(&bytes).expect("receipt");
            receipt_kind(&r, real);
            r.verify(TRANSPARENT_KEY_ID)
                .expect("saved receipt verifies");
            r
        })
        .collect()
}

/// One receipt for all the claims in `receipts`.
fn aggregate(receipts: &[Receipt], real: bool) -> (Report, usize) {
    let allowed = vec![TRANSPARENT_KEY_ID, SEED_ID, IRONWOOD_ID];
    let claims: Vec<([u32; 8], Vec<u8>)> = receipts
        .iter()
        .map(|r| (TRANSPARENT_KEY_ID, r.journal.bytes.clone()))
        .collect();
    let input = (allowed.clone(), claims.clone());
    let (out, receipt, report): ((Vec<[u32; 8]>, Vec<([u32; 8], Vec<u8>)>), _, _) = prove_with(
        "aggregate",
        AGGREGATE_ELF,
        AGGREGATE_ID,
        &input,
        receipts,
        real,
    );
    assert_eq!(out, input, "the aggregate journal lists every claim");
    (report, receipt.journal.bytes.len())
}

fn print_aggregate(n: usize, r: &Report, journal: usize) {
    println!(
        "{:<10} {:>10} {:>14} {:>9} {:>12} {:>12} {:>14} {:>14}",
        "claims",
        "receipt",
        "cycles",
        "segments",
        "prove (s)",
        "verify (ms)",
        "receipt (B)",
        "journal (B)"
    );
    println!(
        "{:<10} {:>10} {:>14} {:>9} {:>12.1} {:>12.1} {:>14} {:>14}",
        n, r.kind, r.cycles, r.segments, r.prove_s, r.verify_ms, r.receipt_bytes, journal
    );
}

fn main() {
    let which = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let count: Option<usize> = std::env::args().nth(2).map(|n| {
        n.parse().unwrap_or_else(|_| {
            eprintln!("ERROR: the claim count must be a number");
            std::process::exit(2);
        })
    });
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
    let usage = "usage: recovery-private <transparent-key | seed | ironwood | all | dev | inner N | aggregate N | cost N>";
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    for (name, id) in [
        ("transparent_key", TRANSPARENT_KEY_ID),
        ("seed", SEED_ID),
        ("ironwood", IRONWOOD_ID),
        ("aggregate", AGGREGATE_ID),
        (
            "ironwood_cost (measurement only)",
            recovery_methods::IRONWOOD_COST_ID,
        ),
    ] {
        println!("image id {name}: {}", risc0_zkvm::sha::Digest::from(id));
    }
    if which == "cost" {
        cost(count.unwrap_or(1).max(1));
        return;
    }
    if which == "inner" || which == "aggregate" {
        let n = match count {
            Some(n) if n >= 1 => n,
            _ => {
                eprintln!("{usage}");
                std::process::exit(2);
            }
        };
        if which == "inner" {
            let (_, reports) = inner(n, real, true);
            let total: f64 = reports.iter().map(|r| r.prove_s).sum();
            println!(
                "Saved {n} REAL succinct claim receipts to {} ({threads} threads available): {:.1} s of proving, {:.1} s each on average.",
                receipt_dir().display(),
                total,
                total / n as f64
            );
        } else {
            let receipts = load_inner(n, real);
            let (report, journal) = aggregate(&receipts, real);
            println!(
                "Aggregation of {n} claims, REAL succinct receipt ({threads} threads available):"
            );
            print_aggregate(n, &report, journal);
            println!("The aggregate journal lists every claim.");
        }
        return;
    }
    if !["transparent-key", "seed", "ironwood", "all", "dev"].contains(&which.as_str()) {
        eprintln!("{usage}");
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
    // The plumbing check also aggregates two claims.
    let dev_aggregate = if real {
        None
    } else {
        let (receipts, _) = inner(2, real, false);
        Some(aggregate(&receipts, real))
    };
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
    if let Some((report, journal)) = dev_aggregate {
        print_aggregate(2, &report, journal);
    }
    println!("All journals match the open checks.");
}
