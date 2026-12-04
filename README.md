<p align="center"><img src="docs/assets/amber-banner.png" alt="Amber" width="800"></p>

# Amber: every ZEC recoverable after a quantum break

[![CI](https://github.com/saplingcash/amber/actions/workflows/ci.yml/badge.svg)](https://github.com/saplingcash/amber/actions/workflows/ci.yml)

If the elliptic curve math behind Zcash keys breaks, holders get their ZEC back and a thief gets nothing.

**Status:** research draft. Nothing here is deployed or endorsed by any Zcash organization. It runs on local test data only. Started 2026-10-23.

## What it does

New post-quantum signatures protect coins that move to a new output in time. Amber is for the coins that don't move: lost seeds, cold storage, old exchange wallets. At least 5.7M ZEC sits at transparent addresses whose public key or script is already on chain, and that counts only the 500 largest.

The network ships the recovery rules switched off. When a quantum computer, or anything else, breaks discrete logarithms, the switch is thrown and elliptic curve spends stop. Holders then claim their coins with something a discrete log can't give a thief: an Ironwood spending key, the m/44'/133' node of a seed phrase wallet, a public key that never appeared on chain, or a registration made today with one ordinary transaction. Every safety check is a hash, so safety doesn't wait on a post-quantum proof system.

## The six steps

```
  TODAY                          AT THE BREAK                    AFTER THE SWITCH
  -----                          ------------                    ----------------
  1. Ship dormant                2. Throw the switch             3. Commit
     rules in a network             at a set height, or when        post hash(secret, destination)
     upgrade, switched off          anyone shows a discrete         and wait 1,440 blocks
                                    log of a test point                    |
     exchanges and multisig         (the canary)                           v
     may register now:                                           4. Reveal
     one OP_RETURN, no fork         ECDSA and elliptic curve        validators check the anchor
                                    shielded spends stop            with hashes, or a STARK
                                                                    proves it privately
                                                                           |
                                                                           v
                                                                 5. Settle
                                                                    shielded claims paid together,
                                                                    older notes first, never more
                                                                    than the pool holds
                                                                           |
                                                                           v
                                                                 6. Land
                                                                    on a post-quantum output:
                                                                    a Bonsai key if Bonsai is live,
                                                                    else a minimal SLH-DSA output
```

A thief who copies a reveal from the mempool is too late: the holder's earlier commitment already fixed the destination. The full design is in [docs/DESIGN.md](docs/DESIGN.md), and a one page version in [docs/OVERVIEW.md](docs/OVERVIEW.md).

## Quick start

Needs a stable Rust toolchain.

```
git clone https://github.com/saplingcash/amber && cd amber
cargo test --workspace --release
cargo run --release -p recovery-lab --bin recovery-demo
```

The tests run the 40 checks below. The demo prints a full run with five holders and an adversary that knows every discrete logarithm; [docs/lab-run.txt](docs/lab-run.txt) is a recorded run. The private tier is a separate workspace and needs the RISC Zero toolchain: see [crates/recovery-private](crates/recovery-private).

## Results

From [docs/RESULTS.md](docs/RESULTS.md). Measured on an Apple M3 Pro, release build, except the private tier (see that file).

| What | Result |
|---|---|
| Tests | 40 pass. CI also checks fmt, clippy, docs, and that the vectors match the generator |
| Attacks by an adversary that knows every discrete log | 15 kinds tried, 0 ZEC taken after the switch |
| Honest holders | the four with an anchor recover their value minus a fixed fee; the fifth (exposed key, no seed, never registered) stays frozen, and nobody can take it |
| Ironwood open check | about 2 ms per note |
| Seed phrase wallet check | about 0.1 ms per output |
| One private claim | a 224 KB hash based STARK receipt, about 10 ms to verify |
| 32 private claims | folded into one 312 KB receipt, about 10 ms to verify |
| Registration | 39 bytes of OP_RETURN, valid today with no fork |

Test vectors for other implementations are in [vectors/recovery-vectors.json](vectors/recovery-vectors.json).

## What needs review

The ten points for protocol cryptographers from [DESIGN section 14](docs/DESIGN.md#14-open-questions), each linked to the part it questions.

1. Whether ZIP 2005's security arguments still hold when the witness is revealed in the open ([6.1](docs/DESIGN.md#61-ironwood-sk-keys-class-s), [6.2](docs/DESIGN.md#62-ironwood-qsk-keys-class-s)).
2. Whether a type N registration made before a break restores binding for 0x02 Orchard and Sapling notes, and the Sapling coin type anchor ([6.6](docs/DESIGN.md#66-orchard-0x02-and-sapling-notes-class-s-registration-required)).
3. Sprout: every binding primitive is SHA-256, so open recovery looks possible ([6.7](docs/DESIGN.md#67-sprout-under-review)).
4. The HD theft argument in the [ZIP draft's security analysis](zips/draft-transparent-quantum-recovery.md#security-analysis).
5. The private tier statements, and whether open recovery should be allowed for Ironwood or kept as a fallback ([7](docs/DESIGN.md#7-private-recovery)).
6. The shape of the settlement rule, and whether anything observable could separate counterfeit notes from honest ones ([5.7](docs/DESIGN.md#57-settlement-of-shielded-claims)).
7. Canary points for Jubjub and BLS12-381 ([9.2](docs/DESIGN.md#92-triggers)).
8. Aggregation of private claims and their byte budget per block ([7](docs/DESIGN.md#7-private-recovery)).
9. Binding proof of work stamps to a recent block hash so they can't be stockpiled ([5.6](docs/DESIGN.md#56-fees-and-spam)).
10. The privacy cost of the key tag, which links private claims of one key ([5.5](docs/DESIGN.md#55-one-anchor-one-destination)).

## How to help

1. Review any of the ten points and open an issue, even if all it says is "this is wrong because".
2. Write a second implementation of the checks against the test vectors. [docs/REGISTRY.md](docs/REGISTRY.md) is the easiest place to start.
3. Wallet developers: tell us if the m/44'/133' anchor misses a wallet you know of.
4. Exchanges and custodians: tell us if the registration transaction doesn't fit how you hold funds.

The transparent part is written as a ZIP draft, [zips/draft-transparent-quantum-recovery.md](zips/draft-transparent-quantum-recovery.md), proposed as the text for the reserved ZIP 2007, with us as its authors. [CONTRIBUTING.md](CONTRIBUTING.md) covers pull requests, and [SECURITY.md](SECURITY.md) covers anything that could put funds at risk. [docs/README.md](docs/README.md) lists every document.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

Built on ZIP 2005 by Daira-Emma Hopwood and Jack Grigg. Written by igor, Sapling Technologies LLC.
