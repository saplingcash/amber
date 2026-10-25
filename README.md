# zcash-recovery

Recovery of every kind of ZEC after a discrete logarithm break.

ZIP 2005 made Ironwood notes recoverable in principle. This project works out the rest: the switch that turns off the elliptic curve protocols, recovery for transparent funds, Sapling and pre Ironwood Orchard notes, a trigger rule, and a post quantum landing for recovered value. All of it is checked with hash functions only, so it does not wait on the choice of a post quantum proof system.

Status: research draft. Nothing here is deployed or endorsed by any Zcash organization. It runs only on local test data, and the code is written to test the rules, not to hold funds.

## How it works

1. **A dormant switch.** A network upgrade adds the rules but leaves them off. When the switch is thrown, by a governance height or by a canary (a discrete logarithm of a nothing-up-my-sleeve point, which nobody can know without a break), elliptic curve spends stop.
2. **Commit, delay, reveal.** A holder first posts a hash commitment to a secret and a post quantum destination. Once the commitment is buried, the holder reveals the secret, and validators check it with hashes alone. A thief who learns the secret from the reveal is too late, because an earlier commitment already fixed the destination.
3. **Anchors.** The secret is whatever the holder knows that a discrete logarithm adversary cannot: an Ironwood spending key, the m/44'/133' node of a transparent HD wallet, a public key that never appeared on chain, or a registration made before the break. Stronger anchors win disputes over the same coin.
4. **Landing.** Recovered value lands in outputs locked by SLH-DSA (FIPS 205), a hash based signature.
5. **Settlement.** Shielded pools could hold counterfeit value made before the switch. Shielded claims are therefore paid together at the end of a first claim window, older notes first, pro rata within each tier, and never more than the pool holds.
6. **Private tier.** The same checks can be proved in zero knowledge, so a holder reclaims without revealing which coins are theirs. This repository prototypes them with hash based STARK receipts.

## Contents

| Path | What it is |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | The full design: threat model, anchors, claims, registry, triggers, landing, security and costs |
| [docs/ZIP2005-OUTLINE.md](docs/ZIP2005-OUTLINE.md) | ZIP 2005's Recovery Protocol outline, line by line: how each line is met, where this goes further, and where it differs |
| [zips/draft-transparent-quantum-recovery.md](zips/draft-transparent-quantum-recovery.md) | A draft ZIP for transparent recovery, proposed as text for the reserved ZIP 2007 |
| [crates/zcash-recovery](crates/zcash-recovery) | The stateless checks: commitments and key tags, Ironwood and transparent anchor checks, the registry format, SLH-DSA landing outputs, the canary |
| [crates/recovery-lab](crates/recovery-lab) | A local test chain that applies the rules, a scenario with five holders, an adversary that can compute discrete logarithms, and a demo |
| [crates/recovery-private](crates/recovery-private) | The private tier: the same statements proved in zero knowledge with RISC Zero succinct receipts (separate workspace, needs the RISC Zero toolchain) |
| [vectors/recovery-vectors.json](vectors/recovery-vectors.json) | Test vectors for other implementations |
| [docs/RESULTS.md](docs/RESULTS.md) | Tests, measurements, chain data and the private tier's proving costs |

## Running it

```
cargo test --workspace --release
cargo run --release -p recovery-lab --bin recovery-demo
cargo run --release -p recovery-lab --bin recovery-vectors
```

The demo prints a full run with five holders and an adversary that knows every discrete logarithm; [docs/lab-run.txt](docs/lab-run.txt) is a recorded run. The private tier has its own instructions in [crates/recovery-private](crates/recovery-private).

Ironwood notes are built with the `orchard` crate (0.16, recoverable notes with lead byte 0x03). Transparent keys follow BIP 32 and BIP 44 with coin type 133, checked against the BIP 32 test vectors. Landing outputs use SLH-DSA-SHA2-128s through the `fips205` crate. The chain in `recovery-lab` is a model for testing the rules, not a node.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

## Reporting a problem

A flaw in the rules matters more than a flaw in this code. Please open an issue, or for anything that could affect funds on a live network, write to saplingzcash@gmail.com first.

Written by igor and the Sapling team.
