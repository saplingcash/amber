# zcash-recovery

Recovery of every kind of ZEC after a discrete logarithm break.

ZIP 2005 made Ironwood notes recoverable in principle. This project works out the rest: the switch that turns off the elliptic curve protocols, recovery for transparent funds, Sapling and pre Ironwood Orchard notes, a trigger rule, and a post quantum landing for recovered value. All of it is checked with hash functions only, so it does not wait on the choice of a post quantum proof system.

Status: research draft. Nothing here is deployed or endorsed by any Zcash organization. It runs only on local test data.

## Contents

| Path | What it is |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | The full design: threat model, anchors, claims, registry, triggers, landing, security and costs |
| [zips/draft-transparent-quantum-recovery.md](zips/draft-transparent-quantum-recovery.md) | A draft ZIP for transparent recovery, proposed as text for the reserved ZIP 2007 |
| [crates/zcash-recovery](crates/zcash-recovery) | The stateless checks: commitments and key tags, Ironwood and transparent anchor checks, the registry format, SLH-DSA landing outputs, the canary |
| [crates/recovery-lab](crates/recovery-lab) | A local test chain that applies the rules, a scenario with five holders, an adversary that can compute discrete logarithms, and a demo |
| [crates/recovery-private](crates/recovery-private) | The private tier: the same statements proved in zero knowledge with RISC Zero succinct receipts (separate workspace, needs the RISC Zero toolchain) |
| [vectors/recovery-vectors.json](vectors/recovery-vectors.json) | Test vectors for other implementations |
| [docs/RESULTS.md](docs/RESULTS.md) | Tests, measurements and the demo transcript from the first full run |

## Running it

```
cargo test --workspace --release
cargo run --release -p recovery-lab --bin recovery-demo
cargo run --release -p recovery-lab --bin recovery-vectors
```

Ironwood notes are built with the `orchard` crate (0.16, recoverable notes with lead byte 0x03). Transparent keys follow BIP 32 and BIP 44 with coin type 133, checked against the BIP 32 test vectors. Landing outputs use SLH-DSA-SHA2-128s through the `fips205` crate. The chain in `recovery-lab` is a model for testing the rules, not a node.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Written by igor and the Sapling team.
