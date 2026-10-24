# zcash-recovery

Recovery of every kind of ZEC after a discrete logarithm break.

ZIP 2005 made Ironwood notes recoverable in principle. This project works out the rest: the switch that turns off the elliptic curve protocols, recovery for transparent funds, Sapling and pre Ironwood Orchard notes, a trigger rule, and a post quantum landing for recovered value. All of it is checked with hash functions only, so it does not wait on the choice of a post quantum proof system.

Status: research draft. Nothing here is deployed or endorsed by any Zcash organization. It runs only on local test data.

## Contents

| Path | What it is |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | The full design: threat model, anchors, claims, registry, triggers, landing, security and costs |
| [zips/draft-transparent-quantum-recovery.md](zips/draft-transparent-quantum-recovery.md) | A draft ZIP for transparent recovery, proposed as text for the reserved ZIP 2007 |

A prototype with test vectors will follow.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Written by igor and the Sapling team.
