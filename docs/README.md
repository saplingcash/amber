# Amber: documents

| Document | What it is |
|---|---|
| [OVERVIEW.md](OVERVIEW.md) | One page in plain English: the problem, the idea, what the lab shows |
| [DESIGN.md](DESIGN.md) | The full design: threat model, anchors, claims, settlement, registry, the switch and its triggers, landing, security, costs, open questions |
| [REGISTRY.md](REGISTRY.md) | The registration transaction a holder or exchange can post today, byte by byte, with test vectors |
| [ZIP2005-OUTLINE.md](ZIP2005-OUTLINE.md) | ZIP 2005's Recovery Protocol outline, line by line: how each line is met, where Amber goes further, and where it differs |
| [RESULTS.md](RESULTS.md) | The 40 tests, the measurements, the chain data the design uses, and the private tier's proving costs |
| [lab-run.txt](lab-run.txt) | A recorded run of the demo |
| [../zips/draft-transparent-quantum-recovery.md](../zips/draft-transparent-quantum-recovery.md) | The ZIP draft for transparent recovery, proposed as the text for the reserved ZIP 2007, with us as its authors |
| [../vectors/recovery-vectors.json](../vectors/recovery-vectors.json) | Test vectors for other implementations |

## Code

| Crate | What it is |
|---|---|
| [zcash-recovery](../crates/zcash-recovery) | The stateless checks: commitments and key tags, Ironwood and transparent anchor checks, the registry format, Bonsai and SLH-DSA landings, the canary |
| [recovery-lab](../crates/recovery-lab) | A local test chain that applies the rules, a scenario with five holders, an adversary that can compute discrete logarithms, the demo and the vector generator |
| [recovery-private](../crates/recovery-private) | The private tier: the same statements proved with RISC Zero succinct receipts. A separate workspace that needs the RISC Zero toolchain |

Build the API docs with `cargo doc --workspace --no-deps --open`.
