# Amber: the private tier (recovery-private)

**Needs the RISC Zero toolchain** (`rzup`, r0vm 3.0.6), which is why this is a separate workspace from the main one. Install it with `cargo install rzup --locked && rzup install`.

The private tier of recovery (docs/DESIGN.md section 7): the same statements as the open checks, proved in zero knowledge with RISC Zero succinct receipts, which are hash based STARKs with no elliptic curve wrapping.

| Guest | Statement | Hidden |
|---|---|---|
| transparent_key | knowledge of the ECDSA key whose public key hashes to a P2PKH output | the public key |
| seed | knowledge of a seed whose BIP 44 key at m/44'/133'/account'/change/index hashes to a P2PKH output | the seed, the m/44'/133' node and the path |
| ironwood | knowledge of a spending key and a recoverable note opening whose (rho, cmx) leaf is in the rehashed tree and whose nullifier is the one revealed; one public bit says whether the note is senior for settlement | the key, the address, rho, rseed and the note's position. Public: the value, the nullifier, the tree root, the senior boundary and bit |
| aggregate | every listed claim is the journal of a valid receipt of an allowed guest, each listed once | nothing: it is public data. One receipt replaces many, by hash based recursion |
| ironwood_cost | none: measurement only, never a claim. It records the cycles of each step of the Ironwood statement, and of the options for narrowing what a private claim reveals | |

Each journal also commits the destination and the anchor's key tag. The transparent statements reveal the output's public key hash, which is already on chain.

Commands:

```
cargo install rzup --locked && rzup install
# plumbing check with fake receipts
RISC0_DEV_MODE=1 cargo run --release -p recovery-private -- dev
# real succinct receipts
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- transparent-key
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- seed
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- ironwood
# cycle cost of each step of the Ironwood statement for N notes of one key (executor only, no proof)
cargo run --release -p recovery-private -- cost 1
cargo run --release -p recovery-private -- cost 4
# aggregation: prove N claims once and save them, then aggregate the first N
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- inner 32
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- aggregate 2
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- aggregate 8
env -u RISC0_DEV_MODE cargo run --release -p recovery-private -- aggregate 32
```

Every run prints the guests' image ids first, and every real run keeps its receipts in `RECOVERY_RECEIPT_DIR` (default `receipts`; `RECOVERY_KEEP_RECEIPTS=0` turns this off), so each measurement can be tied to a build. A real run refuses to start while `RISC0_DEV_MODE` is set to any value, and stops with an error if a receipt is not a succinct receipt, so a fake receipt can never be reported as a real measurement. `dev` is the only command that accepts fake receipts, and its table is labelled as such. `RECOVERY_SEGMENT_PO2` (16 to 22) lowers the prover's memory use.

Status: builds and runs with real succinct receipts; every journal matches the open check on the same data. Measurements are in docs/RESULTS.md. The statement guests are kept exactly as measured, so their image ids match the recorded runs. The aggregate guest never wraps receipts in a pairing based SNARK, which a discrete logarithm adversary could forge.
