# recovery-private

The private tier of recovery (docs/DESIGN.md section 7): the same statements as the open checks, proved in zero knowledge with RISC Zero succinct receipts, which are hash based STARKs with no elliptic curve wrapping.

| Guest | Statement | Hidden |
|---|---|---|
| transparent_key | knowledge of the ECDSA key whose public key hashes to a P2PKH output | the public key |
| seed | knowledge of a seed whose BIP 44 key at m/44'/133'/account'/change/index hashes to a P2PKH output | the seed, the m/44'/133' node and the path |
| ironwood | knowledge of a spending key and a recoverable note opening whose (rho, cmx) leaf is in the rehashed tree and whose nullifier is the one revealed; one public bit says whether the note is senior for settlement | the key, the note and its exact position |

Each journal commits the destination and the anchor's key tag.

This workspace is separate from the main one because it needs the RISC Zero toolchain:

```
cargo install rzup && rzup install
RISC0_DEV_MODE=1 cargo run --release -p recovery-private -- all
cargo run --release -p recovery-private -- transparent-key
cargo run --release -p recovery-private -- seed
cargo run --release -p recovery-private -- ironwood
```

Status: written, not yet built.
