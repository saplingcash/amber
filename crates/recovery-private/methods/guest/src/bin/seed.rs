//! Statement: I know a seed whose BIP 44 key at m/44'/133'/account'/change/index
//! hashes to `pubkey_hash`. The seed, the m/44'/133' node and the path stay hidden.

use recovery_guests::{hash160, key_tag, public_key, Xprv, HARDENED};
use recovery_private_types::{SeedInput, SeedOutput};
use risc0_zkvm::guest::env;

fn main() {
    let input: SeedInput = env::read();
    assert!(input.account < HARDENED && input.change < HARDENED && input.index < HARDENED);
    let coin = Xprv::master(&input.seed)
        .child(44 | HARDENED)
        .child(133 | HARDENED);
    let leaf = coin
        .child(input.account | HARDENED)
        .child(input.change)
        .child(input.index);
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(&coin.key);
    material[32..].copy_from_slice(&coin.chain_code);
    env::commit(&SeedOutput {
        pubkey_hash: hash160(&public_key(&leaf.key)),
        dest: input.dest,
        key_tag: key_tag(0x02, &material),
    });
}
