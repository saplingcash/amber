//! Statement: I know the ECDSA private key whose compressed public key hashes
//! to `pubkey_hash`. The public key itself stays hidden.

use recovery_guests::{hash160, key_tag, public_key};
use recovery_private_types::{TransparentKeyInput, TransparentKeyOutput};
use risc0_zkvm::guest::env;

fn main() {
    let input: TransparentKeyInput = env::read();
    let pk = public_key(&input.secret);
    env::commit(&TransparentKeyOutput {
        pubkey_hash: hash160(&pk),
        dest: input.dest,
        key_tag: key_tag(0x03, &pk),
    });
}
