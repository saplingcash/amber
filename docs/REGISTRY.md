# Amber: the registration transaction

A registration is the one part of this design that anyone can use today, with no network upgrade. It's a normal Zcash transaction with one extra OP_RETURN output. It is worth nothing until a future upgrade adopts the recovery rules. After that, it lets an owner reclaim coins whose public key is already on chain, after the elliptic curve spends are switched off.

Who it's for: exchanges and anyone else with funds at an address that has already spent (so its public key or script is public), P2SH multisig, and old Sapling and Orchard notes. Holders who can simply move their coins to Ironwood, or later to a post-quantum transparent output, should do that instead. A registration is for funds that can't or won't move soon.

The rules are in [DESIGN.md section 6.8](DESIGN.md) and the ZIP draft's "Registrations" section. The code is `crates/zcash-recovery/src/registry.rs`. All hashes are BLAKE2b-256 with a 16 byte personalization.

## Layout

The output script is 39 bytes, inside the 83 byte OP_RETURN relay limit of zcashd and Zebra:

| Bytes | Value |
|---|---|
| 1 | `0x6a` OP_RETURN |
| 1 | `0x25`, a push of 37 bytes |
| 4 | `ZQR1` (`5a515231`) |
| 1 | type: `0x54` (T, transparent) or `0x4e` (N, note openings) |
| 32 | payload |

The output's value is zero.

## Type T: transparent addresses

    payload = BLAKE2b-256("ZcashRecov_RegTr", dest || salt)

`dest` is the 32 byte post-quantum destination the funds should go to after the switch, and `salt` is 32 random bytes the owner keeps. A registration made before a Bonsai output type is enabled should name a P2PQ destination, since FIPS 205 does not change; once Bonsai is enabled, a Bonsai landing destination ([DESIGN section 8](DESIGN.md#8-landing-bonsai-or-p2pq-as-the-fallback)). A registration covers every transparent address (P2PKH key hash or P2SH script hash) that the same transaction spends from. It is authenticated by those inputs' normal signatures, so a multisig address registers with the signatures its script needs. For each address, the earliest registration (by block height, then position in the block) wins. A later one changes nothing for that address.

Wallets should send the registering address's funds back to the same address, or to an Ironwood address, in the same transaction.

After the switch, the owner claims by revealing `dest` and `salt`. Validators recompute the payload and look up the address's earliest registration.

## Type N: Sapling and pre Ironwood Orchard notes

    leaf    = BLAKE2b-256("ZcashRecov_RegNt", pool || cm || len || opening || nf || keytag || dest || salt)
    keytag  = BLAKE2b-256("ZcashRecov_KeyTg", anchor)
    node    = BLAKE2b-256("ZcashRecov_Merkl", left || right)
    payload = Merkle root of the leaves

`pool` is one byte (`0x02` for Orchard notes with lead byte 0x02). `len` is the opening's length as a 4 byte little endian integer. An odd node at any level is paired with itself. One root can cover any number of notes, and it reveals nothing about which notes they are, so it can be posted from a fully shielded transaction. The key tag ties each leaf to the key that will claim it, so the note's sender, who also knows the opening, can't register it first.

## Test vectors

From [vectors/recovery-vectors.json](../vectors/recovery-vectors.json) (keys `registry`, `type_n_leaf`, `type_n_registration`). They were checked against a separate Python implementation that uses only `hashlib.blake2b`.

Type T:

    dest    18183311e000634b942d3b4ed7f9181f5e4fca5de1ec14729d7962ca621d358f
    salt    3a254d86eb6eb8bfccbf63e455ab74c0c71f92c150ffab21f76f5dea152e83ec
    payload 012ceef35156fccb38241463819a4dfb8ea8ec724c35a6f6e8500e3e1656c6c7
    script  6a255a51523154012ceef35156fccb38241463819a4dfb8ea8ec724c35a6f6e8500e3e1656c6c7

Type N, three leaves. The first is the `type_n_leaf` vector, whose inputs are in the file:

    leaf 0  dbbe6395840b0d8f2ff352cd13ef23b7a2a4ea02d407dffc42be26802e954acc
    leaf 1  f5e8fd9a903206dad0d1d94d3030f4d57a082ceca22c1a7ee2b4f088a3f7235b
    leaf 2  60fe2adefd5f27abae4c842e2c0abebd4a5596c8e258a07bedddbb7287541d3a
    root    d6b488fe2328dc7e6507df803166cc62fb4e8a67c5b80d196742f5ef5a2bcea5
    path of leaf 0: f5e8fd9a903206dad0d1d94d3030f4d57a082ceca22c1a7ee2b4f088a3f7235b, 76fd2551294d91542b86fc2508dde495789ed76dd6cf230b657852c0f871bbd3
    script  6a255a5152314ed6b488fe2328dc7e6507df803166cc62fb4e8a67c5b80d196742f5ef5a2bcea5

To regenerate: `cargo run --release -p recovery-lab --bin recovery-vectors`. CI checks that the committed file matches.

## What it does not do

A registration doesn't move or lock any funds, and it doesn't stop the owner from spending them normally. Spending them later makes the registration irrelevant, since there's nothing left to recover. It also doesn't protect anything before the switch exists: it only fixes, while forging signatures is still impossible, who may claim later.
