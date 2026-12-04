# Amber: every ZEC recoverable after a quantum break

One page, plain English. The details are in [DESIGN.md](DESIGN.md).

## The problem

Zcash keys rest on elliptic curve math. A large enough quantum computer, or a mathematical break, would let an attacker work out a private key from a public key. Any coin whose public key is already on chain could then be taken.

That is a lot of ZEC. At least 5.7M ZEC sits at transparent addresses that have already spent, so their public key or script is public, and that counts only the 500 largest addresses (Blockchair, 2026-10-24). Older shielded notes in the Sapling and Orchard pools have the same weakness in a different form.

New post-quantum signatures fix this for coins that move to a new kind of output in time. Many coins won't move: lost seeds, cold storage, old exchange wallets, holders who don't follow the news. Without a recovery path, those coins are either stolen or frozen for good after a break.

## The idea

1. **A dormant switch.** A network upgrade adds the recovery rules but leaves them off. They turn on at a set height, or as soon as anyone publishes a discrete log of a public test point, which nobody can do without a break. From that block, elliptic curve spends stop.
2. **Something a thief can't compute.** To claim, a holder shows something that a discrete log doesn't give away: an Ironwood spending key, the m/44'/133' node of a seed phrase wallet, a public key that never appeared on chain, or a registration made before the break.
3. **Commit, wait, reveal.** The holder first posts a hash that commits to the secret and to where the coins should go, waits 1,440 blocks, then reveals. Someone who copies the reveal from the mempool is too late, because the earlier commitment already fixed the destination.
4. **Hashes only.** Validators check every claim with hashes and the key derivations that already exist. Safety doesn't wait for a post-quantum proof system. A private version, where the holder doesn't show which coins are theirs, uses hash based STARK proofs on top.
5. **Fair settlement.** A shielded pool could hold counterfeit value made before the switch. So shielded claims are paid together at the end of a first window, older notes first, and never more than the pool holds.
6. **A safe landing.** Recovered coins land on a post-quantum output: whichever one the network has adopted by then, or a minimal one defined here.

## What a holder does

1. Ironwood notes and seed phrase wallets: nothing today. Keep the seed.
2. Exchanges, P2SH multisig and anyone whose key is already public: one ordinary transaction with a 39 byte registration, valid today with no fork. See [REGISTRY.md](REGISTRY.md).
3. Old Sapling and Orchard notes: a registration of the note's details, or move them to Ironwood.

## What the lab shows

A local test chain with real Orchard notes and BIP 32 keys, five holders, and an attacker given every discrete log.

1. The four holders with an anchor got their ZEC back, minus a small fixed fee. The fifth (a public key, no seed, never registered) stays frozen, and nobody can take it.
2. The attacker tried 15 kinds of attack and got 0 ZEC after the switch.
3. An Ironwood claim checks in about 2 ms. A seed phrase wallet claim in about 0.1 ms.
4. A private claim is a 224 KB proof that checks in about 10 ms. 32 of them fold into one 312 KB proof that also checks in about 10 ms.
5. 39 tests pass, and test vectors let anyone check their own code.

## How it fits with other work

ZIP 2005 made Ironwood notes recoverable in principle and left the recovery protocol in outline. Amber is built on it and changes nothing in it; [ZIP2005-OUTLINE.md](ZIP2005-OUTLINE.md) goes through the outline line by line. New post-quantum signatures such as Bonsai, and a post-quantum shielded pool such as Shielded Labs' Epoch, are where ZEC can live after the switch. Amber is how the ZEC that already exists gets there.

## What is left

Ten points need review by protocol cryptographers, listed in [DESIGN section 14](DESIGN.md#14-open-questions). The biggest is whether ZIP 2005's security arguments still hold when the secret is revealed in the open. Value counterfeited before the switch is bounded by settlement but not ruled out: only a timely switch does that.
