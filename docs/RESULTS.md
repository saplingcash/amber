# Lab results

Runs of 2026-10-24 on an Apple M3 Pro, release build for the measurements. Everything runs on a simulated chain with test keys. The full transcript of the demo is in [lab-run.txt](lab-run.txt).

## What the lab shows

1. Real Zcash objects. Ironwood notes are built by the `orchard` crate (0.16) as recoverable notes (lead byte 0x03), and pre NU6.3 Orchard notes as lead byte 0x02. The open check rebuilds them through orchard's public API. Transparent keys come from BIP 32 and BIP 44 at m/44'/133', implemented here and checked against BIP 32 test vector 1.
2. Before the switch there are five holders:
   1. Alice: Ironwood notes.
   2. Bob: an HD wallet with one revealed and one unrevealed key, and a leaked account viewing key.
   3. Carol: a never spent non HD key.
   4. Dave: a revealed non HD exchange key with a registration.
   5. Erin: a revealed non HD key with no registration.
3. A canary throws the switch. Elliptic curve spends are rejected from the next block, even with valid signatures.
4. Every recoverable balance lands in an SLH-DSA-SHA2-128s output and can be spent. Transparent claims land at once. Shielded claims settle together at the end of the first claim window. Erin's coins stay frozen, and nobody can take them.

## Tests (33, all passing)

Core crate (13):
1. personalizations are distinct;
2. Hash160 known vector;
3. Merkle paths;
4. anchor class ordering;
5. commitments bind every input, including payment terms;
6. BIP 32 test vector 1;
7. the HD check accepts only the right path and node;
8. preimage rules: compressed and uncompressed P2PKH, P2SH-P2PK, multisig rejected;
9. registry round trip within the 83 byte relay limit;
10. SLH-DSA sign and verify;
11. canary points are stable on secp256k1, Pallas and Vesta;
12. known logarithms pass;
13. proof of work stamps meet their target, including the byte boundaries of the target.

Lab (19), each against an adversary that can compute every discrete logarithm:

| Test | What it shows |
|---|---|
| honest_holders_recover_everything_recoverable | All four recoverable holders and the canary bounty land exactly their value minus the consensus claim fees; a landing is then spent with SLH-DSA |
| ironwood_theft_and_inflation_fail | A random sk cannot claim Alice's note; Alice cannot open her own note to a larger value |
| double_recovery_and_spent_notes_fail | The same note cannot be claimed twice; a note spent before the switch cannot be claimed |
| front_running_a_reveal_fails | An adversary that reads the spending key from the mempool and commits first is too young, and later is bound to the earlier commitment's destination |
| a_shallow_reorg_does_not_help_a_front_runner | Rewriting the block with the claim does not let the adversary's new commitment win |
| a_leaked_viewing_key_gives_only_a_weak_claim_that_the_holder_overrides | The account node behind a leaked viewing key is not an HD anchor; a class P claim it enables is overridden by the holder's m/44'/133' anchor in the window |
| a_preimage_already_on_chain_is_not_an_anchor | Revealed keys cannot be used as preimage anchors |
| a_later_forged_registration_loses_to_the_holders_earlier_one | A registration forged with a discrete logarithm after the holder's own loses |
| an_unregistered_revealed_non_hd_key_is_recoverable_by_nobody | The stated residual: no anchor exists, and late registration is impossible |
| the_switch_disables_elliptic_curve_spends_even_with_valid_signatures | ECDSA and Ironwood spends are rejected after the switch |
| canaries_and_landings_check_their_cryptography | A wrong canary is rejected; claims before the switch are rejected; a landing cannot be spent before it matures, or by another key |
| claims_cannot_be_malleated_and_payment_terms_are_bound | Changing a claim's destination, payment destination or payment amount breaks the commitment; the fee is fixed by consensus; a later claim under the same anchor is bound to the first destination |
| a_counterfeit_that_claims_first_no_longer_takes_an_older_holders_value | A pool with 30 ZEC of real value and 45 ZEC of claimed notes: a counterfeit claims first, yet the senior holders (24 ZEC) are paid in full, and the junior tier (Ben's honest 6 and the counterfeit 15) shares the remaining 6 ZEC pro rata. Under first come, first served the counterfeit would take 15 and a senior holder would be left short |
| settlement_does_not_depend_on_claim_order | Any order of claims inside the first window gives the same payouts |
| a_claim_after_the_first_window_shares_only_what_is_left | The residual: a holder who claims only after the first window gets what the window left |
| a_multisig_registers_with_its_own_signatures_and_a_single_cosigner_cannot_take_it | A 2 of 3 P2SH multisig registers with two signatures under today's script rules; one cosigner can neither register alone nor use the redeem script as a preimage anchor; the registration recovers the funds |
| orchard_0x02_notes_recover_through_a_type_n_registration_that_their_sender_cannot_preempt | A pre NU6.3 Orchard note is recovered through a type N registration. A changed opening and an unregistered note are rejected. The sender, who knows the opening and registered it first under another key tag, can neither pre-empt the holder nor claim it |
| proposed_parameters_work_end_to_end | The proposed 1,440 block commitment depth works end to end |
| hd_anchor_node_is_m_44h_133h | The HD anchor is the m/44'/133' node of the seed |

Vectors (1): the committed `vectors/recovery-vectors.json` matches what the code computes. It covers commitments with and without payment terms, key tags, the registry script, HD derivations, Ironwood open checks, type N leaves, rehashed Ironwood leaves, SLH-DSA, canary points on secp256k1, Pallas and Vesta, and a proof of work stamp.

## Measurements

Timings vary by run with the machine's load. The ranges are over the runs of 2026-10-24.

| Item | Value |
|---|---|
| Ironwood open check (key derivation, note commitment, nullifier) | 1.99 to 4.01 ms per note |
| HD transparent check (three BIP 32 steps, Hash160) | 0.10 to 0.11 ms per output |
| SLH-DSA-SHA2-128s verify | 0.61 to 0.78 ms |
| SLH-DSA-SHA2-128s sign | 0.63 to 1.07 s |
| BLAKE2b stamp hashing | 2.24 to 3.23 M per second on one core, so a stamp at the proposed StampTarget of 2^232 (2^24 hashes on average) takes about 5.2 to 7.5 s |
| Alice's claim (spending key, two openings, terms) | 318 bytes of claim data; consensus fee 10,318 zatoshis (5,000 per coin plus 1 per byte) |
| Commitment | 32 bytes |
| Ironwood opening | 84 bytes |
| SLH-DSA public key, signature | 32 bytes, 7,856 bytes |
| Registration OP_RETURN | 39 bytes |

At the cap of 200 Ironwood claims per block, open checks take about 0.40 s of single core time on a quiet machine, in line with ZIP 218's 432 ms worst case block verification, and up to 0.80 s under load. They parallelize per note, so a node with two or more cores stays within that bound. If slower validator hardware is the baseline, the cap should drop to 100. The transparent cap of 2,000 outputs takes about 0.22 s.

## Chain measurements used by the design

| Item | Value | Source |
|---|---|---|
| Transparent outputs ever spent | about 164 million | Blockchair outputs aggregation, 2026-10-24 |
| Transparent addresses with a balance | about 856,000 | Blockchair, 2026-10-24 |
| Revealed set at the switch | about 17 MB as 20-byte hashes | derived |

## What it does not show

1. The private tier runs separately: crates/recovery-private, with RISC Zero.
2. A real node. The lab is a model of the rules, not Zebra.
3. Sapling type N claims and Sprout. They wait on review (DESIGN section 14).
