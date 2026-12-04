# Amber: lab results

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

## Tests (40, all passing)

Core crate (14):
1. personalizations are distinct;
2. Hash160 known vector;
3. Merkle paths;
4. anchor class ordering;
5. commitments bind every input, including payment terms;
6. BIP 32 test vector 1;
7. the HD check accepts only the right path and node;
8. preimage rules: compressed and uncompressed P2PKH, P2SH-P2PK, both encodings of a key, wrapped P2PKH and multisig rejected;
9. registry round trip within the 83 byte relay limit;
10. SLH-DSA sign and verify;
11. canary points are stable on secp256k1, Pallas and Vesta;
12. known logarithms pass;
13. proof of work stamps meet their target, including the byte boundaries of the target;
14. a Bonsai landing binds the key, the key label and the parameter block: the block built from Bonsai's specification hashes to its published SHA-512, and another key, a retuned parameter, a new key label, a wrong kind byte or a short descriptor is refused.

Lab (25), each against an adversary that can compute every discrete logarithm:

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
| proposed_parameters_open_a_commitment_exactly_at_its_depth | Under the proposed parameters a commitment opens at exactly 1,440 blocks and not one block before. Settlement under the proposed 180 day window is the same code, exercised with the short lab windows |
| per_block_caps_bound_the_claims_in_a_block | The caps on shielded notes, transparent outputs and claim bytes per block are enforced; a claim over a cap waits for the next block |
| an_aggregators_rooted_bundle_opens_with_a_merkle_path | A commitment under an aggregator's Merkle root opens with its path; without it, with another leaf's path, or with a leaf index wider than the path, it is not found |
| fee_free_bundles_need_a_stamp_that_meets_the_target | A stamp below the target is accepted and one above it rejected; the per block cap on stamped commitments holds |
| a_revealed_key_is_not_an_anchor_in_any_encoding_or_wrapping | A key revealed compressed cannot anchor its uncompressed P2PKH, a P2SH-wrapped P2PK of it, or a wrapped P2PKH (which is never an anchor); a wrapped P2PK of a never seen key is accepted |
| a_late_found_note_joins_its_keys_private_claim_at_the_same_destination | A note found after a key's private claim is claimed in a second claim to the same destination and settles with the first; to another destination, or repeating a note, it is rejected |
| a_private_claim_cannot_race_an_open_reveal_for_a_note_it_left_out | After an open reveal of sk for one note, a private claim for the other note to another destination is voided if mined first and rejected if mined after; the holder then claims it |
| hd_anchor_node_is_m_44h_133h | The HD anchor is the m/44'/133' node of the seed |

Vectors (1): the committed `vectors/recovery-vectors.json` matches what the code computes. It covers commitments with and without payment terms, key tags, the registry script, HD derivations, Ironwood open checks, type N leaves, rehashed Ironwood leaves, SLH-DSA, canary points on secp256k1, Pallas and Vesta, a proof of work stamp, and a claim that lands on Bonsai's public test key (`bonsai_landing`, also checked from the written rules by [vectors/check_bonsai_landing.py](../vectors/check_bonsai_landing.py), which uses only Python's `hashlib`; CI runs it).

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

At the cap of 200 shielded notes per block, open checks take about 0.40 s of single core time on a quiet machine, and up to 0.80 s under load. For scale, ZIP 218 gives 432 ms of wall clock time on four threads for its worst case block of 330 Orchard actions. They parallelize per note, so a node with two or more cores stays within that bound. If slower validator hardware is the baseline, the cap should drop to 100. The transparent cap of 2,000 outputs takes about 0.22 s.

## Private tier (crates/recovery-private)

Real RISC Zero 3.0.6 succinct receipts (hash based STARKs), proved on the CPU of an AMD EPYC 4245P limited to 4 cores and 12 GiB, rustc 1.99.1, r0vm 3.0.6, at commit 0bca6d9d. The guest sources in this repository are unchanged since that commit. Each run checked that dev mode was off and that the receipt was succinct, and every journal matched the open check on the same data.

| Statement | Cycles | Segments | Prove | Verify | Receipt | Peak memory |
|---|---|---|---|---|---|---|
| transparent_key (never seen key) | 3,670,016 | 4 | 1,059 s | 9.6 ms | 223,898 bytes | 9.2 GiB |
| seed (seed and BIP 44 path) | 11,534,336 | 11 | 3,300 s | 9.7 ms | 223,898 bytes | 9.2 GiB |
| ironwood (spending key, 0x03 note, rehashed tree path, senior bit) | 118,489,088 | 113 | 27,778 s (7 h 43 min) | 10.2 ms | 224,282 bytes | 9.2 GiB |

1. **Proving** costs about 250 to 300 s per segment of 2^20 cycles on this 4 core limit, so time grows with cycles. The Ironwood statement's 118M cycles are almost all Pallas arithmetic done in software (two scalar multiplications and two Sinsemilla commitments), because the zkVM has no Pallas accelerator. A holder proves once per claim, off chain. GPU provers were not measured.
2. **Verifying** takes about 10 ms for any statement, and a succinct receipt is about 224 KB whatever it proves. Size, not verification time, is what limits private claims per block, so they are aggregated (below).
3. **Memory** peaks at about 9.2 GiB with the default segment size; `RECOVERY_SEGMENT_PO2` lowers it.
4. **Soundness check.** Every journal equals what the open checks compute on the same data, so both tiers enforce the same rules.

### Aggregation

The aggregate guest (`inner N` proves N claims, `aggregate N` folds them) verifies each claim's succinct receipt inside the zkVM, and the prover resolves those verifications by hash based recursion into one succinct receipt; no pairing based wrapper. Real succinct receipts at commit ca5121e0 (the guest sources are as above), on the same AMD EPYC 4245P with rustc 1.99.1 and r0vm 3.0.6. The claims are never seen key statements. These processes used about 11 of the machine's 12 threads (the job's 4 CPU limit did not apply to them), so these timings are not comparable with the 4 core figures above.

| Claims | Cycles | Segments | Aggregate prove | Verify | Receipt | of which journal | Per claim |
|---|---|---|---|---|---|---|---|
| 2 | 262,144 | 1 | 46.3 s | 9.7 ms | 228,954 bytes | 2,864 bytes | 114,477 bytes |
| 8 | 1,048,576 | 1 | 162.2 s | 9.7 ms | 245,514 bytes | 11,144 bytes | 30,689 bytes |
| 32 | 3,145,728 | 3 | 564.8 s | 9.7 ms | 311,754 bytes | 44,264 bytes | 9,742 bytes |

1. **Size.** 32 claims fit in one 312 KB receipt, against 32 receipts of 224 KB each (7.2 MB) unaggregated, and the receipt stays under the 500 KB per block cap on claim data. Each claim adds about 1,380 bytes of journal; at that rate about 100 claims would fit under the cap (extrapolated, not measured).
2. **Time.** Folding costs about 18 to 23 s per claim on top of proving the claims themselves (the 32 claim proofs took 11,949 s, 373 s each). Anyone can aggregate: it needs only the claims' receipts.
3. **Verification** stays about 10 ms whatever the number of claims.
4. **Memory** peaks at 9.6 GiB.

### Cost of each step of the Ironwood statement

User cycles on the executor (no proof), for one key with one note and with four notes:

| Step | 1 note | 4 notes (per note) |
|---|---|---|
| per key: spending key to ak, nk, rivk | 50,037,120 | 50,037,120 |
| per key: ivk for both scopes | 18,680,685 | 18,680,685 |
| per key: deterministic key tag | 8,393 | 8,393 |
| per note: pk_d = [ivk] g_d | 4,991,045 | 4,976,950 |
| per note: rcm and NoteCommit | 32,403,541 | 31,179,922 |
| per note: nullifier | 24,618,244 | 24,596,476 |
| per note: leaf and depth 32 path | 276,574 | 276,511 |
| option: value commitment, per note | 8,351 | 8,280 |
| option: fresh tag and non membership, per note | 545,392 | 545,179 |
| total | 131,732,843 (140 segments) | 314,062,059 (333 segments) |

About 69M cycles are paid once per key and about 61M per note, so a key with many notes costs far less per note than one claim per note. The fresh tag with non membership costs about 0.4% of a note.

## Chain measurements used by the design

| Item | Value | Source |
|---|---|---|
| Transparent outputs ever spent | about 164 million | Blockchair outputs aggregation, 2026-10-24 |
| Transparent addresses with a balance | about 856,000 | Blockchair, 2026-10-24 |
| Revealed set at the switch | about 17 MB as 20-byte hashes | derived |

## What it does not show

1. Private tier proofs at scale: aggregation was measured up to 32 claims, and beyond that is extrapolated; GPU proving was not measured.
2. A real node. The lab is a model of the rules, not Zebra.
3. Sapling type N claims and Sprout. They wait on review (DESIGN section 14).
4. Ordinary fees and miner censorship. The lab does not model transaction fees, so an unstamped commitment bundle stands for one that pays; censorship only delays a reveal, and the per block caps bound spam.
