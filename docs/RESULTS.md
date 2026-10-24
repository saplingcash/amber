# Lab results

Runs of 2026-10-24 on an Apple M3 Pro, release build for the measurements. The second run adds the consensus claim fee and payment terms (see "Claims cannot be malleated" below). Everything runs on a simulated chain with test keys. The full transcript of the demo is in [lab-run.txt](lab-run.txt).

## What the lab shows

1. Real Zcash objects: Ironwood notes are built by the `orchard` crate (0.16) as recoverable notes (lead byte 0x03), and the open check rebuilds them through orchard's public API. Transparent keys come from BIP 32 and BIP 44 at m/44'/133', implemented here and checked against BIP 32 test vector 1.
2. Before the switch, five holders: Ironwood (Alice), an HD wallet with one revealed and one unrevealed key and a leaked account viewing key (Bob), a never spent non HD key (Carol), a revealed non HD exchange key with a registration (Dave), and a revealed non HD key with no registration (Erin).
3. A canary throws the switch. Elliptic curve spends are rejected from the next block, even with valid signatures.
4. Every recoverable balance lands in an SLH-DSA-SHA2-128s output and can be spent. Erin's coins stay frozen. Nobody can take them.

## Tests (28, all passing)

Core crate (12): personalizations distinct; Hash160 known vector; Merkle paths; anchor class ordering; commitments bind every input; BIP 32 test vector 1; HD check accepts only the right path and node; preimage rules (P2PKH, P2SH-P2PK, multisig rejected); registry round trip within the 83 byte relay limit; SLH-DSA sign and verify; canary points stable; known logarithms pass.

Lab tests (15), each from an adversary that can compute every discrete logarithm:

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
| canaries_and_landings_check_their_cryptography | A wrong canary is rejected; claims before the switch are rejected; a landing cannot be spent early or by another key |
| turnstile_bounds_claims_and_shows_the_open_problem | A counterfeit made before the switch can claim first and push an honest late claimer over the turnstile. The total is capped, but who bears the loss is the open problem in DESIGN.md section 14 |
| claims_cannot_be_malleated_and_payment_terms_are_bound | Changing a claim's destination, payment destination or payment amount breaks the commitment; the fee is fixed by consensus; a later claim under the same anchor is bound to the first destination |
| proposed_parameters_work_end_to_end | The proposed 1,440 block commitment depth works end to end |
| hd_anchor_node_is_m_44h_133h | The HD anchor is the m/44'/133' node of the seed |

Vectors (1): the committed `vectors/recovery-vectors.json` matches what the code computes.

## Measurements

| Item | Value |
|---|---|
| Ironwood open check (key derivation, note commitment, nullifier) | 2.05 to 2.11 ms per note |
| HD transparent check (three BIP 32 steps, Hash160) | 0.10 to 0.11 ms per output |
| SLH-DSA-SHA2-128s verify | 0.61 to 0.63 ms |
| SLH-DSA-SHA2-128s sign | 640 to 655 ms |
| Alice's claim (spending key, two openings, terms) | 318 bytes of claim data; consensus fee 10,318 zatoshis (5,000 per coin plus 1 per byte) |
| Commitment | 32 bytes |
| Ironwood opening | 84 bytes |
| SLH-DSA public key, signature | 32 bytes, 7,856 bytes |
| Registration OP_RETURN | 39 bytes |

At the proposed cap of 2,000 claimed notes per block, open checks would take about 4.1 s of single core time per block on this machine, against a 25 second target spacing. They parallelize per note. So the design now caps Ironwood claims at 200 notes per block (about 0.41 s, in line with ZIP 218's 432 ms worst case), and keeps 2,000 for transparent outputs, whose check is about 20 times cheaper. Signing is slow, but it happens once per landing spend in a wallet.

## What it does not show

1. The private tier (zero knowledge recovery). That needs a post quantum proof system and is the next phase.
2. A real node. The lab is a model of the rules, not Zebra.
3. Sapling and pre Ironwood Orchard type N claims, and Sprout. Both are open questions in the design.
4. P2SH multisig registrations. The lab registers only from P2PKH spends.
