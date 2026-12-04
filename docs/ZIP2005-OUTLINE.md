# Amber: ZIP 2005's Recovery Protocol, line by line

ZIP 2005 (Ironwood Quantum Recoverability, status Proposed) made every Ironwood note recoverable in principle from NU6.3. It describes the Recovery Protocol that would spend those notes "in outline but not in detail", and does not put it in consensus. This document takes that outline line by line, from the ZIP text at zips commit 2bdf394 (2026-10-21), and says how this repository meets each line, where it goes further, and where it differs.

"Open" is the open tier (docs/DESIGN.md sections 5 and 6: commit, delay, reveal, checked with hashes). "Private" is the private tier (section 7 and crates/recovery-private: RISC Zero succinct receipts). "Tested" names the test or vector that exercises the line.

## 1. The Proposed Recovery Statement

### 1.1 Primary inputs

| ZIP 2005 | Open | Private | Tested |
|---|---|---|---|
| rt^Orchard, the root of the rehashed note commitment tree | Not needed: validators keep an index of Ironwood commitments and check membership directly (6.1 step 5) | The guest outputs the root of the BLAKE2b rehashed tree it proved a path in | `ironwood_theft_and_inflation_fail`; host check of the journal root |
| rk, the randomized spend validating key | Not used: the revealed sk or (qsk, ak, nk) is the authority, and the destination is fixed by the commitment | Not output. The journal carries a key tag instead (section 4 below) | |
| nf, the revealed nullifier | Revealed and checked unspent and unclaimed (6.1 step 6) | Output and matched to the open check | `double_recovery_and_spent_notes_fail` |
| SigHash, the message the proof of knowledge signs | The commitment C = BLAKE2b("ZcashRecov_Commt", anchor, dest, salt, terms) plays this role: it fixes the destination and payment terms before the anchor is revealed | The journal commits the destination | `claims_cannot_be_malleated_and_payment_terms_are_bound`, `front_running_a_reveal_fails` |

### 1.2 Auxiliary inputs and conditions

| ZIP 2005 condition | Open | Private | Tested |
|---|---|---|---|
| Exactly one of SoK^qsk and SoK^sk | sk claims (anchor type 0x01) are implemented; qsk claims are specified (6.2) | sk branch in the ironwood guest; the qsk branch is not in the guest yet | Lab models sk keys |
| SoK^sk: BindKeys, ak = [H^ask(sk)] G, nk = H^nk(sk), rivk_ext = H^rivk_legacy(sk) | sk is revealed, so knowledge is shown by the value itself; the validator recomputes every derivation through the orchard crate | Proved inside the guest with the same crate | vectors `ironwood_open_check` |
| SoK^qsk: qk = H^qk(qsk) (BLAKE3), and rivk_ext = H^rivk_ext_qk(ak, nk) | qsk, ak and nk are revealed and both derivations recomputed (6.2) | Not yet | |
| rk = RandomizePublic(α, ak), ak = Extract(ak^P) | ak is recomputed from sk, or revealed with qsk; no randomization is needed because the open tier does not hide the key | | |
| rivk ∈ {rivk_ext, H^rivk_int(ak, nk)} | The opening's scope flag picks external or internal | Same | vectors include both scopes |
| ivk = Commit^ivk_rivk(ak, nk), ivk ∉ {0, ⊥}, pk_d = [ivk] g_d | Recomputed; g_d is derived from the revealed diversifier, so the check is stricter than the ZIP's note that g_d's derivation need not be checked | Same | |
| ψ = H^ψ_rseed(ρ), rcm = H^rcm_rseed(0x03, noterepr), cm = NoteCommit_rcm(noterepr), cm ≠ ⊥ | Recomputed for a version 0x03 note; any change to a field changes cm | Same | `ironwood_theft_and_inflation_fail` (a larger value is rejected) |
| leaf = MerkleCRH(cm_x, ρ), with a path in the rehashed tree | Not needed (index) | leaf = BLAKE2b("ZcashRecov_IwLea", ρ ‖ cm_x) in a BLAKE2b tree; the path is proved | vector `rehashed_ironwood_leaf` |
| nf = DeriveNullifier_nk(ρ, ψ, cm) | Recomputed | Recomputed and output | vectors |
| The Recovery Protocol still requires a RedDSA signature under ak (Usage with FROST) | Adopted for qsk claims: a RedDSA signature under ak over C. It keeps a FROST group's t of n threshold while discrete logarithms are hard; sk claims need none, since sk is revealed | | |

## 2. ZIP 2005's requirements

| Requirement | How this design meets it |
|---|---|
| Ironwood notes spendable by a Recovery Protocol secure against discrete logarithm and quantum adversaries | Every check is a hash or a recomputation from revealed secrets, after a commitment buried 1,440 blocks |
| No particular post quantum proof system or tree hash assumed | The open tier needs no proof system at all. The private tier uses a hash based zkVM as a first carrier, and its statements fit any knowledge sound hash based system |
| Compatible with FROST, hardware wallets, and both | qsk claims reveal qsk, ak and nk, never ask, and carry a RedDSA signature under ak |
| No regeneration of existing keys or addresses | Every anchor is a key wallets already hold: sk, qsk, the m/44'/133' node, or a public key |
| Wallets can tell which funds are recoverable | Ironwood notes as in ZIP 2005; for transparent funds, the anchor table in DESIGN section 4 says which outputs have an anchor and which need a registration |
| No loss of security against pre quantum adversaries | Before the switch nothing changes. After a governance switch, spends are off, so a revealed sk can only send funds to the destination its commitment already fixed. The cost is privacy for open claims, which the private tier removes |
| Hardware wallets need not expose ask | qsk claims reveal qsk only |
| Compatible with ZSAs | ZIP 2005 says ZSA notes would be recoverable the same way; claims would add an asset field |

Non requirements: ZIP 2005 does not require privacy against a discrete logarithm adversary, consensus support now, efficiency, or indistinguishability from ordinary spends. This design keeps all four out of the safety argument too.

## 3. ZIP 2005's security analysis

1. **Rehashed tree.** ZIP 2005 asks for the tree to be rehashed with a collapsing hash, optionally over (ρ, cm_x). This design does so with BLAKE2b, whose HAIFA iteration is covered by Fehr's collapsing result that ZIP 2005 cites, and tree hashes by Gunsing and Mennink.
2. **Key binding and note binding.** The open tier checks the same derivations in the clear, so ZIP 2005's arguments carry over with knowledge soundness made trivial. This is the first question for review (DESIGN section 14).
3. **Attacks before the switch.** ZIP 2005 is clear that Ironwood does not make the Orchard protocol safe, and that the old protocols must be switched off before attacks are feasible; a balance violation before then would be bounded only by the ZIP 209 turnstile. This design adds a trigger (a canary that anyone who can compute a discrete logarithm can throw, with a bounty) and a settlement rule that limits what counterfeit value made before the switch can take (DESIGN 5.7).
4. **Attacks after the switch.** ZIP 2005 expects the Orchard, Sapling and Sprout pools to become "permanently unspendable", and leaves transparent spend authentication unaddressed (pointing to zips#1302). This design recovers both, as far as their cryptography allows (below).
5. **Privacy.** ZIP 2005 leaves note privacy against "harvest now, decrypt later" unchanged. So does this design.

## 4. Where this design differs, and why

1. **The value is public in a private Ironwood claim.** The ZIP's statement keeps v hidden. The prototype reveals it, because settlement pays pro rata within a tier and needs each claim's value. A later version could commit values and prove the tier sums instead.
2. **A key tag links private claims of one key.** The ZIP randomizes rk so spends are unlinkable. Here every claim, open or private, carries BLAKE2b("ZcashRecov_KeyTg", anchor), which is what lets "one anchor, one destination" hold across both tiers and stops a private claim from undercutting an open one. The cost is that two private claims from the same key can be linked. This trade-off is listed for review.
3. **One senior bit.** Private Ironwood claims reveal whether the note is older than one year at the switch, for settlement.
4. **No randomization of ak** in the open tier, which hides nothing anyway.

## 5. Where this design goes further

1. **Safety without a post quantum proof system.** Every check can run in the open with hashes, so recovery is not blocked on choosing one.
2. **Front running.** A revealed key cannot be raced: commit, delay, reveal, key tags, and one destination per anchor.
3. **Transparent funds**, about 70% of supply: HD wallets by their m/44'/133' node, never seen keys, and registrations made before any break, with a draft for ZIP 2007.
4. **Orchard 0x02 and Sapling notes**, which ZIP 2005 expects to lose: recoverable through a type N registration made before any break. Sprout: every binding primitive is SHA-256, analysed in DESIGN 6.7 for review.
5. **The switch**: one rule that turns off every elliptic curve protocol, thrown by a governance height or by a canary.
6. **A landing place**: Bonsai outputs, or outputs locked by SLH-DSA (FIPS 205) as the fallback.
7. **Counterfeit before the switch**: a first claim window, senior and junior tiers by note age, never more than each pool holds.
8. **Concrete rules**: byte layouts, consensus fees, per block caps, stamps, and measured parameters.
9. **Evidence**: a lab with an adversary that knows every discrete logarithm, test vectors, and real private tier receipts with their costs, aggregated by hash based recursion so that no pairing based proof is ever trusted.
