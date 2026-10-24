# Every ZEC Recoverable

A design for recovering every kind of ZEC after a discrete logarithm break.

Status: draft for review. Written by igor and the Sapling team, 2026-10-24.

## 1. Summary

ZIP 2005, deployed with the Ironwood pool in NU6.3, makes Ironwood notes recoverable in principle: their note commitments and keys are bound by hashes, so a future Recovery Protocol can let holders reclaim them after the elliptic curve protocols are switched off. Four things are still missing:

1. The Recovery Protocol itself, and the switch that turns the old protocols off.
2. Any recovery path for transparent funds (11.97M ZEC, 70% of supply on 2026-10-23).
3. Any recovery path for Sapling and pre Ironwood Orchard notes.
4. A rule for when and how the switch is thrown, and a post quantum place for recovered funds to land.

This design fills all four with one framework:

1. **The switch.** One consensus change, deployed dormant ahead of time. Once thrown, it disables every spend authorized by elliptic curve cryptography: transparent ECDSA, Sapling, Orchard and Ironwood.
2. **Claims.** After the switch, value is reclaimed by a claim that proves ownership using only hashes. A claim names an anchor (a secret or a pre switch registration) and a post quantum destination.
3. **Two tiers.**
   1. *Open recovery* needs no new proof system. The holder commits to (anchor, destination), waits, then reveals the anchor. Every check is a hash or a deterministic recomputation. It can be specified, built and deployed now.
   2. *Private recovery* replaces the reveal with a post quantum zero knowledge proof: the ZIP 2005 Recovery Statement for Ironwood, and analogous statements for transparent keys. It is added when a post quantum proof system is chosen. It needs no commitment and no delay.
4. **A pre switch registry.** A standard format, usable today with no consensus change, that lets holders of keys or notes that cannot otherwise be protected (revealed transparent keys, P2SH multisig, Sapling and Orchard notes) fix their ownership and note openings while discrete logarithms are still hard.
5. **A trigger.** A governance activation height, plus a canary: a transaction that shows a discrete logarithm of a nothing up my sleeve point throws the switch automatically from the next block.
6. **A landing.** Recovered value lands in a pay to post quantum key hash output (SLH-DSA, FIPS 205). Later it can move into a post quantum shielded pool once one exists.

The key observation is that the hash bindings ZIP 2005 introduced for zero knowledge recovery can also be checked in the open. A discrete logarithm adversary cannot find a spending key whose hash derivations produce a given address, and cannot reopen a recoverable note commitment. So the safety of recovery does not have to wait for the choice of a post quantum proof system. Only its privacy does.

## 2. Goals and non goals

Goals:

1. After the switch, no adversary who can compute discrete logarithms on secp256k1, Jubjub, BLS12-381, Pallas or Vesta can spend, claim or inflate any ZEC.
2. Every holder who controls the secret behind their funds, or who registered before the break, can reclaim them.
3. Nothing changes for users before the switch. Holders of Ironwood notes and of HD transparent wallets need to do nothing at all.
4. The consensus code is small, deployable dormant in a regular network upgrade, and switchable with no new code.
5. Supply integrity: total value reclaimed from each pool never exceeds that pool's balance at the switch (ZIP 209 turnstile).

Non goals:

1. Privacy against a discrete logarithm adversary for past transactions. Note encryption is open to harvest now, decrypt later for known addresses. That needs separate work (post quantum key exchange for new outputs).
2. Normal payments after the switch. This design gives a safe landing, not a payment protocol. A post quantum shielded pool is separate work, and should ideally be ready before the switch.
3. Recovery of funds an adversary already stole before the switch. The switch must be thrown in time. Section 9 is about making that possible.

## 3. Threat model

### 3.1 The adversary

The adversary can compute discrete logarithms on every curve Zcash uses. That covers secp256k1 (transparent ECDSA), Jubjub and BLS12-381 (Sapling keys, RedJubjub, Groth16), and Pallas and Vesta (Orchard and Ironwood keys, RedPallas, Halo 2, Sinsemilla). It also has a quantum computer for Grover style search. It may mine, relay, censor and reorder transactions up to the limits of honest majority consensus, and it watches the mempool.

With discrete logarithms it can (ZIP 2005, section "Effects of discrete-logarithm-breaking attacks"):

1. Forge any signature by a key whose public key it knows (transparent ECDSA on any revealed key, RedJubjub, RedPallas).
2. Forge Groth16 and Halo 2 proofs, and so break Balance and Spend authentication in every pool, Ironwood included, while the old protocols are enabled. One discrete logarithm per curve is enough.
3. Open Pedersen and Sinsemilla commitments to other values, find collisions in Sinsemilla based Merkle trees, and compute incoming viewing keys from known addresses.

### 3.2 Assumptions

1. BLAKE2b, BLAKE2s, BLAKE3, SHA-256, SHA-512, HMAC-SHA512 and RIPEMD-160 behave as random oracles against quantum adversaries, with security reduced by Grover (preimage search of an n bit hash costs about 2^(n/2) quantum queries).
2. SLH-DSA (FIPS 205) is a secure signature scheme against quantum adversaries.
3. Proof of work consensus keeps working (Equihash relies on BLAKE2b, not on discrete logarithms).
4. The switch is thrown before the adversary has done damage it cannot undo. Funds it stole or counterfeited before the switch are outside this design, beyond the turnstile bound.

### 3.3 What the design must withstand after the switch

1. Claiming another holder's funds (theft).
2. Claiming more value than a note or output holds, or claiming value that does not exist (inflation).
3. Claiming the same value twice (double recovery).
4. Front running: seeing a reveal in the mempool and racing it.
5. Blocking a legitimate claim forever (censorship and griefing).
6. Overloading validators with claims (DoS).

Section 10 checks each against each fund type.

## 4. Fund types and their anchors

An anchor is what a claim uses to show ownership. Anchors fall into three classes, ranked by strength:

| Class | Meaning | Who can produce it after a discrete logarithm break |
|---|---|---|
| S (secret) | Knowledge of a secret that maps to the funds only through hashes | Only the holder |
| R (registered) | A registration made before the switch and authenticated by a spend that was valid when mined | The holder, or an adversary who broke discrete logarithms before registering |
| P (preimage) | Knowledge of a public key or script whose hash is the address, where that key or script never appeared on chain before the switch | The holder, or anyone the key or script leaked to off chain |

Resolution rule (section 5.4): a claim backed by a stronger class supersedes a weaker one during the dispute window. Within a class, the earliest commitment wins.

| Fund type | Pool balance 2026-10-23 | Anchor | Class | Holder action before the switch |
|---|---|---|---|---|
| Ironwood notes, keys from sk (all wallets today) | 4.12M ZEC | spending key sk (ZIP 2005 BindKeys) | S | none |
| Ironwood notes, FROST or hardware keys (use_qsk) | included above | quantum spending key qsk (ZIP 2005 SoK^qsk) | S | none |
| Transparent P2PKH from an HD wallet (BIP 44, coin type 133) | part of 11.97M | the hardened node m/44'/133' (private key and chain code) | S | none |
| Transparent P2PKH or P2SH-P2PKH or P2SH-P2PK, key or script never on chain | part of 11.97M | the public key or redeem script | P | none; registering or moving to Ironwood is safer |
| Transparent, key or script already revealed on chain | at least 5.70M (measured on the top 500 addresses) | a type T registration | R | register, or move to Ironwood |
| Transparent P2SH multisig | part of 11.97M | a type T registration (authenticated by the multisig itself) | R | register, or move to FROST in Ironwood |
| Orchard notes, plaintext lead byte 0x02 (spend only since NU6.3) | 347K ZEC | sk plus a type N opening registration | S, needs R | register, or (better) migrate to Ironwood |
| Sapling notes | 474K ZEC | the ZIP 32 coin type node m/32'/133' (or a raw Sapling sk) plus a type N opening registration | S, needs R | register, or (better) migrate to Ironwood |
| Sprout notes (unspendable from NU7, ZIP 2003) | 22K ZEC | Sprout a_sk (all Sprout primitives are SHA-256 based) | S | none (see section 6.7; under review) |
| Lockbox and funding streams | 72K ZEC | governance key rotation to post quantum keys | | out of scope |

Why the Orchard 0x02 and Sapling rows need a registration: their note commitments are not binding against a discrete logarithm adversary. For 0x02 notes, rcm depends only on rseed and rho; for Sapling, the commitment is a windowed Pedersen commitment. So after the break a holder could open their own commitment to a larger value. A registration made before the break fixes the one opening anyone could compute at that time, with a hash. Ironwood 0x03 notes fix this inside the commitment itself (ZIP 2005: rcm hashes every note field), so they need nothing.

## 5. Claims: commit, delay, reveal

### 5.1 Commitments

A recovery commitment is 32 bytes:

    C = BLAKE2b-256(personalization = "ZcashRecov_Commt", anchor_type || len(anchor_material) || anchor_material || dest || salt || terms)

where:

1. `anchor_type` is one byte (0x01 Ironwood sk, 0x02 transparent HD node, 0x03 transparent preimage), `len` is the length of the material as a 4 byte little endian integer, and `anchor_material` is the anchor's encoding (section 6), for example the 32 byte sk. The length keeps preimages of different lengths from colliding.
2. `dest` is the 32 byte destination: the hash of an SLH-DSA public key for a pay to post quantum output (section 8).
3. `salt` is 32 random bytes.
4. `terms` is 40 bytes: an optional payment out of the claimed value (a P2PQ destination and an amount, for example for an aggregator), all zero if none. Fixing it in the commitment means nobody who sees the revealed anchor can change it.

Commitments are hiding (by the salt) and binding (by BLAKE2b). They reveal nothing about which funds they cover. A commitment bundle carries one or more commitments, or the BLAKE2b Merkle root of many.

Commitments may be posted before or after the switch. A commitment posted before the switch is just as valid, and it removes the wait after the switch.

### 5.2 Delay

A claim may reveal an anchor only if its commitment is at least `RecoveryCommitDepth` blocks deep. Proposed: 1,440 blocks (10 hours at 25 second spacing). That is above the 600 block rollback depth ZIP 218 asks nodes to support, so a reorg cannot erase a commitment that a reveal depends on.

### 5.3 Reveal

A claim bundle reveals:

1. the anchor type and anchor material,
2. the destination and salt,
3. a reference (height, index) to the commitment,
4. the list of funds it claims (transparent outpoints, or note openings),
5. the payment terms committed in C.

The claim carries no fee field. Its fee is fixed by consensus: a fee per claimed coin plus a fee per byte of claim data, taken from the first coin's landing. An open claim reveals its anchor, so anyone could rebuild it; if the fee were a field, a miner could raise it and keep most of the value. With the destination and terms fixed by the commitment and the fee fixed by consensus, nothing in a claim is left for a relayer or miner to change. A relayer can drop coins from a claim, which only delays them, since they stay claimable to the same destination.

Validators recompute C, check its depth, and run the anchor specific checks in section 6. A valid claim creates pending landing outputs (section 5.4). It also marks the claimed funds as claimed under that anchor.

### 5.4 Pending outputs and the dispute window

A claim's landing outputs mature after a window that depends on the claim's anchor class:

1. Class S claims mature after `RecoveryCommitDepth` blocks. Only the holder can produce a class S anchor, so the only possible competitor is the holder's own earlier commitment.
2. Class R and class P claims mature after `RecoveryDisputeWindow` blocks. Proposed: 103,680 blocks (30 days at 25 seconds).

During the window, a competing valid claim for the same funds supersedes the pending claim if:

1. its anchor class is stronger (S beats R beats P), or
2. the class is the same and its commitment is earlier (lower height, then lower index).

A superseded claim's pending outputs are voided and the new claim's outputs start their own window. After the window, the outputs are final.

Why a window: class P anchors (public keys that might have leaked off chain) and class R anchors (registrations an early adversary might have forged) are weaker than the holder's secrets. The window gives a holder with a class S anchor time to override a weaker claim. Claims by class S anchors are only superseded by an earlier class S commitment to the same anchor, which only the holder can make.

### 5.5 One anchor, one destination

Resolution under 5.4 is per coin (per outpoint or note), because one coin can be reachable from several anchors. An HD transparent output, for example, can be claimed by its coin type node or, if its key never appeared on chain, by its public key. A reveal also exposes the keys derived below the revealed anchor. So wallets should claim every coin under an anchor in one claim, and validators apply the following rule.

Once an anchor's earliest valid commitment is used in a claim, every later claim using the same anchor must use the same destination, wherever its commitment sits. This matters because a reveal makes the anchor public. For example, revealing sk lets anyone see all of that account's notes. Funds under the anchor that the first claim did not list can still be claimed later, but only to the original destination.

### 5.6 Fees and spam

1. Commitment bundles pay ordinary fees when the poster has spendable funds. Anyone holding post quantum funds may act as an aggregator, posting one Merkle root for many holders' commitments and paying its fee. The holder's commitment then fixes the aggregator's payment in its terms, at a rate agreed off chain, and the claim pays it out of the claimed value. Aggregators are untrusted: they never see an anchor, and a holder can use several. This follows the pattern of committing many hash commitments under one root (Bonneau and Miller, Fawkescoin, 2014). After the switch, a holder whose funds are all frozen may post a fee free commitment bundle of at most 8 commitments, with a proof of work stamp: a nonce such that `BLAKE2b-256("ZcashRecov_Stamp", bundle || nonce)` falls below a target, with the target set so that a stamp costs a few seconds on a laptop (proposed 2^232: 5 to 7.5 seconds on one current laptop core). Each block carries at most 2,000 fee free commitments.
2. Claims pay a fee fixed by consensus, per coin and per byte (proposed: 5,000 zatoshis per coin plus 1 zatoshi per byte), out of the claimed value. If a claim is superseded, the fee it paid has already gone to its miner and cannot be voided, so later claims on the same coin receive the coin's value minus fees already paid on it. A weak claim therefore costs the coin one claim fee. That is the whole of what griefing with valid weak claims can cost a holder.
3. Per block caps on claim bundles bound validation work, like ZIP 218's action limits (section 11).

### 5.7 Settlement of shielded claims

A shielded pool can hold counterfeit value made before the switch: an adversary that broke discrete logarithms while the old protocols were still enabled can forge proofs and create notes that no value backs. Such notes have valid openings, and no check can tell them from honest notes. ZIP 2005 puts it plainly: "if a balance violation occurred in any pool before its protocol was switched off, it would not necessarily be detected." Formal verification and replay find implementation and specification bugs, but not a broken assumption. Only two things about a note are observable after the fact: its age (its position in the note commitment tree) and the pool's total (the turnstile balance).

If claims were paid in arrival order, a counterfeiter could claim first and leave honest holders who claim later with nothing. The rule here removes that race and shrinks the loss as far as the observable data allows:

1. **A first claim window.** Shielded claims made during the first `claim_window` blocks after the switch (proposed: 518,400 blocks, 180 days) are not paid on arrival. They all settle together at the end of the window. Claiming early gains nothing.
2. **Two tiers by note age.** At settlement, a note is senior if it was created at least `senior_age` blocks before the switch (proposed: 1,261,440 blocks, one year), and junior otherwise.
3. **Senior first, pro rata within a tier.** The pool's value at the switch pays the senior tier first. If it covers the tier, every senior claim is paid in full; if not, each is paid the same fraction. Whatever is left then pays the junior tier the same way.
4. **Later epochs.** Claims made after the first window settle in later epochs (proposed: every 103,680 blocks), under the same tiers, from whatever the window left.
5. **Fees and payments** come out of each claim's payout at settlement.

What this achieves, against an adversary that counterfeited before the switch:

1. Claim order no longer matters inside the window. The lab checks that settlement is identical whatever the order of claims.
2. Holders of notes older than the attack lose nothing, as long as the pool covers the senior tier. A counterfeit can only be senior if the adversary had broken discrete logarithms more than `senior_age` before the switch.
3. Any loss falls on the junior tier, and is shared pro rata, so the counterfeiter takes the same fraction as the honest junior holders, not everything.
4. The remaining exposure is stated in section 14: a holder who claims only after the first window shares only what it left.

Why not the alternatives:

| Option | Why not chosen |
|---|---|
| First come, first served | a counterfeiter that claims first takes value from honest late claimers |
| One pool wide pro rata | everyone loses the counterfeit fraction, including long time savers who are certainly honest |
| Strict seniority by age, many tiers | a counterfeit made early in the attack outranks every honest note created after it |
| A recovery reserve held back for late claims | does not reduce what the counterfeiter takes |
| Ordering by anchor strength | counterfeit notes have secret anchors too (the counterfeiter holds their keys) |
| Ironwood's supply checks | they bound the pool total and catch bugs on replay; a discrete log break is undetectable by design |

Two tiers keep the rule simple and explainable: long held savings are protected, recent value shares the risk. `senior_age` is a policy parameter. Shorter protects more holders against a late attack but less against an early one.

Transparent claims need none of this. A transparent output's value is public and was real when it was created, so transparent claims can never exceed the transparent pool.

For the private tier, the proof reveals one bit about the note: whether it is senior. It proves the note's position in the rehashed tree is below the boundary index at `switch - senior_age`.

## 6. Anchor checks

All checks use only hashes and deterministic recomputation. Group operations appear only as functions the validator computes from revealed inputs. Their security never relies on a discrete logarithm being hard.

### 6.1 Ironwood, sk keys (class S)

Revealed: sk, and for each note `(g_d, v, rho, rseed)` plus a flag `is_internal`.

Checks, following the ZIP 2005 Recovery Statement in the open:

1. `ask = H^ask(sk)`, `nk = H^nk(sk)`, `rivk_ext = H^rivk_legacy(sk)`; `ak = Extract([ask] G_Orchard)`.
2. `rivk = rivk_ext`, or `H^rivk_int_{rivk_ext}(ak, nk)` if internal.
3. `ivk = Commit^ivk_rivk(ak, nk)`, not 0 or ⊥; `pk_d = [ivk] g_d`.
4. `psi = H^psi_rseed(rho)`; `rcm = H^rcm_rseed(0x03, noterepr)`; `cm = NoteCommit_rcm(noterepr)`.
5. `Extract(cm)` is a commitment in the Ironwood note commitment tree before the switch. Validators keep an index of Ironwood commitments, so no Merkle path is needed in the open tier.
6. `nf = DeriveNullifier_nk(rho, psi, cm)` is not in the Ironwood nullifier set and has not been claimed.
7. Settlement: the claim is queued and paid at settlement (section 5.7), never more in total than the Ironwood pool balance at the switch.

Why a discrete logarithm adversary cannot steal: producing an sk whose BLAKE2b derivations give the victim's (ak, nk, rivk) means inverting PRF^expand (ZIP 2005, "Security argument for key binding"). Why it cannot inflate: rcm hashes every note field, so no second opening of cm exists that the adversary can find (ZIP 2005, "Informal security argument for binding of note commitments").

### 6.2 Ironwood, qsk keys (class S)

Revealed: qsk, ak, nk, and the notes as in 6.1.

Checks: `qk = H^qk(qsk)` (BLAKE3, ZIP 2005); `rivk_ext = H^rivk_ext_qk(ak, nk)`; then steps 2 to 7 of 6.1. This keeps the ZIP 2005 property that a hardware wallet never exposes ask: the device keeps ask, and qsk can be stored apart from it (ZIP 2005, "Key storage options"). For FROST keys it inherits the limitation stated on zips#1135: any single participant who holds qsk can recover the funds, because no post quantum multisignature exists yet to stop it.

### 6.3 Transparent HD wallets (class S)

Revealed: the extended private key at the hardened node m/44'/133' (32 byte key and 32 byte chain code) and, for each output, its path suffix (account', change, index).

Checks: derive the child keys by BIP 32 private derivation from the revealed node, compute the public key in the encoding the output used (compressed for every wallet in current use), and check that Hash160 of it equals the output's public key hash. The claimed outputs must be unspent P2PKH outputs.

This covers every HD scheme found in current Zcash wallets: librustzcash accounts at m/44'/133'/account'/{0,1,2}/index (2 is the ZIP 320 ephemeral scope), zcashd 4.7.0 and later at m/44'/133'/0x7FFFFFFF'/{0,1}/index for its legacy account, and older light wallets at m/44'/133'/0'/0/index. Transparent keys created by zcashd before 4.7.0, and keys imported with importprivkey, are random. They have no HD anchor and need a type T registration, or class P if they never spent.

Why m/44'/133': it is hardened, so knowing any public key or extended public key below it does not let anyone compute it. Account level extended public keys (m/44'/133'/account') are routinely exported for watch only use, and every unified full viewing key with a transparent component carries one (ZIP 316: the P2PKH FVK encodes the chain code and public key at account level), and with discrete logarithms an attacker could turn one into the account's private key. The coin type node sits one hardened step above them. It is specific to Zcash, so revealing it exposes no keys for other coin types derived from the same seed. Revealing the seed itself would expose everything, including shielded keys and other chains, so seeds are never revealed in the open tier. The private tier proves knowledge of the seed in zero knowledge instead (section 7).

### 6.4 Transparent keys never seen on chain (class P)

Revealed: the public key (for P2PKH, or P2SH-P2PKH and P2SH-P2PK with the redeem script).

Checks: Hash160 of the revealed key (or script) equals the output's hash. The key, or the redeem script, must not have appeared in any input script or output script on chain before the switch height, and validators keep an index of revealed keys and scripts to check this. P2SH multisig scripts are excluded from class P: any single cosigner knows the whole script, so revealing it would let one cosigner take the funds alone.

This is the open analogue of the zero knowledge proof of knowledge in zips#1302. Its weak point is the same: anyone who learned the public key off chain, from a watch only export, an extended public key or a PSBT, can make the same claim. The dispute window lets an HD holder override such a claim with a class S anchor, and a type T registration overrides it as class R.

### 6.5 Registered transparent outputs (class R)

See section 6.8 for the registration format. Revealed: the registration's destination and salt, and the outpoints being claimed. Checks: the registration exists before the switch, opens to (dest, salt), and its transaction spent at least one input from the address of each claimed outpoint. The address binding covers outputs received after the registration too.

### 6.6 Orchard 0x02 and Sapling notes (class S, registration required)

Revealed: the spending key, the note opening, and a Merkle path to a type N registration root.

Checks:

1. Key derivation in the open, as in 6.1. For Sapling keys made by ZIP 32, the anchor is the hardened coin type node m/32'/133' (its extended spending key, chain code included). The validator derives the account and any address level child by ZIP 32 hardened derivation, then ak and nk by fixed base multiplication, ivk = CRH^ivk(ak, nk), and pk_d = [ivk] g_d. The account node cannot be the anchor: a unified full viewing key carries the account's Sapling viewing key (ak, nk, ovk, dk), and with discrete logarithms that yields ask and nsk. Only the chain code would be missing, and an account level check would never test it. The coin type node sits one hardened step above every account, and ZIP 32 hardened derivation hashes the parent's keys and chain code into the child, so a forged parent would have to solve a fixed point through PRF^expand. For Sapling keys not made by ZIP 32, the anchor is the 32 byte Sapling spending key sk, from which ask, nsk and ovk are derived by PRF^expand. Orchard keys need no such care: an Orchard account key sk is itself a hash output, and ZIP 2005's BindKeys check covers it.
2. Recompute cm from the opening.
3. Recompute nf and check it is not in that pool's nullifier set.
4. Check that the leaf `BLAKE2b-256("ZcashRecov_RegNt", pool || cm || opening || nf || keytag || dest || salt)` is in a registration root posted before the switch, where `keytag = BLAKE2b-256("ZcashRecov_KeyTg", anchor)` for the anchor revealed in step 1. The sender of a note also knows its opening, so without the key tag a sender could register a recipient's note first. With it, a registration counts only for the key that made it.
5. Turnstile for the pool.

The registration is what restores binding. The same idea, a commitment to note internals made well before a quantum computer exists, paired with a proof of the seed, was raised for deprecated pools by Dev Ojha (forum topic 55223, post 14, 2026-04-06). Before the break nobody can compute a second opening of cm, so a registration made then fixes the true opening, nf included. A registration made after the adversary broke discrete logarithms could fix a false, larger opening for the adversary's own note. That residual inflation is bounded by the pool's turnstile, and it only exists for the 0x02 Orchard and Sapling pools, which hold 822K ZEC between them and are shrinking. Migrating to Ironwood removes it. Wallets already prompt for that migration (ZIP 318). Claims on these pools also settle under section 5.7, per pool.

The lab demonstrates the type N path for 0x02 Orchard notes. A registration made before the switch recovers the note. A changed opening and an unregistered note are both rejected. The note's sender, who also knows the opening and registers it first under his own key tag, cannot pre-empt the holder or claim it himself.

### 6.7 Sprout (under review)

Every Sprout primitive that binds value and ownership is built on SHA-256: a_pk = PRF^addr_{a_sk}(0), the note commitment, the nullifier PRF^nf_{a_sk}(rho), and the SHA-256 Merkle tree. Open recovery could therefore check a Sprout note with a_sk revealed, much as in 6.1, with no registration. ZIP 2003 disables Sprout spends at NU7 but explicitly leaves room for "another facility to retrieve these funds". The Sprout pool holds 22,263 ZEC. Its turnstile bounds any effect of the 2018 BCTV14 soundness issue. Jack Grigg proposed freezing Sprout and redeeming it through a redemption circuit or a time limited redemption window, with the remainder going to the Network Sustainability Mechanism, as a model for future pool deprecation (forum topic 49554, post 118, 2025-07-26). Open recovery would give that model a redemption path that needs no circuit. It needs review by the authors of ZIP 2003 and ZIP 2005 before it is proposed.

### 6.8 The pre switch registry

Registrations use an existing, standard transaction feature: one OP_RETURN output of at most 83 bytes, which Zebra relays today (zebrad mempool config, DEFAULT_MAX_DATACARRIER_BYTES). They need no consensus change to post. A future rule honors them.

    OP_RETURN "ZQR1" || type (1 byte) || payload (32 bytes)

1. Type T (transparent registration): the payload is `BLAKE2b-256("ZcashRecov_RegTr", dest || salt)`. The registration covers every transparent address the same transaction spends from. Because the transaction must pass script validation when mined, the registration is authenticated by the address's own keys, multisig included. That is why it works for revealed keys: it was made while forging was still impossible.
2. Type N (note opening registration): the payload is the BLAKE2b Merkle root of leaves as in 6.6. It can be posted from any transaction, including a fully shielded one with a zero value OP_RETURN output. It reveals nothing about which notes it covers.

Earliest wins within each type: per address for type T, and per (note, key tag) for type N. Only one key can claim a given note (6.6, step 1), so per (note, key tag) is effectively per note for the legitimate holder.

## 7. Private recovery

The private tier proves the same statements in zero knowledge with a post quantum proof system (hash based, with no elliptic curve wrapping):

1. Ironwood: the ZIP 2005 Recovery Statement as specified there, with nf revealed and the landing as output. It needs the rehashed commitment tree (ZIP 2005, "Repairing the note commitment Merkle tree").
2. Transparent, never seen keys: a zero knowledge proof of knowledge of an ECDSA private key whose public key encoding hashes to the output's hash (zips#1302). Class P.
3. Transparent, seed anchored: a proof of knowledge of a seed and a path such that the BIP 32 derivation ends at a key whose Hash160 matches. Class S, and it hides both the seed and the coin type node.

Every private claim publishes the same key tag as its open counterpart, `BLAKE2b-256("ZcashRecov_KeyTg", anchor)`, computed inside the proof. That keeps section 5.5 working across tiers. Once an anchor has been revealed in the open, anyone could prove knowledge of it, so a private claim under a revealed anchor must use the open claim's destination.

Private claims hide the witness, so nobody can front run them. They need no commitment and no delay. They are still subject to the dispute window against stronger classes. The proof system should be chosen together with the teams working on post quantum Zcash, and the statements above are written so that any knowledge sound hash based system can carry them. ZIP 2005 prices the Ironwood statement at 7 BLAKE2b compressions, two Sinsemilla commitments, two Pallas scalar multiplications and a Merkle path.

## 8. Landing: pay to post quantum key hash

Recovered value lands in a P2PQ output: `(value, dest)` where `dest = BLAKE2b-256("ZcashRecov_P2PQ_", pk)` and pk is an SLH-DSA-SHA2-128s public key (32 bytes). Spending a P2PQ output requires an SLH-DSA signature (7,856 bytes) over the transaction's signature digest.

1. P2PQ outputs can be created by claims, by coinbase and funding streams after the switch, and by spends of P2PQ outputs.
2. After the switch, P2PQ outputs can be spent to P2PQ outputs, or into any post quantum shielded pool once one is enabled.
3. Before the switch, P2PQ outputs are not enabled. This keeps the design from adding a new transparent payment type to today's Zcash. Whether to enable them earlier as optional cold storage is a separate decision for the community.

SLH-DSA is chosen for its conservative assumptions: hashes only. The landing is deliberately minimal. Privacy after the switch comes from a post quantum shielded pool, which this design leaves to separate work and should be ready before the switch if possible.

## 9. The switch and its triggers

### 9.1 What the switch does

From the switch height:

1. Transparent inputs authorized by ECDSA are invalid.
2. Sapling, Orchard and Ironwood spends are invalid, and so are new outputs to those pools.
3. Recovery claims, P2PQ outputs and P2PQ spends become valid.
4. Coinbase and funding stream outputs must be P2PQ (or a post quantum shielded pool).

The rules ship dormant in a regular network upgrade (stage 2 in section 13), with the switch height unset.

### 9.2 Triggers

1. **Governance.** A network upgrade, which can be very small, sets the switch height. ZIP 2005 stresses that the old protocols must be switched off before attacks become feasible, and public discussion has the same position: freeze all pools that are not quantum sound before cryptographically relevant quantum computers arrive (forum topic 55223, 2026-04-03). This is the expected path: a planned switch well ahead of any credible quantum computer.
2. **Canary.** A canary bundle contains a curve identifier and a scalar x such that `[x] G = P_canary` for that curve, where P_canary is a nothing up my sleeve point. P_canary is derived by hashing to the curve from the string "Zcash quantum canary v1" (secp256k1, Jubjub, BLS12-381 G1, Pallas, Vesta). Verifying it costs one scalar multiplication. A valid canary bundle sets the switch height to the next block. Nobody knows x for a hash to curve point, so a canary can only appear if discrete logarithms on that curve have been broken, by any means. One discrete logarithm per curve is enough to break Balance in that curve's pools, so this is the right threshold.
3. **Canary bounty.** Anyone may donate to a consensus held canary bounty pool, paid out to the canary bundle's P2PQ destination. The bounty gives someone who finds a discrete logarithm a reason to reveal it rather than use it. A bounty paid through an ordinary P2PK output would not work, because the switch disables exactly that kind of spend.

The canary is a tripwire, not a guarantee. A careful adversary would not reveal a discrete logarithm. The governance trigger remains primary.

## 10. Security analysis

| Attack | Ironwood (6.1, 6.2) | Transparent HD (6.3) | Transparent never seen (6.4) | Registered (6.5, 6.6) |
|---|---|---|---|---|
| Theft by claiming | Needs an sk or qsk preimage under BLAKE2b or BLAKE3: infeasible | Needs the hardened coin type node: infeasible (HMAC-SHA512) | Possible only if the key leaked off chain; HD holders override in the window | Needs a registration earlier than the holder's; possible only if the adversary broke discrete logarithms before the holder registered |
| Inflation | rcm hashes all fields: infeasible; turnstile | Outputs have fixed public values | Same | 0x02 and Sapling: residual, only for registrations made after the break, bounded by turnstile |
| Double recovery | nf checked against the nullifier set and claims | Outpoints marked claimed | Same | nf or outpoint marked claimed |
| Front running a reveal | Commitment precedes the reveal by 1,440 blocks; same anchor, same destination | Same | Same | The registration fixes the destination |
| Malleating a claim (fee, destination, payment) | Destination and terms fixed by the commitment, fee fixed by consensus | Same | Same | Destination fixed by the registration, fee by consensus |
| Counterfeit made before the switch, claimed first | Settlement (5.7): no race inside the first window; senior notes paid first; pro rata within a tier | not applicable (public values) | not applicable | Settlement per pool for 0x02 Orchard and Sapling |
| Reorg erases a commitment | Depth above the 600 block rollback limit | Same | Same | Registrations predate the switch |
| Censorship | Delays only. Claims stay valid; the dispute window resets only for valid competing claims | Same | Same | Same |
| Competing claim spam | Invalid claims are rejected in the mempool; a valid competing claim needs a stronger or earlier anchor | Same | Same | Same |

What the design does not protect:

1. Funds stolen before the switch. Value counterfeited before the switch can still take a pro rata share of its own tier (5.7), and a holder who claims only after the first window shares what it left. The switch must come first.
2. Non HD transparent keys that were revealed on chain and never registered. With discrete logarithms nobody can tell the holder from an adversary. Those holders must register or move funds before the switch.
3. Privacy of past transactions against an adversary that knows the receiving address.

Grover: Hash160 preimages cost about 2^80 quantum queries per target, and BLAKE2b-256 preimages about 2^128. Both are far beyond any published estimate. This design adds no new reliance on 160 bit security beyond what transparent addresses already have.

## 11. Costs

Estimates to be replaced by measurements from the prototype:

| Item | Size | Validation |
|---|---|---|
| Commitment | 32 bytes (or one 32 byte root for many) | one BLAKE2b at claim time |
| Ironwood claim, per note | about 140 bytes (g_d, v, rho, rseed, flags) plus 32 bytes of sk per claim | 3 to 7 BLAKE2b compressions, 2 Pallas scalar multiplications, 2 Sinsemilla commitments, 2 index lookups |
| Transparent HD claim | 64 byte node plus about 12 bytes of path per output | a few HMAC-SHA512 and secp256k1 multiplications per output |
| Transparent never seen claim | 33 byte key per address | one Hash160 and an index lookup |
| P2PQ spend | 7,856 byte SLH-DSA-128s signature | one SLH-DSA verification (milliseconds) |
| Canary | about 40 bytes | one scalar multiplication |

Per block caps, set from the first lab measurements (docs/RESULTS.md): an Ironwood open check costs about 2.05 ms per note and an HD transparent check about 0.11 ms per output on an Apple M3 Pro. Proposed: at most 200 claimed Ironwood notes per block (about 0.41 s of single core work, in line with ZIP 218's 432 ms worst case block verification), at most 2,000 claimed transparent outputs per block (about 0.22 s), and at most 500 KB of claim data per block.

## 12. Interaction with other work

1. **ZIP 2005.** The open tier checks exactly the derivations ZIP 2005 introduced, and the private tier is ZIP 2005's Recovery Statement. Nothing in ZIP 2005 changes.
2. **zips#1302 (ZIP 2007).** Section 6.4 is the open form of the transparent proof of knowledge scoped there. Sections 6.3 and 6.5 add HD and registered recovery. A draft text for ZIP 2007 is in zips/.
3. **ZIP 248.** Commitment, claim, canary and P2PQ bundles are new v7 bundle types. The ZIP 248 registry already lists a post quantum long term storage pool. The P2PQ landing could be that entry or sit beside it.
4. **Tachyon.** Tachyon notes will need their own recoverability argument. The claim framework takes new anchor types without changing its rules. Recovered value should be able to land directly in a post quantum shielded pool once one exists.
5. **NU7.** 25 second blocks set the block counts used here. Nothing in NU7 conflicts.
6. **ZIP 209.** Per pool turnstiles bound every claim.
7. **ZIP 318.** Migration to Ironwood remains the first recommendation for every holder. This design is the safety net for those who do not migrate.
8. **ZIP 312 (FROST).** FROST keys use the qsk branch (6.2).
9. **Shielded assets.** ZIP 2005 already covers OrchardZSA notes. Claims would add an asset field if shielded assets are deployed.

## 13. Deployment in stages

1. **Stage 0, no consensus change.** Publish the registry format (section 6.8) as a standards ZIP so wallets and custodians can register now. Wallets keep migrating funds to Ironwood. Publish a daily measure of exposed transparent value.
2. **Stage 1, the next network upgrade.** Add the commitment, claim, canary and P2PQ bundle types, and the switch rules, all dormant except commitments (valid at once) and canaries (live as a tripwire).
3. **Stage 2.** Add the private tier once a post quantum proof system is chosen, also dormant.
4. **Stage 3, the switch.** Thrown by a small network upgrade or by a canary.
5. **Stage 4, after the switch.** Claims, dispute windows, and movement of recovered value into a post quantum shielded pool.

## 14. Open questions

Settled by measurement, implementation or tests (details in RESULTS.md):

1. Parameters: a commitment depth of 1,440 blocks; a dispute window of 103,680 blocks; per block caps of 200 Ironwood notes, 2,000 transparent outputs and 500 KB; a claim fee of 5,000 zatoshis per coin plus 1 per byte; a stamp target of 2^232, 2^24 BLAKE2b hashes or 5 to 7.5 seconds on one laptop core at the measured rates.
2. Class P is enabled. A leaked key gives only a weak claim, which an HD anchor overrides within the window.
3. Type N registrations are kept as an option. They are implemented and tested for 0x02 Orchard, including a sender who registers the note first.
4. Canary points: secp256k1 by RFC 9380 SSWU, and Pallas and Vesta by the existing hash to curve.
5. The revealed script set: only outputs unspent at the switch are claimable, so validators need a revealed bit only for addresses holding such outputs. That was about 856,000 addresses on 2026-10-24, about 17 MB as 20-byte hashes, computed once at the switch.
6. The rehashed Ironwood tree uses (rho, cmx) leaves, as ZIP 2005 suggests.
7. Counterfeit value made before the switch: settlement (section 5.7).

For review by protocol cryptographers:

1. Whether ZIP 2005's security arguments carry over unchanged when the witness is revealed in the open (sections 6.1 and 6.2).
2. Whether type N registrations restore binding for 0x02 Orchard and Sapling notes made before any break (section 6.6), and the Sapling coin type anchor.
3. The Sprout question in 6.7.
4. The HD theft argument in the ZIP draft's security analysis.
5. The private tier statements (section 7), and whether open recovery should be allowed for Ironwood or kept as a fallback.
6. The shape of the settlement rule (section 5.7), and whether any observable could separate counterfeit from honest notes.
7. Canary suites for Jubjub and BLS12-381.

For the community:

1. Settlement parameters: the first claim window (proposed 180 days) and `senior_age` (proposed one year). A holder who claims only after the first window shares only what it left, so the window should be long, and wallets should claim automatically when the switch is thrown.
2. A finite claim period. An early draft of ZIP 2005 (Hopwood and Grigg, April 2025) planned a single dark consensus flag for the switch, a three year recovery window for Orchard after it, and the remaining value sent to the Network Sustainability Mechanism. A claim period of that kind would bound how long validators keep recovery state, and would return lost coins to issuance. Unclaimed value should go only to the Network Sustainability Mechanism. Nobody should be able to read the design as the network, or any party, benefiting from coins that holders failed to claim.
3. Lockbox and funding stream keys.
4. Funding of the canary bounty.
5. Whether P2PQ outputs should be enabled before the switch as optional cold storage.
6. The ZIP 248 encodings of the new bundles.

## References

1. ZIP 2005, Ironwood Quantum Recoverability. https://zips.z.cash/zip-2005
2. zips#1302, Quantum recoverability of a subset of the transparent protocol. https://github.com/zcash/zips/issues/1302
3. ZIP 209, Prohibit Negative Shielded Chain Value Pool Balances. https://zips.z.cash/zip-0209
4. ZIP 218, 25-second Block Target Spacing. https://zips.z.cash/zip-0218
5. ZIP 229, Version 6 Transaction Format. https://zips.z.cash/zip-0229
6. ZIP 248, Extensible Transaction Format. https://zips.z.cash/zip-0248
7. ZIP 2003, Disallow version 4 transactions. https://zips.z.cash/zip-2003
8. ZIP 317, Proportional Transfer Fee Mechanism. https://zips.z.cash/zip-0317
9. ZIP 318, Orchard to Ironwood Migration. https://zips.z.cash/zip-0318
10. ZIP 312, FROST for Spend Authorization Multisignatures. https://zips.z.cash/zip-0312
11. FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA). https://csrc.nist.gov/pubs/fips/205/final
12. BIP 32, Hierarchical Deterministic Wallets; BIP 44, Multi-Account Hierarchy. https://github.com/bitcoin/bips
13. Zcash Protocol Specification. https://zips.z.cash/protocol/protocol.pdf
14. ZIP 316, Unified Addresses and Unified Viewing Keys. https://zips.z.cash/zip-0316
15. J. Bonneau and A. Miller, Fawkescoin: a cryptocurrency without public-key cryptography, Security Protocols Workshop 2014. https://jbonneau.com/doc/BM14-SPW-fawkescoin.pdf
16. J. Stewart, I. Ilie, A. Zamyatin et al., Committing to quantum resistance, Royal Society Open Science 5(6):180410, 2018. https://eprint.iacr.org/2018/213
17. Zcash Community Forum, Sapling withdraw-only discussion kickoff, topic 55223. https://forum.zcashcommunity.com/t/55223
