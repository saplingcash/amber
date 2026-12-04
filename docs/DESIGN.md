# Amber: every ZEC recoverable after a quantum break

The design: how to recover every kind of ZEC after a discrete logarithm break.

Status: draft for review. Written by igor, Sapling Technologies LLC, 2026-10-24.

## 1. Summary

ZIP 2005 (status Proposed), whose recoverable note format shipped with the Ironwood pool in NU6.3 (activation height 3,428,143, 2026-07-28), makes Ironwood notes recoverable in principle: their note commitments and keys are bound by hashes, so a future Recovery Protocol can let holders reclaim them after the elliptic curve protocols are switched off. Four things are still missing:

1. The Recovery Protocol itself, and the switch that turns the old protocols off.
2. Any recovery path for transparent funds (11.97M ZEC, 70% of supply at height 3,528,355 on 2026-10-23, from a full node's getblockchaininfo value pools).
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
6. **A landing.** Recovered value lands on a Bonsai public key whenever a Bonsai output type exists, else in a pay to post quantum key hash output (SLH-DSA, FIPS 205). Later it can move into a post quantum shielded pool once one exists.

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
2. SLH-DSA (FIPS 205), and Bonsai where claims land on it (section 8.1), are secure signature schemes against quantum adversaries.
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

| Fund type | Pool balance (height 3,528,355, 2026-10-23) | Anchor | Class | Holder action before the switch |
|---|---|---|---|---|
| Ironwood notes, keys from sk (all wallets today) | 4.12M ZEC | spending key sk (ZIP 2005 BindKeys) | S | none |
| Ironwood notes, FROST or hardware keys (use_qsk) | included above | quantum spending key qsk (ZIP 2005 SoK^qsk) | S | none |
| Transparent P2PKH from an HD wallet (BIP 44, coin type 133) | part of 11.97M | the hardened node m/44'/133' (private key and chain code) | S | none |
| Transparent P2PKH or P2SH-P2PK, key or script never on chain | part of 11.97M | the public key or redeem script | P | none; registering or moving to Ironwood is safer |
| Transparent, key or script already revealed on chain | at least 5.70M (the top 500 transparent addresses by balance on 2026-10-24, from Blockchair: those that have already spent, so their key or script is on chain) | a type T registration | R | register, or move to Ironwood |
| Transparent P2SH multisig | part of 11.97M | a type T registration (authenticated by the multisig itself) | R | register, or move to FROST in Ironwood |
| Orchard notes, plaintext lead byte 0x02 (spend only since NU6.3) | 347K ZEC | sk plus a type N opening registration | S, needs R | register, or (better) migrate to Ironwood |
| Sapling notes | 474K ZEC | the ZIP 32 coin type node m/32'/133' (or a raw Sapling sk) plus a type N opening registration | S, needs R | register, or (better) migrate to Ironwood |
| Sprout notes (unspendable from NU7, ZIP 2003) | 22K ZEC | Sprout a_sk (all Sprout primitives are SHA-256 based) | S | none (see section 6.7; under review) |
| Lockbox and funding streams | 72K ZEC | governance key rotation to post quantum keys | | out of scope |

Why the Orchard 0x02 and Sapling rows need a registration: their note commitments are not binding against a discrete logarithm adversary. For 0x02 notes, rcm depends only on rseed and rho; for Sapling, the commitment is a windowed Pedersen commitment. So after the break a holder could open their own commitment to a larger value. A registration made before the break fixes the one opening anyone could compute at that time, with a hash. Ironwood 0x03 notes fix this inside the commitment itself (ZIP 2005: rcm hashes every note field), so they need nothing.

## 5. Claims: commit, delay, reveal

Commit, delay, reveal for moving funds from broken signatures to post quantum ones was proposed by Stewart, Ilie, Zamyatin and others (2018), and committing many hash commitments under one root by Bonneau and Miller (Fawkescoin, 2014). This section applies the pattern to Zcash's anchors.

### 5.1 Commitments

A recovery commitment is 32 bytes:

    C = BLAKE2b-256(personalization = "ZcashRecov_Commt", anchor_type || len(anchor_material) || anchor_material || dest || salt || terms)

where:

1. `anchor_type` is one byte (0x01 Ironwood sk, 0x02 transparent HD node, 0x03 transparent preimage), `len` is the length of the material as a 4 byte little endian integer, and `anchor_material` is the anchor's encoding (section 6), for example the 32 byte sk. The length keeps preimages of different lengths from colliding.
2. `dest` is the 32 byte destination: the hash of an SLH-DSA public key for a pay to post quantum output (section 8).
3. `salt` is 32 random bytes.
4. `terms` is 40 bytes: an optional payment out of the claimed value (a landing destination, section 8, and an amount, for example for an aggregator), all zero if none. Fixing it in the commitment means nobody who sees the revealed anchor can change it.

Commitments are hiding (by the salt) and binding (by BLAKE2b). They reveal nothing about which funds they cover. A commitment bundle carries 1 to 8 items: commitments, or BLAKE2b Merkle roots of up to 2^16 commitments each (an aggregator's bundle). A commitment under a root is opened with its Merkle path, and its position adds the leaf index.

Commitments may be posted before or after the switch. A commitment posted before the switch is just as valid, and it removes the wait after the switch.

### 5.2 Delay

A claim may reveal an anchor only if its commitment is at least `RecoveryCommitDepth` blocks deep. Proposed: 1,440 blocks (10 hours at 25 second spacing). That is above the 600 block rollback depth ZIP 218 asks nodes to support, so a reorg cannot erase a commitment that a reveal depends on.

### 5.3 Reveal

A claim bundle reveals:

1. the anchor type and anchor material,
2. the destination and salt,
3. a reference to the commitment's position (height, transaction index, item index, leaf index), with its Merkle path if it sits under a root,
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
2. the class is the same and its commitment is earlier (positions compared by height, then transaction, item and leaf index).

A superseded claim's pending outputs are voided and the new claim's outputs start their own window. After the window, the outputs are final.

Why a window: class P anchors (public keys that might have leaked off chain) and class R anchors (registrations an early adversary might have forged) are weaker than the holder's secrets. The window gives a holder with a class S anchor time to override a weaker claim. Claims by class S anchors are only superseded by an earlier class S commitment to the same anchor, which only the holder can make.

### 5.5 One anchor, one destination

Resolution under 5.4 is per coin (per outpoint or note), because one coin can be reachable from several anchors. An HD transparent output, for example, can be claimed by its coin type node or, if its key never appeared on chain, by its public key. A reveal also exposes the keys derived below the revealed anchor. So wallets should claim every coin under an anchor in one claim, and validators apply the following rule.

Once an anchor's earliest valid commitment is used in a claim, every later claim using the same anchor must use the same destination, wherever its commitment sits. This matters because a reveal makes the anchor public. For example, revealing sk lets anyone see all of that account's notes. Funds under the anchor that the first claim did not list can still be claimed later, but only to the original destination.

### 5.6 Fees and spam

1. Commitment bundles pay ordinary fees when the poster has spendable funds. Anyone holding post quantum funds may act as an aggregator, posting one Merkle root for many holders' commitments and paying its fee. The holder's commitment then fixes the aggregator's payment in its terms, at a rate agreed off chain, and the claim pays it out of the claimed value. Aggregators are untrusted: they never see an anchor, and a holder can use several. This follows the pattern of committing many hash commitments under one root (Bonneau and Miller, Fawkescoin, 2014). After the switch, a holder whose funds are all frozen may post a fee free commitment bundle of at most 8 commitments, with a proof of work stamp: a nonce such that `BLAKE2b-256("ZcashRecov_Stamp", bundle || nonce)` falls below a target, with the target set so that a stamp costs a few seconds on a laptop (proposed 2^232: 5 to 7.5 seconds on one current laptop core). Each block carries at most 2,000 items in fee free bundles. Stamps can be computed in advance, so one fast machine could fill that cap for a while; binding the stamp to a recent block hash would stop stockpiling, and aggregators, who pay fees, stay the main path for holders without funds.
2. Claims pay a fee fixed by consensus, per coin and per byte (proposed: 5,000 zatoshis per coin, the marginal fee of ZIP 317, plus 1 zatoshi per byte), out of the claimed value. If a claim is superseded, the fee it paid has already gone to its miner and cannot be voided, so later claims on the same coin receive the coin's value minus fees already paid on it. A weak claim therefore costs the coin one claim fee. That is the whole of what griefing with valid weak claims can cost a holder.
3. Per block caps on claim bundles bound validation work, like ZIP 218's action limits (section 11).

### 5.7 Settlement of shielded claims

A shielded pool can hold counterfeit value made before the switch: an adversary that broke discrete logarithms while the old protocols were still enabled can forge proofs and create notes that no value backs. Such notes have valid openings, and no check can tell them from honest notes. ZIP 2005 puts it plainly: "if a balance violation occurred in any pool before its protocol was switched off, it would not necessarily be detected." Formal verification and replay find implementation and specification bugs, but not a broken assumption. Only two things about a note are observable after the fact: its age (its position in the note commitment tree) and the pool's total (the turnstile balance).

If claims were paid in arrival order, a counterfeiter could claim first and leave honest holders who claim later with nothing. The rule here removes that race and shrinks the loss as far as the observable data allows:

1. **A first claim window.** Shielded claims made during the first `claim_window` blocks after the switch (proposed: 622,080 blocks, 180 days at 25 seconds a block) are not paid on arrival. They all settle together at the end of the window. Claiming early gains nothing.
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

Revealed: sk, and for each note its 84 byte opening `(d, is_internal, v, rho, rseed)`: the 11 byte diversifier, a scope flag, the value and the two 32 byte note fields. The validator computes g_d = DiversifyHash(d).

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

Checks: `qk = H^qk(qsk)` (BLAKE3, ZIP 2005); `rivk_ext = H^rivk_ext_qk(ak, nk)`; then steps 2 to 7 of 6.1. This keeps the ZIP 2005 property that a hardware wallet never exposes ask: the device keeps ask, and qsk can be stored apart from it (ZIP 2005, "Key storage options"). For FROST keys it inherits the limitation stated on zips#1135: any single participant who holds qsk can recover the funds, because no post quantum multisignature exists yet to stop it. As ZIP 2005 requires of its Recovery Protocol, a qsk claim also carries a RedDSA spend authorization signature under ak over the claim's commitment C (in the role of ZIP 2005's SigHash). While discrete logarithms are hard, for example after a governance switch thrown well ahead of any break, that signature keeps FROST's t of n threshold, and FROST participants sign without reconstructing ask. After a break it adds nothing, and the limitation above applies. An sk claim needs no such signature in the open tier, since sk itself is revealed. The lab models sk keys only.

### 6.3 Transparent HD wallets (class S)

Revealed: the extended private key at the hardened node m/44'/133' (32 byte key and 32 byte chain code) and, for each output, its path suffix (account', change, index).

Checks: derive the child keys by BIP 32 private derivation from the revealed node, compute the compressed public key (every BIP 44 wallet in current use; HD anchors accept only compressed keys, and an output with an uncompressed key is claimed with a PREIMAGE anchor or a registration), and check that Hash160 of it equals the output's public key hash. The claimed outputs must be unspent P2PKH outputs.

This covers every HD scheme found in current Zcash wallets: librustzcash accounts at m/44'/133'/account'/{0,1,2}/index (2 is the ZIP 320 ephemeral scope), zcashd 4.7.0 and later at m/44'/133'/0x7FFFFFFF'/{0,1}/index for its legacy account, and older light wallets at m/44'/133'/0'/0/index. Transparent keys created by zcashd before 4.7.0, and keys imported with importprivkey, are random. They have no HD anchor and need a type T registration, or class P if they never spent.

Why m/44'/133': it is hardened, so knowing any public key or extended public key below it does not let anyone compute it. Account level extended public keys (m/44'/133'/account') are routinely exported for watch only use, and every unified full viewing key with a transparent component carries one (ZIP 316: the P2PKH FVK encodes the chain code and public key at account level), and with discrete logarithms an attacker could turn one into the account's private key. The coin type node sits one hardened step above them. It is specific to Zcash, so revealing it exposes no keys for other coin types derived from the same seed. Revealing the seed itself would expose everything, including shielded keys and other chains, so seeds are never revealed in the open tier. The private tier proves knowledge of the seed in zero knowledge instead (section 7).

### 6.4 Transparent keys never seen on chain (class P)

Revealed: the public key (for P2PKH), or the redeem script (for P2SH-P2PK).

Checks: Hash160 of the revealed key (or script) equals the output's hash. The key, or the redeem script and the key inside it, must not have appeared in any input script or output script on chain before the switch height, in either SEC1 encoding (each gives the other), and validators keep an index of revealed keys and scripts to check this. P2SH-wrapped P2PKH scripts are excluded from class P because they are the same bytes as a P2PKH output script, which anyone who has seen the key hash can rebuild. P2SH multisig scripts are excluded too: any single cosigner knows the whole script, so revealing it would let one cosigner take the funds alone.

This is the open analogue of the zero knowledge proof of knowledge in zips#1302. Its weak point is the same: anyone who learned the public key off chain, from a watch only export, an extended public key or a PSBT, can make the same claim. The dispute window lets an HD holder override such a claim with a class S anchor, and a type T registration overrides it as class R.

### 6.5 Registered transparent outputs (class R)

See section 6.8 for the registration format. Revealed: the registration's destination and salt, and the outpoints being claimed. Checks: the registration exists before the switch, opens to (dest, salt), and its transaction spent at least one input from the address of each claimed outpoint. The address binding covers outputs received after the registration too.

### 6.6 Orchard 0x02 and Sapling notes (class S, registration required)

Revealed: the spending key, the note opening, and a Merkle path to a type N registration root.

Checks:

1. Key derivation in the open, as in 6.1. For Sapling keys made by ZIP 32, the anchor is the hardened coin type node m/32'/133' (its extended spending key, chain code included). The validator derives the account and any address level child by ZIP 32 hardened derivation, then ak and nk by fixed base multiplication, ivk = CRH^ivk(ak, nk), and pk_d = [ivk] g_d. The account node cannot be the anchor: a unified full viewing key carries the account's Sapling viewing key (ak, nk, ovk, dk), and with discrete logarithms that yields ask and nsk. Only the chain code would be missing, and an account level check would never test it. The coin type node sits one hardened step above every account, and ZIP 32 hardened derivation hashes the parent's keys and chain code into the child, so a forged parent would have to solve a fixed point through PRF^expand. For Sapling keys not made by ZIP 32, the anchor is the 32 byte Sapling spending key sk, from which ask, nsk and ovk are derived by PRF^expand. Orchard keys need no such care: an Orchard account key sk is itself a hash output, and ZIP 2005's BindKeys check covers it.
2. Recompute cm from the opening.
3. Recompute nf and check it is not in that pool's nullifier set.
4. Check that the leaf `BLAKE2b-256("ZcashRecov_RegNt", pool || cm || len || opening || nf || keytag || dest || salt)`, with `len` the opening's length as a 4 byte little endian integer, is in a registration root posted before the switch, where `keytag = BLAKE2b-256("ZcashRecov_KeyTg", anchor)` for the anchor revealed in step 1. The sender of a note also knows its opening, so without the key tag a sender could register a recipient's note first. With it, a registration counts only for the key that made it.
5. Turnstile for the pool.

The registration is what restores binding. The same idea, a commitment to note internals made well before a quantum computer exists, paired with a proof of the seed, was raised for deprecated pools by Dev Ojha (forum topic 55223, post 14, 2026-04-06). Before the break nobody can compute a second opening of cm, so a registration made then fixes the true opening, nf included. A registration made after the adversary broke discrete logarithms could fix a false, larger opening for the adversary's own note. That residual inflation is bounded by the pool's turnstile, and it only exists for the 0x02 Orchard and Sapling pools, which hold 822K ZEC between them and are shrinking. Migrating to Ironwood removes it. Wallets already prompt for that migration (ZIP 318). Claims on these pools also settle under section 5.7, per pool.

The lab demonstrates the type N path for 0x02 Orchard notes. A registration made before the switch recovers the note. A changed opening and an unregistered note are both rejected. The note's sender, who also knows the opening and registers it first under his own key tag, cannot pre-empt the holder or claim it himself.

### 6.7 Sprout (under review)

Every Sprout primitive that binds value and ownership is built on SHA-256: a_pk = PRF^addr_{a_sk}(0), the note commitment, the nullifier PRF^nf_{a_sk}(rho), and the SHA-256 Merkle tree. Open recovery could therefore check a Sprout note with a_sk revealed, much as in 6.1, with no registration. ZIP 2003 disables Sprout spends at NU7 but explicitly leaves room for "another facility to retrieve these funds". The Sprout pool holds 22,263 ZEC. Its turnstile bounds any effect of the BCTV14 counterfeiting bug that ZIP 224 describes (CVE-2019-7167, fixed in Sapling). Jack Grigg proposed freezing Sprout and redeeming it through a redemption circuit, or by conversion to a ZSA with a time limited redemption window, with the remainder going to the Network Sustainability Mechanism, as a model for future pool deprecation (forum topic 49554, post 118, 2025-07-26). Open recovery would give that model a redemption path that needs no circuit. It needs review by the authors of ZIP 2003 and ZIP 2005 before it is proposed.

### 6.8 The pre switch registry

Registrations use an existing, standard transaction feature: one OP_RETURN output of at most 83 bytes, which Zebra relays today (zebrad mempool option max_datacarrier_bytes, default DEFAULT_MAX_DATACARRIER_BYTES = 83, matching zcashd's -datacarriersize). They need no consensus change to post. A future rule honors them.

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

Rules for private claims under one key:

1. **One destination per key.** Every claim under a key tag, open or private, goes to the destination and terms fixed by the earliest commitment or private claim under that tag. A claim to another destination is rejected. If an earlier one is mined after a later one (a private claim placed before the open claim whose commitment precedes it), the later claim's pending notes are voided, provided the earlier claim lands before the later one settles. Shielded claims settle only at the end of the first window or of a 30 day epoch, so taking a holder's other notes would need miners to censor the holder's open claim until then.
2. **One claim per key by default.** A wallet claims all of a key's notes in one private claim, so there is nothing to link across claims. The set of notes is fixed at the switch, because Ironwood outputs are off from then on, so a full scan to the switch height finds every note. A note that was still unconfirmed at the switch never existed: the spend that would have made it is invalid after the switch, so its value stays with the sender's note.
3. **Late found notes.** A note found later, for example by a slower scan, is claimed in a further claim under the same key. It must use the same destination, and it reveals only that the note belongs to the holder who already claimed. In the first claim window it settles with the others; after it, in the epoch it lands in, from what is left (section 5.7).
4. **No double claims.** Nullifiers already stop a note from being claimed twice, in either tier. The key tag is not needed for that. It is needed for rule 1.

Test cases for these rules (lab, crates/recovery-lab/tests/attacks.rs):

1. `a_late_found_note_joins_its_keys_private_claim_at_the_same_destination`: a second private claim under the same key to the same destination is accepted and both settle together; to another destination it is rejected; a note already claimed is rejected.
2. `a_private_claim_cannot_race_an_open_reveal_for_a_note_it_left_out`: after an open reveal of sk covering one note, a private claim for the other note to another destination is voided if mined first and rejected if mined after; the holder then claims it.

The prototype in crates/recovery-private carries all three statements on RISC Zero 3.0.6 succinct receipts, and docs/RESULTS.md has the measurements. Three findings shape the design:

1. **Size.** A succinct receipt is about 224 KB whatever the statement, and verifies in about 10 ms. At that size only two private claims would fit under the 500 KB per block cap on claim data. Private claims are therefore aggregated: one receipt proves many claims at once, and the cost per claim falls toward the size of its journal (measured: about 1,380 bytes per claim). The aggregate guest verifies each claim's receipt inside the zkVM, and the prover resolves those verifications by hash based recursion (RISC Zero's lift, join and resolve) into one succinct receipt. The aggregate MUST stay post quantum: wrapping receipts in Groth16 or any other pairing based SNARK would shrink them to a few hundred bytes, but a discrete logarithm adversary could forge such proofs, which would defeat a recovery protocol built for after the break. Anyone can aggregate, since aggregation needs only the claims' receipts, not their witnesses. Measured: 2, 8 and 32 claims in receipts of 229 KB, 246 KB and 312 KB, each verifying in about 10 ms, so 32 claims fit under the per block cap where two unaggregated ones would not (RESULTS, aggregation).
2. **Proving cost.** The transparent statements take about 3.7M and 11.5M cycles. The Ironwood statement takes about 118M cycles: 7 h 43 min to prove on 4 CPU cores, with every statement verifying in about 10 ms. Almost all of it is Pallas arithmetic (the scalar multiplications and Sinsemilla) done in software, because the zkVM has no Pallas accelerator. A holder proves once per claim, so the cost is borne off chain.
3. **Statement fit.** Each journal matched the open check on the same data, so the private tier enforces the same rules as the open tier, plus one public bit (senior or not) for settlement.

## 8. Landing: Bonsai, or P2PQ as the fallback

Recovered value lands on a post quantum transparent output. The claim's `dest`, fixed by its commitment or its registration, is 32 bytes: the hash of what the value lands on. The claim rules in section 5 never depend on which output that is.

### 8.1 Bonsai, whenever a Bonsai output type exists

Bonsai (ZPQ-SHA2-160) is an opt in hash based signature for transparent outputs, checked by new opcodes in the v7 transparent bundle: a 40 byte public key and a 7,812 byte signature (reference 21). When the consensus rules enable a Bonsai output type, a claim lands on a Bonsai public key:

```
descriptor = 0x02 || len(key_label) || key_label || SHA-512(P) || S || PK.root
dest       = BLAKE2b-256("ZcashRecov_PQLnd", descriptor)
```

| Bytes | Field | Value for ZPQ-SHA2-160 today |
|---|---|---|
| 1 | kind | 0x02, Bonsai. Other values are reserved for later landings |
| 1 | len(key_label) | 19 |
| 19 | key_label | ASCII `ZPQ-SHA2-160/key/v4`, Bonsai specification section 4 |
| 64 | SHA-512(P) | the hash of Bonsai's 167 byte parameter block P, `3051b200…cedaf1f10` as Bonsai's specification publishes it |
| 40 | S \|\| PK.root | the Bonsai public key exactly as its specification defines it: the public seed S, then the hypertree root PK.root |

The descriptor is 125 bytes for this profile. The reveal carries it. Validators check that it hashes to `dest`, that its key label and parameter hash are those of a Bonsai profile the consensus rules enable, and then create a Bonsai output paying `S || PK.root`, encoded as Bonsai's output type defines.

**Versioned, never reinterpreted.** Bonsai changes SHA-512(P) whenever any parameter or label in P changes, and changes the key label whenever the construction changes in a way P does not describe. Either change gives a different descriptor and a different `dest`. A destination made for one Bonsai profile is refused under another; it is never read as a key it was not made for. A holder with an anchor of class S whose commitment names a profile the network does not enable commits again to one it does.

**Rules for the landing key.** It is a fresh Bonsai key. Its public seed S is chosen at random for this key alone, as Bonsai's specification requires, and its mode (regular or custody) is kept with the seed. A landing key signs a few times, well inside Bonsai's modeled signing budget.

Payment terms (section 5.1, item 4) name their `pay_dest` the same way.

### 8.2 P2PQ, the fallback

If no Bonsai output type is enabled at the switch, recovered value lands in a P2PQ output: `(value, dest)` where `dest = BLAKE2b-256("ZcashRecov_P2PQ_", pk)` and pk is an SLH-DSA-SHA2-128s public key (32 bytes). Spending a P2PQ output requires an SLH-DSA signature (7,856 bytes) over the transaction's signature digest.

1. P2PQ outputs are enabled from the switch only if no Bonsai output type is enabled then, or for a claim whose destination was fixed by a registration made before a Bonsai output type was enabled. A registration fixes its destination for years, and FIPS 205 is a fixed standard, so a registration made before Bonsai ships should name a P2PQ key.
2. When enabled, P2PQ outputs can be created by claims, by canaries (the bounty), by coinbase and funding streams after the switch, and by spends of P2PQ outputs, and can be spent to P2PQ outputs, to Bonsai outputs, or into any post quantum shielded pool once one is enabled.
3. Before the switch, P2PQ outputs are not enabled. This keeps the design from adding a new transparent payment type to today's Zcash. Whether to enable them earlier as optional cold storage is a separate decision for the community.

SLH-DSA is chosen for the fallback for its conservative assumptions: hashes only. P2PQ stays specified so the design stands alone if Bonsai does not ship. Privacy after the switch comes from a post quantum shielded pool, which this design leaves to separate work and should be ready before the switch if possible.

## 9. The switch and its triggers

### 9.1 What the switch does

From the switch height:

1. Transparent inputs authorized by ECDSA are invalid. Inputs authorized only by a post quantum signature (P2PQ, or an opt in output type such as Bonsai) stay valid. A script that needs both an ECDSA and a post quantum signature can no longer be spent; one that accepts either is spent through its post quantum branch.
2. Sapling, Orchard and Ironwood spends are invalid, and so are new outputs to those pools.
3. Recovery claims become valid, and so do P2PQ outputs and spends where section 8.2 enables them.
4. Coinbase and funding stream outputs must be post quantum outputs: P2PQ or another post quantum transparent output the network has enabled, or a post quantum shielded pool.

The rules ship dormant in a regular network upgrade (stage 2 in section 13), with the switch height unset.

### 9.2 Triggers

1. **Governance.** A network upgrade, which can be very small, sets the switch height. ZIP 2005 stresses that the old protocols must be switched off before attacks become feasible, and Dev Ojha's forum position is the same: freeze all pools that are not quantum sound before cryptographically relevant quantum computers arrive (forum topic 55223, post 1, 2026-04-03). This is the expected path: a planned switch well ahead of any credible quantum computer.
2. **Canary.** A canary bundle contains a curve identifier and a scalar x such that `[x] G = P_canary` for that curve, where P_canary is a nothing up my sleeve point. P_canary is derived by hashing to the curve from the string "Zcash quantum canary v1" (secp256k1, Jubjub, BLS12-381 G1, Pallas, Vesta). Verifying it costs one scalar multiplication. A valid canary bundle sets the switch height to the next block. Nobody knows x for a hash to curve point, so a canary can only appear if discrete logarithms on that curve have been broken, by any means. One discrete logarithm per curve is enough to break Balance in that curve's pools, so this is the right threshold.
3. **Canary bounty.** Anyone may donate to a consensus held canary bounty pool, paid out to the canary bundle's landing destination (section 8). The bounty gives someone who finds a discrete logarithm a reason to reveal it rather than use it. A bounty paid through an ordinary P2PK output would not work, because the switch disables exactly that kind of spend.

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

### 10.1 What is and is not proven

No proof covers the whole design. This section says which statements are claimed, which rest on a model or a measurement, and which are open.

**Claimed.** Under the assumptions in 3.2 (hash functions behave as random oracles, the switch comes before the adversary has done damage it cannot undo) and the 600 block rollback limit:

1. An adversary with every discrete logarithm cannot claim a coin whose holder has an anchor of class S under 6.1 to 6.3, because every anchor is a hash or key derivation preimage that a discrete logarithm does not give.
2. Nobody can redirect a claim after its reveal, because the destination and terms are fixed by a commitment made at least 1,440 blocks earlier.
3. Transparent claims never pay out more than the transparent outputs unspent at the switch, and shielded claims never more than each pool holds.
4. A landing destination binds one Bonsai profile and one key: a different key, parameter block or key label gives a different `dest` (section 8.1).

Nothing more is claimed. In particular, counterfeit value made before the switch is bounded by settlement, not excluded (5.7).

**Modeled or measured, not proven.**

1. The 15 attack kinds in the lab, run by an adversary that is handed every discrete logarithm, and the 40 tests (RESULTS.md). They show the rules behave as written against the attacks we thought of. They are not a proof that no other attack exists.
2. The parameters: the 1,440 block delay, the 103,680 block dispute window, the per block caps and the stamp target come from measured rates and chain data, not from a security bound.
3. The landing key's signing budget is Bonsai's own model (reference 21, security notes). Bonsai states that no proof covers its whole scheme.

**Not proven.**

| Component | Assumption | Closest published argument | Gap |
|---|---|---|---|
| Open Ironwood claims (6.1, 6.2) | The key derivations and note commitment are one way and binding | ZIP 2005's security arguments, written for a witness that stays hidden inside a proof | Whether they carry over when the witness is revealed in the open (section 14, point 1) |
| HD claims (6.3) | HMAC-SHA512 is a PRF; hardened BIP 32 derivation hides the parent node | BIP 32's own design argument | The theft argument in the ZIP draft's security analysis has had no outside review (point 4) |
| Registrations (6.5, 6.6) | A registration made before the break is earlier than any forged one | None | Whether type N registrations restore binding for 0x02 Orchard and Sapling notes (point 2) |
| Settlement (5.7) | Counterfeit cannot be told apart from honest value | None | Whether any observable separates them, and whether the rule is the right shape (point 6) |
| Private tier (7) | The RISC Zero STARK is sound and the guest programs check the statements as written | RISC Zero's published proof system documentation | No review of the guests or of the statements (points 5, 8, 10) |
| Canary (9.2) | Nobody knows the discrete logarithm of a hash to curve point | Standard nothing up my sleeve reasoning; RFC 9380 for secp256k1 | Suites for Jubjub and BLS12-381 are not chosen (point 7); a careful adversary need not reveal a break |
| Landing (8) | BLAKE2b-256 resists second preimages; Bonsai or SLH-DSA is unforgeable | FIPS 205 for SLH-DSA; Bonsai's security notes for ZPQ-SHA2-160 | Bonsai claims no proof for its whole scheme, and Amber adds none |

## 11. Costs

Sizes from the code, and timings measured in the lab on an Apple M3 Pro (docs/RESULTS.md):

| Item | Size | Validation |
|---|---|---|
| Commitment | 32 bytes (or one 32 byte root for up to 2^16) | one BLAKE2b at claim time, plus a Merkle path under a root |
| Ironwood claim, per note | 84 byte opening, plus 32 bytes of sk per claim | 1.99 to 4.01 ms: key derivation, note commitment and nullifier |
| Transparent HD claim | 64 byte node, plus 48 bytes per output (outpoint and path) | 0.10 to 0.11 ms per output |
| Transparent never seen claim | 33 or 65 byte key, or a 35 byte redeem script, plus a 36 byte outpoint per output | one Hash160 and a lookup in the revealed set |
| P2PQ spend | 32 byte key and 7,856 byte SLH-DSA-SHA2-128s signature | 0.61 to 0.78 ms |
| Canary | a curve id, a 32 byte scalar and a 32 byte bounty destination | one scalar multiplication |
| Stamp | 32 bytes | one BLAKE2b; finding one takes 2^24 hashes on average, 5 to 7.5 s on one laptop core |

Per block caps, from these measurements: at most 200 claimed shielded notes per block (about 0.40 s of single core work on a quiet machine; ZIP 218, status Proposed, gives 432 ms of wall clock time on four threads for its worst case block of 330 Orchard actions), at most 2,000 claimed transparent outputs per block (about 0.22 s), at most 500 KB of claim data per block, and at most 2,000 commitments in stamped bundles per block. The lab enforces all four. Open checks parallelize per note.

## 12. Interaction with other work

1. **ZIP 2005.** The open tier checks exactly the derivations ZIP 2005 introduced, and the private tier is ZIP 2005's Recovery Statement. Nothing in ZIP 2005 changes.
2. **zips#1302 (ZIP 2007).** Section 6.4 is the open form of the transparent proof of knowledge scoped there. Sections 6.3 and 6.5 add HD and registered recovery. A draft text for ZIP 2007 is in zips/.
3. **ZIP 248.** Commitment, claim, canary and P2PQ bundles are new v7 bundle types. ZIP 248 (Draft) names a post quantum long term storage pool among its potential future bundle types, with no type assigned. The P2PQ landing could become that entry or sit beside it.
4. **Tachyon.** Tachyon notes will need their own recoverability argument. The claim framework takes new anchor types without changing its rules. Recovered value should be able to land directly in a post quantum shielded pool once one exists.
5. **NU7.** 25 second blocks set the block counts used here. Nothing in NU7 conflicts.
6. **ZIP 209.** Per pool turnstiles bound every claim.
7. **ZIP 318 (Draft).** It specifies a wallet migration from Orchard to Ironwood. Migration remains the first recommendation for every holder. This design is the safety net for those who do not migrate.
8. **ZIP 312 (FROST).** FROST keys use the qsk branch (6.2).
9. **Shielded assets.** ZIP 2005 states that its Recovery Protocol would also allow recovering notes made under the ZSA extension to the Orchard protocol (ZIPs 226 and 227), if that were deployed. Claims would then add an asset field.
10. **Bonsai and other post quantum transparent signatures.** They protect coins that move to a new output before a break. This design covers the coins that do not move, the switch and its trigger. The two fit: recovered value lands on a Bonsai key whenever a Bonsai output type exists (section 8.1), its inputs stay valid after the switch (9.1), and registrations work in any transaction, v7 included.
11. **Epoch (Shielded Labs).** A post quantum shielded pool in research, with a choice between a hash based STARK and a lattice based SNARK planned by the end of January 2027 and a production implementation targeted by the end of 2027 (Shielded Labs, 2026-10-01 and 2026-11-25). Epoch is where shielded ZEC can live after the switch; this design is how existing ZEC gets there. Recovered value should be able to land in it directly once it exists, as for Tachyon in item 4, and its notes will need their own recoverability argument only if they rest on assumptions a future break could reach.

### 12.1 ZIP 2005's Recovery Protocol, point by point

ZIP 2005 (status Proposed, deployed with the Ironwood pool in NU6.3) describes its Recovery Protocol "in outline but not in detail", and puts nothing of it in consensus yet. Its Proposed Recovery Statement asks for the following. This design meets each point, and the right column says how.

| ZIP 2005 outline | This design |
|---|---|
| A proof of knowledge of sk (SoK^sk with BindKeys) or of qsk (SoK^qsk with qk = H^qk(qsk)), exactly one of the two | Open tier: sk or qsk revealed after a buried commitment (6.1, 6.2), so knowledge soundness is trivial and no post quantum proof system is needed. Private tier: the sk branch proved in the ironwood guest; the qsk branch is specified (6.2) but not yet in the guest or the lab |
| The proof of knowledge signs the transaction's SigHash | The commitment C fixes the destination, salt and payment terms before the reveal; a private journal commits the destination and key tag. Nobody can redirect a claim (tested) |
| The key derivations: ak, nk, rivk_ext or rivk_int, ivk not 0 or ⊥, pk_d = [ivk] g_d | The same checks, built on the orchard crate and covered by the vectors (6.1) |
| The 0x03 note commitment rcm = H^rcm(0x03, noterepr), cm not ⊥ | The same; a holder who opens a note to a larger value is rejected (tested) |
| A Merkle path in a rehashed commitment tree, leaves of (ρ, cm_x) under a collapsing hash | Leaves BLAKE2b("ZcashRecov_IwLea", ρ ‖ cm_x) in a BLAKE2b tree, vectored. The open tier needs no path, because validators index the Ironwood commitments; the private guest proves the path |
| The nullifier nf = DeriveNullifier_nk(ρ, ψ, cm) is revealed | The same; double claims and notes spent before the switch are rejected (tested) |
| A RedDSA signature under ak is still required, to keep FROST thresholds while discrete logarithms are hard | Adopted for qsk claims (6.2); not needed for sk claims in the open tier |
| Legacy Orchard, Sapling, Sprout and OrchardZSA are switched off, and their remaining funds become "permanently unspendable" | One switch for every elliptic curve protocol (9), with recovery paths beyond Ironwood, listed below |

[ZIP2005-OUTLINE.md](ZIP2005-OUTLINE.md) takes the outline line by line, including ZIP 2005's requirements and security analysis, and lists where this design differs: a private Ironwood claim reveals its value and a senior bit for settlement, and a key tag that links private claims of one key.

Where this design goes further than the outline:

1. **Safety now, privacy later.** Every check can run in the open with hashes alone, so recovery does not wait on the choice of a post quantum proof system.
2. **Front running.** Commit, delay, reveal, key tags and "one anchor, one destination" stop anyone who sees a revealed key from taking its funds (5).
3. **Transparent funds**, 70% of supply: HD wallets, never seen keys and pre break registrations, with a draft for ZIP 2007 (6.3 to 6.5).
4. **Older shielded notes.** 0x02 Orchard and Sapling notes through a type N registration made before any break (6.6), and an analysis for Sprout (6.7).
5. **The switch itself**: a governance height plus a canary with a bounty (9).
6. **Somewhere to land**: outputs locked by SLH-DSA (8).
7. **Counterfeit made before the switch**: settlement in tiers by note age, never more than each pool holds (5.7).
8. **Concrete rules**: consensus fees, per block caps and stamps, with measured parameters (5.6, 11).
9. **Evidence**: a lab with an adversary that knows every discrete logarithm, test vectors, and private tier receipts with measured costs, including aggregation (7).

## 13. Deployment in stages

1. **Stage 0, no consensus change.** Publish the registry format (section 6.8) as a standards ZIP so wallets and custodians can register now. Wallets keep migrating funds to Ironwood. Publish a daily measure of exposed transparent value.
2. **Stage 1, the next network upgrade.** Add the commitment, claim, canary and P2PQ bundle types, and the switch rules, all dormant except commitments (valid at once) and canaries (live as a tripwire).
3. **Stage 2.** Add the private tier once a post quantum proof system is chosen, also dormant.
4. **Stage 3, the switch.** Thrown by a small network upgrade or by a canary.
5. **Stage 4, after the switch.** Claims, dispute windows, and movement of recovered value into a post quantum shielded pool.

## 14. Open questions

Settled by measurement, implementation or tests (details in RESULTS.md):

1. Parameters: a commitment depth of 1,440 blocks; a dispute window of 103,680 blocks; per block caps of 200 shielded notes, 2,000 transparent outputs, 500 KB of claim data and 2,000 stamped commitments, all enforced in the lab; a first claim window of 622,080 blocks (180 days), later settlement epochs of 103,680 blocks (30 days) and a senior age of 1,261,440 blocks (one year); a claim fee of 5,000 zatoshis per coin plus 1 per byte; a stamp target of 2^232, 2^24 BLAKE2b hashes or 5 to 7.5 seconds on one laptop core at the measured rates.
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
8. Aggregation of private claims (section 7): a receipt is about 224 KB, so private claims should be aggregated, many per receipt, or given their own byte budget per block.
9. Binding proof of work stamps to a recent block hash, so they cannot be stockpiled (section 5.6).
10. The privacy cost of the key tag: it links private claims of one key, where ZIP 2005 randomizes rk. It is what keeps one anchor to one destination across the open and private tiers.

For the community:

1. Settlement parameters: the first claim window (proposed 180 days) and `senior_age` (proposed one year). A holder who claims only after the first window shares only what it left, so the window should be long, and wallets should claim automatically when the switch is thrown.
2. A finite claim period. The original quantum recoverability draft (HackMD, by Hopwood and Grigg, section "Decisions from R&D Meeting 2025-04-02", https://hackmd.io/fF6D7THmRDamvyAAsJN5yw, read 2026-10-24; not part of ZIP 2005 as published) planned a single dormant consensus flag for the switch, a three year recovery window for Orchard after it, and the remaining value sent to the Network Sustainability Mechanism. A claim period of that kind would bound how long validators keep recovery state, and would return lost coins to issuance. Unclaimed value should go only to the Network Sustainability Mechanism. Nobody should be able to read the design as the network, or any party, benefiting from coins that holders failed to claim.
3. Lockbox and funding stream keys.
4. Funding of the canary bounty.
5. Whether P2PQ outputs should be enabled before the switch as optional cold storage.
6. The ZIP 248 encodings of the new bundles.

## References

1. ZIP 2005, Ironwood Quantum Recoverability. https://zips.z.cash/zip-2005
2. zips#1302, Quantum recoverability of a subset of the transparent protocol. https://github.com/zcash/zips/issues/1302
3. ZIP 209, Prohibit Negative Shielded Chain Value Pool Balances. https://zips.z.cash/zip-0209
4. ZIP 218, 25-second Block Target Spacing. https://zips.z.cash/zip-0218
5. ZIP 224, Orchard Shielded Protocol. https://zips.z.cash/zip-0224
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
17. Zcash Community Forum, topic 55223, post 14 (Dev Ojha, 2026-04-06). https://forum.zcashcommunity.com/t/55223/14
18. Zcash Community Forum, topic 49554, post 118 (Jack Grigg, 2025-07-26). https://forum.zcashcommunity.com/t/49554/118
19. D. Hopwood and J. Grigg, Quantum recoverability (draft, HackMD), section "Decisions from R&D Meeting 2025-04-02", read 2026-10-24. https://hackmd.io/fF6D7THmRDamvyAAsJN5yw
20. CVE-2019-7167, the BCTV14 counterfeiting vulnerability in Sprout. https://nvd.nist.gov/vuln/detail/CVE-2019-7167
21. Bonsai (ZPQ-SHA2-160), specification (docs/spec.md) and security notes (docs/security.md), commit 1459046f, read 2026-12-04. https://github.com/valargroup/bonsai
