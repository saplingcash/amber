    ZIP: Unassigned (proposed as text for the reserved ZIP 2007)
    Title: Quantum Recoverability for Transparent Funds
    Owners: igor <saplingzcash@gmail.com>
    Credits: Daira-Emma Hopwood (scoping in zips#1302 and the ZIP 2005 design this builds on)
             Jack Grigg (ZIP 2005)
    Status: Draft
    Category: Consensus
    Created: 2026-10-24
    License: MIT
    Discussions-To: <https://github.com/zcash/zips/issues/1302>


# Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this
document are to be interpreted as described in BCP 14 [^BCP14] when, and only
when, they appear in all capitals.

The character § is used when referring to sections of the Zcash Protocol
Specification. [^protocol]

The terms "Mainnet" and "Testnet" are to be interpreted as described in
§ 3.12 ‘Mainnet and Testnet’. [^protocol-networks]

The term "network upgrade" is to be interpreted as described in ZIP 200.
[^zip-0200]

The terms below are to be interpreted as follows:

Discrete-logarithm-breaking adversary

: An adversary able to compute discrete logarithms on the elliptic curves used
  by Zcash, by quantum computation or otherwise, as in ZIP 2005. [^zip-2005]

Recovery switch

: The point, at the block height $\mathsf{RecoverySwitchHeight}$, from which
  transparent inputs authorized by ECDSA signatures are no longer valid and
  the recovery rules of this ZIP apply. Its activation is described in
  [Activation of the recovery switch](#activation-of-the-recovery-switch).

Revealed script

: A public key or redeem script is revealed if it appears in any transparent
  input script, or in any transparent output script other than as a hash, in a
  block at a height below $\mathsf{RecoverySwitchHeight}$.

Post-quantum destination

: A 32-byte value $\mathsf{dest}$ identifying who can spend a pay to post-quantum key hash
  (P2PQ) output, as defined in
  [Post-quantum landing outputs](#post-quantum-landing-outputs).

Recovery commitment

: A 32-byte hiding and binding commitment to an anchor and a post-quantum
  destination, as defined in [Recovery commitments](#recovery-commitments).

Claim

: A transaction component that reclaims transparent outputs after the recovery
  switch, as defined in [Claims](#claims).


# Abstract

This proposal makes transparent ZEC recoverable after the elliptic curve
protocols are switched off in response to a discrete-logarithm-breaking
attack. It defines a recovery switch that disables ECDSA-authorized
transparent spends, three ways to show ownership of a transparent output
afterwards, and a minimal post-quantum output type for the recovered value.

The three ways are: revealing a hardened BIP 44 node for outputs of HD
wallets; revealing a public key or redeem script that was never revealed on
chain; and a registration made before the switch, authenticated by an
ordinary transparent spend. Each reveal is protected against front running by
a commit, delay, reveal protocol. The checks use only hash functions and
deterministic computation, so this proposal does not depend on the choice of a
post-quantum proof system. An optional private form, using a post-quantum
zero-knowledge proof of knowledge as scoped in zips#1302, is described for a
later deployment.


# Motivation

On 2026-10-23 the transparent chain value pool held 11,968,063 ZEC, 70.4% of
the supply. ZIP 2005 makes *Ironwood-pool* notes recoverable, but explicitly
does not address transparent funds. [^zip-2005]

Any discrete-logarithm-breaking adversary can forge ECDSA signatures for
every transparent address whose public key has been revealed. A survey of the
500 largest transparent addresses on 2026-10-24, which together hold 84.6%
of the transparent pool, found 5.70M ZEC (56%) at addresses that had already
spent and so had revealed their public key or redeem script. For the 10
largest addresses the share was 77%.

Once the elliptic curve protocols are switched off, every transparent output
becomes unspendable unless a recovery path exists. This ZIP provides that
path for as many outputs as can be recovered safely, and makes the remaining
gap explicit so holders can close it themselves before the switch.


# Privacy Implications

Open claims reveal what transparent outputs already reveal (addresses,
values) plus the public key or redeem script, or, for HD claims, the link
between all transparent addresses derived under the revealed coin type node.
That link was previously known only to the wallet. Claims are made only after
the switch, when ECDSA keys no longer authorize anything.

Recovery commitments are hiding: they reveal neither the anchor nor the
destination until the claim.

A type T registration is an ordinary transparent spend with an OP_RETURN
output. It reveals that the spending addresses registered, but not the
destination.

The private form described under [Rationale](#rationale) reveals only the
claimed outputs and the destination.


# Requirements

1. After the recovery switch, a discrete-logarithm-breaking adversary MUST NOT
   be able to claim an output whose holder has an HD anchor, a type T
   registration earlier than any made by the adversary, or a key or script
   that has not leaked.
2. Claims MUST NOT be able to create value: each output is claimed at most
   once, and the total value claimed MUST NOT exceed the transparent chain
   value pool balance at the switch.
3. The checks MUST rely only on hash functions and deterministic computation.
4. Holders of HD wallets and of addresses that have never spent MUST NOT need
   to take any action before the switch.
5. Registrations MUST be possible before this ZIP activates, using only
   transactions that are valid and standard today.
6. Validation cost per block MUST be bounded.


# Non-requirements

1. Recovery of outputs already spent by an adversary before the switch.
2. Recovery of non-HD transparent outputs whose public key or script was
   revealed on chain and that were never registered. A discrete-logarithm-
   breaking adversary cannot be told apart from the holder for those outputs.
3. Recovery of top-level P2PK, bare multisig, and nonstandard outputs. On
   2026-10-24, unspent P2PK outputs held about 789 ZEC.
4. Normal payments after the switch beyond the P2PQ landing outputs.
5. Privacy against a discrete-logarithm-breaking adversary for past
   transactions.


# Specification

## Constants

| Constant | Value |
|---|---|
| $\mathsf{RecoveryCommitDepth}$ | 1440 blocks |
| $\mathsf{RecoveryDisputeWindow}$ | 103680 blocks |
| $\mathsf{MaxClaimedOutputsPerBlock}$ | 2000 |
| $\mathsf{MaxClaimBytesPerBlock}$ | 500000 |
| $\mathsf{MaxStampedCommitmentsPerBlock}$ | 2000 |

These values assume the 25-second block target spacing of ZIP 218. [^zip-0218]
$\mathsf{RecoveryCommitDepth}$ exceeds the 600-block rollback depth that
ZIP 218 asks nodes to support.

## Hash functions

Let $\mathsf{H}_{p}(x)$ denote $\mathsf{BLAKE2b\text{-}256}$ with 16-byte
personalization $p$ applied to $x$. Let $\mathsf{Hash160}(x) =
\mathsf{RIPEMD\text{-}160}(\mathsf{SHA\text{-}256}(x))$.

## Post-quantum landing outputs

A P2PQ output is a pair $(\mathsf{value}, \mathsf{dest})$ where
$\mathsf{dest} = \mathsf{H}_{\texttt{"ZcashRecov\_P2PQ\_"}}(\mathsf{pk})$ and
$\mathsf{pk}$ is an SLH-DSA-SHA2-128s public key. [^FIPS205]

A P2PQ output is spent by revealing $\mathsf{pk}$ and an SLH-DSA-SHA2-128s
signature on the transaction's signature digest. P2PQ outputs are carried in a
dedicated bundle of the extensible transaction format. [^zip-0248] The bundle
encoding, its value balance entry, and its signature digest are specified in a
companion ZIP.

From $\mathsf{RecoverySwitchHeight}$, P2PQ outputs MAY be created by claims,
by coinbase transactions, and by transactions spending P2PQ outputs. Before
$\mathsf{RecoverySwitchHeight}$, P2PQ outputs MUST NOT be created.

## Recovery commitments

A recovery commitment is

$$\mathsf{C} = \mathsf{H}_{\texttt{"ZcashRecov\_Commt"}}(\mathsf{anchorType} \,||\, \mathsf{I2LEOSP}_{32}(\mathsf{len}(\mathsf{anchorMaterial})) \,||\, \mathsf{anchorMaterial} \,||\, \mathsf{dest} \,||\, \mathsf{salt})$$

where $\mathsf{anchorType}$ is one byte (0x02 for HD, 0x03 for PREIMAGE),
$\mathsf{anchorMaterial}$ is the encoding given below for that anchor type,
prefixed by its length in bytes, and $\mathsf{salt}$ is 32 bytes.

A recovery commitment bundle contains a list of 1 to 8 commitments, or a single
32-byte BLAKE2b Merkle root of up to $2^{16}$ commitments, built with
$\mathsf{H}_{\texttt{"ZcashRecov\_Merkl"}}$ on pairs of child nodes.

Recovery commitment bundles are valid from the activation of this ZIP, before
and after the recovery switch. A bundle MAY pay its fee in the usual way. From
$\mathsf{RecoverySwitchHeight}$, a bundle that pays no fee MUST contain at most
8 commitments and a 32-byte $\mathsf{stamp}$ such that
$\mathsf{H}_{\texttt{"ZcashRecov\_Stamp"}}(\mathsf{bundle} \,||\, \mathsf{stamp})$,
read as a little-endian integer, is below $\mathsf{StampTarget}$. A block
MUST NOT contain more than $\mathsf{MaxStampedCommitmentsPerBlock}$
commitments in fee-free bundles.

The position of a commitment is $(\mathsf{height}, \mathsf{txIndex},
\mathsf{commitmentIndex})$. Positions are ordered lexicographically.

## Registrations

A type T registration is a transaction mined at a height below
$\mathsf{RecoverySwitchHeight}$ that spends at least one transparent input, and
that has exactly one OP_RETURN output whose script is

    OP_RETURN <push of 37 bytes: "ZQR1" || 0x54 || R>

where $\mathsf{R} = \mathsf{H}_{\texttt{"ZcashRecov\_RegTr"}}(\mathsf{dest} \,||\, \mathsf{salt})$.

The registration covers every transparent address (P2PKH public key hash or
P2SH script hash) that the transaction spends from. Its position is
$(\mathsf{height}, \mathsf{txIndex})$.

Registrations need no consensus change before this ZIP activates. The 37-byte
push is within the 83-byte OP_RETURN relay limit of zcashd and Zebra. Wallets
SHOULD create registrations as transactions that send the registering
addresses' funds back to themselves or to an *Ironwood-pool* address.

## Claims

A transparent claim contains:

* $\mathsf{anchorType}$ ∈ {HD, PREIMAGE, REGISTERED};
* the anchor reveal (below);
* $\mathsf{dest}$ and $\mathsf{salt}$;
* for HD and PREIMAGE, the position of a recovery commitment;
  for REGISTERED, the txid of a type T registration;
* a list of claimed outpoints, each with the data its anchor type requires;
* $\mathsf{fee}$.

A claim creates one P2PQ output to $\mathsf{dest}$ with value equal to the sum
of the claimed outpoints' values minus $\mathsf{fee}$. That output MUST NOT be
spent until its maturity: $\mathsf{RecoveryCommitDepth}$ blocks after the
claim's height for an HD claim, and $\mathsf{RecoveryDisputeWindow}$ blocks
after the claim's height for a PREIMAGE or REGISTERED claim.

Claims MUST NOT be included in blocks below $\mathsf{RecoverySwitchHeight}$.

### HD anchors (anchorType = HD)

The reveal is $\mathsf{node} = (\mathsf{k}, \mathsf{c})$: the 32-byte private
key and 32-byte chain code of the BIP 44 node at path m/44'/133'
[^BIP32] [^BIP44], with $\mathsf{anchorMaterial} = \mathsf{k} \,||\, \mathsf{c}$.

Each claimed outpoint carries a path suffix
$(\mathsf{account}', \mathsf{change}, \mathsf{index})$. For each, the
validator MUST derive the child private key by BIP 32 private derivation from
$\mathsf{node}$ along the suffix, compute the compressed SEC1 encoding of its
public key, and check that the outpoint is an unspent P2PKH output whose
public key hash equals $\mathsf{Hash160}$ of that encoding.

### Preimage anchors (anchorType = PREIMAGE)

The reveal is a script element $\mathsf{s}$: either a public key encoding
(for P2PKH), or a redeem script of the form `<pubkey> OP_CHECKSIG` or
`OP_DUP OP_HASH160 <pkh> OP_EQUALVERIFY OP_CHECKSIG` (for P2SH).
$\mathsf{anchorMaterial} = \mathsf{s}$.

The validator MUST check that:

1. every claimed outpoint is an unspent P2PKH output with public key hash
   $\mathsf{Hash160}(\mathsf{s})$, or an unspent P2SH output with script hash
   $\mathsf{Hash160}(\mathsf{s})$;
2. $\mathsf{s}$, and for a P2SH-P2PKH redeem script the public key it commits
   to, is not a revealed script.

Redeem scripts of any other form, including multisig, MUST NOT be used as
preimage anchors.

### Registered anchors (anchorType = REGISTERED)

The reveal is the txid of a type T registration together with
$\mathsf{dest}$ and $\mathsf{salt}$. The validator MUST check that the
registration was mined below $\mathsf{RecoverySwitchHeight}$, that its
payload equals $\mathsf{H}_{\texttt{"ZcashRecov\_RegTr"}}(\mathsf{dest} \,||\, \mathsf{salt})$,
and that each claimed outpoint's address is covered by the registration.

### Commitment depth and binding

For HD and PREIMAGE claims, the validator MUST check that the referenced
recovery commitment equals $\mathsf{C}(\mathsf{anchorType}, \mathsf{anchorMaterial}, \mathsf{dest}, \mathsf{salt})$
and is at least $\mathsf{RecoveryCommitDepth}$ blocks below the claim.

The earliest commitment for an anchor is the valid commitment with the lowest
position among all commitments opened, by any claim, to that
$(\mathsf{anchorType}, \mathsf{anchorMaterial})$. Every claim using an anchor
MUST use the destination of its earliest commitment. For REGISTERED, the
earliest registration covering an address fixes the destination for that
address.

### Resolution between competing claims

Anchor strength is ordered HD > REGISTERED > PREIMAGE.

A claim for an outpoint that already has a pending claim, one whose output has
not yet matured, is valid only if its anchor is stronger, or its anchor is of
the same strength and its commitment or registration has a lower position. A
valid superseding claim voids the pending claim's P2PQ output and creates its
own, with a new dispute window. An outpoint whose claim has matured MUST NOT be
claimed again.

### Turnstile

The sum of values claimed under this ZIP MUST NOT exceed the transparent chain
value pool balance at $\mathsf{RecoverySwitchHeight}$. Claimed value leaves the
transparent chain value pool and enters the P2PQ value pool.

### Limits

A block MUST NOT contain claims for more than $\mathsf{MaxClaimedOutputsPerBlock}$
outpoints, or more than $\mathsf{MaxClaimBytesPerBlock}$ bytes of claim data.

## Changes at the recovery switch

From $\mathsf{RecoverySwitchHeight}$:

1. A transparent input MUST NOT be spent by a script that evaluates an ECDSA
   signature check (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG,
   OP_CHECKMULTISIGVERIFY).
2. New transparent P2PKH and P2SH outputs MUST NOT be created.
3. Coinbase outputs MUST be P2PQ outputs.

The disabling of the Sapling, Orchard and *Ironwood* protocols at the same
height, and recovery of shielded notes, are specified separately.

## Activation of the recovery switch

This ZIP is deployed with $\mathsf{RecoverySwitchHeight}$ unset. It is set by:

1. a later network upgrade that assigns it; or
2. a canary: a transaction component containing a curve identifier and a
   scalar $x$ such that $[x]\,\mathsf{G} = \mathsf{P_{canary}}$ for that
   curve's standard generator $\mathsf{G}$ and a nothing-up-my-sleeve point
   $\mathsf{P_{canary}}$ derived by hashing to the curve from the string
   "Zcash quantum canary v1". When a block contains a valid canary,
   $\mathsf{RecoverySwitchHeight}$ is that block's height plus one.

The canary points, the curve identifiers, and an optional canary bounty
pool are specified in a companion ZIP.


# Rationale

## Why commit, delay, reveal

Commit, delay, reveal is an established way to authorize with hashes alone
(Bonneau and Miller, Fawkescoin, 2014). [^Fawkescoin] The delay is a global
constant: a delay chosen per claim would let an adversary that can briefly
reorganize the chain pick a short one.

After the switch, a reveal is safe from theft only if the adversary cannot
produce the same anchor, and safe from front running only if an earlier
commitment fixes the destination. Committing first and revealing at least
$\mathsf{RecoveryCommitDepth}$ blocks later achieves both with hash functions
alone. This lets the transparent recovery rules be written, implemented and
deployed without waiting for a post-quantum proof system.

## Why m/44'/133'

Account-level extended public keys are commonly exported for watch-only use,
and every unified full viewing key with a transparent P2PKH component
contains one. [^zip-0316]
With discrete logarithms, an adversary holding one can derive the account's
private keys. The coin type node is one hardened step above every account,
so no public data derived below it reveals it. It is specific to Zcash, so
revealing it exposes no keys for other coin types derived from the same seed.
The seed itself is never revealed: it would expose shielded keys and keys for
other chains.

## Why preimage anchors exclude revealed scripts and multisig

A key or script that is already public gives no evidence of ownership. Any
cosigner of a multisig knows the full redeem script, so revealing it would let
a single cosigner take the funds. Multisig holders register instead. A type T
registration is authenticated by the multisig itself, when that was still
secure.

## Why HD outranks registration

A registration is authenticated by an ECDSA spend. If an adversary could break
discrete logarithms before the switch, it could create registrations for
other people's revealed addresses. An HD anchor cannot be forged in that
case. So when an HD claim and a registered claim compete, the HD claim wins.
Among registrations, the earliest wins, which protects holders who register
early.

## The private form

zips#1302 scopes a zero-knowledge proof of knowledge of the ECDSA private key
behind a P2PKH or P2SH-wrapped key. The same proof can replace a PREIMAGE
reveal, and an analogous proof of knowledge of a seed and BIP 32 path can
replace an HD reveal. In either case no commitment or delay is needed, because
nothing is revealed that could be front run. That form needs a post-quantum
knowledge-sound proof system and is left to a later ZIP.

## Grover

Preimages of Hash160 cost about $2^{80}$ quantum queries per target address.
Transparent addresses already rely on that, and this ZIP does not lower it.


# Deployment

1. The registration format can be used from publication of this ZIP. Wallets
   and custodians SHOULD register addresses whose keys have been revealed, or
   move their funds to the *Ironwood pool*.
2. The rest of this ZIP is proposed for deployment, dormant, in a network
   upgrade that adopts the extensible transaction format. [^zip-0248]
   Commitments and canaries are active from that upgrade. Claims and the
   changes at the switch apply from $\mathsf{RecoverySwitchHeight}$.


# Reference implementation

A prototype of the rules in this ZIP, with test vectors, is in this repository.


# Open issues

1. Final values of the constants and of $\mathsf{StampTarget}$.
2. Whether PREIMAGE anchors should be enabled, given the risk of public keys
   leaking off chain.
3. Encodings of the commitment, claim and P2PQ bundles under ZIP 248.
4. Fees for claims by holders with no other spendable funds.
5. Uncompressed public key encodings for very old keys.
6. Interaction with the lockbox and funding stream recipients.


# References

[^BCP14]: [Information on BCP 14 — "RFC 2119: Key words for use in RFCs to Indicate Requirement Levels" and "RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words"](https://www.rfc-editor.org/info/bcp14)

[^protocol]: [Zcash Protocol Specification, Version 2026.8.0 [NU6.3] or later](https://zips.z.cash/protocol/protocol.pdf)

[^protocol-networks]: [Zcash Protocol Specification, Version 2026.8.0 [NU6.3]. Section 3.12: Mainnet and Testnet](https://zips.z.cash/protocol/protocol.pdf#networks)

[^zip-0200]: [ZIP 200: Network Upgrade Mechanism](https://zips.z.cash/zip-0200)

[^zip-0218]: [ZIP 218: 25-second Block Target Spacing](https://zips.z.cash/zip-0218)

[^zip-0248]: [ZIP 248: Extensible Transaction Format](https://zips.z.cash/zip-0248)

[^zip-2005]: [ZIP 2005: Ironwood Quantum Recoverability](https://zips.z.cash/zip-2005)

[^zip-0316]: [ZIP 316: Unified Addresses and Unified Viewing Keys](https://zips.z.cash/zip-0316)

[^Fawkescoin]: [J. Bonneau and A. Miller, Fawkescoin: a cryptocurrency without public-key cryptography, Security Protocols Workshop 2014](https://jbonneau.com/doc/BM14-SPW-fawkescoin.pdf)

[^FIPS205]: [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)

[^BIP32]: [BIP 32: Hierarchical Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)

[^BIP44]: [BIP 44: Multi-Account Hierarchy for Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)
