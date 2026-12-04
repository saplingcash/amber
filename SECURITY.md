# Security

Amber is a research draft. Nothing in it is deployed, and the code is written to test the rules, not to hold funds. So the flaws that matter most are flaws in the rules: a way for someone without the anchor to claim coins, to inflate a pool, to claim twice, to change a claim's destination, or to freeze coins that an honest holder should get back.

## How to report

Write to igor at saplingzcash@gmail.com. Include the section of [docs/DESIGN.md](docs/DESIGN.md) or of the [ZIP draft](zips/draft-transparent-quantum-recovery.md) it breaks, and if you can, a test in `crates/recovery-lab` that shows it.

igor reads that inbox and answers. A flaw in the rules is fixed in the design, the ZIP draft and the lab together, with a test, and credited to you in the commit unless you'd rather not be named.

If the flaw is in an open issue or a design question rather than something that could cost a holder their coins once deployed, a public issue is fine and gets more eyes.

## What is not ours

If what you found affects Zcash as it runs today (a node, a wallet, ZIP 2005 or the Ironwood pool), report it to that project through its own security policy, for example [Zebra's](https://github.com/ZcashFoundation/zebra/blob/main/SECURITY.md). Amber does not change anything on the live network.
