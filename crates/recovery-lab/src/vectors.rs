//! Test vectors for other implementations of the recovery rules.

use serde_json::{json, Value};

use zcash_recovery::canary::{canary_point, CanaryCurve};
use zcash_recovery::hash::hash160;
use zcash_recovery::ironwood::check_opening;
use zcash_recovery::p2pq::PqKeyPair;
use zcash_recovery::registry::{transparent_payload, Registration};
use zcash_recovery::transparent::{ExtendedPrivateKey, HdPath, HARDENED};
use zcash_recovery::Anchor;

use crate::rng::DetRng;
use crate::wallet::IronwoodWallet;

/// Builds every vector set. Deterministic.
pub fn all() -> Value {
    let mut rng = DetRng::new("zcash-recovery test vectors v1");

    let mut commitments = vec![];
    let anchors = [
        Anchor::IronwoodSk(rng.bytes32()),
        Anchor::TransparentHd {
            key: rng.bytes32(),
            chain_code: rng.bytes32(),
        },
        Anchor::TransparentPreimage(rng.bytes(33)),
    ];
    for (k, a) in anchors.iter().enumerate() {
        let dest = rng.bytes32();
        let salt = rng.bytes32();
        let terms = if k == 1 {
            zcash_recovery::Terms {
                pay_dest: rng.bytes32(),
                pay_amount: 12_345,
            }
        } else {
            zcash_recovery::Terms::NONE
        };
        commitments.push(json!({
            "anchor_type": a.type_byte(),
            "anchor_material": hex::encode(a.material()),
            "dest": hex::encode(dest),
            "salt": hex::encode(salt),
            "terms": hex::encode(terms.bytes()),
            "commitment": hex::encode(a.commitment(&dest, &salt, &terms)),
            "key_tag": hex::encode(a.key_tag()),
        }));
    }

    let dest = rng.bytes32();
    let salt = rng.bytes32();
    let payload = transparent_payload(&dest, &salt);
    let registry = json!({
        "dest": hex::encode(dest),
        "salt": hex::encode(salt),
        "type_t_payload": hex::encode(payload),
        "op_return_script": hex::encode(Registration::Transparent(payload).to_script()),
    });

    let mut hd = vec![];
    for k in 0..2 {
        let seed = rng.bytes(64);
        let node = ExtendedPrivateKey::zcash_coin_type_node(&seed).unwrap();
        let mut addrs = vec![];
        for (account, change, index) in [(0u32, 0u32, 0u32), (0, 1, 3), (1, 0, 0), (0, 2, 7)] {
            let path = HdPath {
                account,
                change,
                index,
            };
            let child = node.derive(&[account | HARDENED, change, index]).unwrap();
            let pk = child.public_key().unwrap();
            addrs.push(json!({
                "path": format!("m/44'/133'/{}'/{}/{}", path.account, path.change, path.index),
                "public_key": hex::encode(pk),
                "pubkey_hash": hex::encode(hash160(&pk)),
            }));
        }
        hd.push(json!({
            "case": k,
            "seed": hex::encode(&seed),
            "coin_type_node_key": hex::encode(node.key),
            "coin_type_node_chain_code": hex::encode(node.chain_code),
            "addresses": addrs,
        }));
    }

    let mut ironwood = vec![];
    for k in 0..3u32 {
        let wallet = IronwoodWallet::new(&mut rng);
        let note = wallet.receive(&mut rng, k, k == 1, 100_000 * (k as u64 + 1));
        let checked = check_opening(&wallet.sk, &note.opening).unwrap();
        assert_eq!(checked.cmx, note.cmx);
        ironwood.push(json!({
            "sk": hex::encode(wallet.sk),
            "diversifier": hex::encode(note.opening.diversifier),
            "internal": note.opening.internal,
            "value": note.opening.value,
            "rho": hex::encode(note.opening.rho),
            "rseed": hex::encode(note.opening.rseed),
            "note_version": 3,
            "cmx": hex::encode(checked.cmx),
            "nf": hex::encode(checked.nf),
        }));
    }

    let mut seed = [0u8; 48];
    seed.copy_from_slice(&rng.bytes(48));
    let kp = PqKeyPair::from_seed(&seed);
    let msg = rng.bytes32();
    let sig = kp.sign(&msg).unwrap();
    let p2pq = json!({
        "keygen_seed": hex::encode(seed),
        "public_key": hex::encode(kp.public),
        "dest": hex::encode(kp.dest()),
        "message": hex::encode(msg),
        "signature": hex::encode(sig),
    });

    let canary = json!({
        "message": String::from_utf8_lossy(zcash_recovery::canary::CANARY_MESSAGE),
        "secp256k1_dst": String::from_utf8_lossy(zcash_recovery::canary::SECP256K1_DST),
        "secp256k1_point": hex::encode(canary_point(CanaryCurve::Secp256k1)),
        "pallas_domain": zcash_recovery::canary::PALLAS_DOMAIN,
        "pallas_point": hex::encode(canary_point(CanaryCurve::Pallas)),
    });

    json!({
        "description": "Test vectors for the recovery rules in docs/DESIGN.md and zips/draft-transparent-quantum-recovery.md. Hashes are BLAKE2b-256 with the personalizations in crates/zcash-recovery/src/hash.rs.",
        "commitments": commitments,
        "registry": registry,
        "hd_anchor": hd,
        "ironwood_open_check": ironwood,
        "p2pq_slh_dsa_sha2_128s": p2pq,
        "canary": canary,
    })
}
