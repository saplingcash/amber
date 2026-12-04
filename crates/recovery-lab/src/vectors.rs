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

    let leaf_cm = rng.bytes32();
    let leaf_open = rng.bytes(84);
    let leaf_nf = rng.bytes32();
    let leaf_tag = rng.bytes32();
    let leaf_dest = rng.bytes32();
    let leaf_salt = rng.bytes32();
    let type_n = json!({
        "pool": 2,
        "cmx": hex::encode(leaf_cm),
        "opening": hex::encode(&leaf_open),
        "nf": hex::encode(leaf_nf),
        "key_tag": hex::encode(leaf_tag),
        "dest": hex::encode(leaf_dest),
        "salt": hex::encode(leaf_salt),
        "leaf": hex::encode(zcash_recovery::registry::note_leaf(2, &leaf_cm, &leaf_open, &leaf_nf, &leaf_tag, &leaf_dest, &leaf_salt)),
    });
    let iw_rho = rng.bytes32();
    let iw_cmx = rng.bytes32();
    let ironwood_leaf = json!({
        "rho": hex::encode(iw_rho),
        "cmx": hex::encode(iw_cmx),
        "leaf": hex::encode(zcash_recovery::hash::ironwood_leaf(&iw_rho, &iw_cmx)),
    });

    let canary = json!({
        "message": String::from_utf8_lossy(zcash_recovery::canary::CANARY_MESSAGE),
        "secp256k1_dst": String::from_utf8_lossy(zcash_recovery::canary::SECP256K1_DST),
        "secp256k1_point": hex::encode(canary_point(CanaryCurve::Secp256k1)),
        "pallas_domain": zcash_recovery::canary::PALLAS_DOMAIN,
        "pallas_point": hex::encode(canary_point(CanaryCurve::Pallas)),
        "vesta_point": hex::encode(canary_point(CanaryCurve::Vesta)),
    });

    // A one-item stamped bundle (flags: stamped) at an easy target, so the
    // vector is quick to recompute.
    let mut stamp_body = vec![0x02u8, 0x01];
    stamp_body.extend_from_slice(&rng.bytes32());
    let stamp_log2 = 244;
    let stamp = zcash_recovery::hash::find_stamp(&stamp_body, stamp_log2);
    let stamp = json!({
        "body": hex::encode(&stamp_body),
        "target_log2": stamp_log2,
        "stamp": hex::encode(stamp),
        "stamp_hash": hex::encode(zcash_recovery::hash::stamp_hash(&stamp_body, &stamp)),
        "proposed_target_log2": zcash_recovery::hash::STAMP_TARGET_LOG2,
    });

    // A type N registration of three leaves: the leaf above and two more.
    // Drawn last, so every vector above is unchanged.
    let n_leaves = [
        zcash_recovery::registry::note_leaf(
            2, &leaf_cm, &leaf_open, &leaf_nf, &leaf_tag, &leaf_dest, &leaf_salt,
        ),
        rng.bytes32(),
        rng.bytes32(),
    ];
    let n_root = zcash_recovery::hash::merkle_root(&n_leaves);
    let n_path = zcash_recovery::hash::merkle_path(&n_leaves, 0).expect("leaf 0 exists");
    assert_eq!(
        zcash_recovery::hash::merkle_root_from_path(&n_leaves[0], &n_path),
        n_root
    );
    let type_n_registration = json!({
        "leaves": n_leaves.iter().map(hex::encode).collect::<Vec<_>>(),
        "root": hex::encode(n_root),
        "path_of_leaf_0": {
            "index": n_path.index,
            "siblings": n_path.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        },
        "op_return_script": hex::encode(Registration::Note(n_root).to_script()),
    });

    // A claim that lands on a Bonsai public key: the public test key from
    // github.com/valargroup/bonsai, vectors/pk.bin at commit 1459046f. Its own
    // generator, so every vector above is unchanged.
    let bonsai_landing = {
        use zcash_recovery::landing::{
            bonsai_descriptor, bonsai_dest, zpq_sha2_160_parameter_block, ZPQ_SHA2_160_V4,
        };
        let pk: [u8; 40] = hex::decode(BONSAI_TEST_PUBLIC_KEY)
            .expect("hex")
            .try_into()
            .expect("40 bytes");
        let mut rng = DetRng::new("amber bonsai landing vector v1");
        let anchor = Anchor::TransparentHd {
            key: rng.bytes32(),
            chain_code: rng.bytes32(),
        };
        let salt = rng.bytes32();
        let dest = bonsai_dest(&ZPQ_SHA2_160_V4, &pk);
        let terms = zcash_recovery::Terms::NONE;
        json!({
            "bonsai_source": "github.com/valargroup/bonsai commit 1459046f4667ac9a561af0fd474d423cd8305fe4, vectors/pk.bin",
            "bonsai_public_key": BONSAI_TEST_PUBLIC_KEY,
            "bonsai_public_key_sha256": "e210d95dc92cebf6b15530b2798cd4d80b1fcdccab294191628a5d00590f1269",
            "key_label": String::from_utf8_lossy(ZPQ_SHA2_160_V4.key_label),
            "parameter_block": hex::encode(zpq_sha2_160_parameter_block()),
            "parameter_hash": hex::encode(ZPQ_SHA2_160_V4.param_hash),
            "landing_descriptor": hex::encode(bonsai_descriptor(&ZPQ_SHA2_160_V4, &pk)),
            "dest": hex::encode(dest),
            "anchor_type": anchor.type_byte(),
            "anchor_material": hex::encode(anchor.material()),
            "salt": hex::encode(salt),
            "terms": hex::encode(terms.bytes()),
            "commitment": hex::encode(anchor.commitment(&dest, &salt, &terms)),
            "key_tag": hex::encode(anchor.key_tag()),
        })
    };

    json!({
        "description": "Test vectors for the recovery rules in docs/DESIGN.md and zips/draft-transparent-quantum-recovery.md. Hashes are BLAKE2b-256 with the personalizations in crates/zcash-recovery/src/hash.rs.",
        "commitments": commitments,
        "registry": registry,
        "hd_anchor": hd,
        "ironwood_open_check": ironwood,
        "p2pq_slh_dsa_sha2_128s": p2pq,
        "canary": canary,
        "type_n_leaf": type_n,
        "type_n_registration": type_n_registration,
        "rehashed_ironwood_leaf": ironwood_leaf,
        "stamp": stamp,
        "bonsai_landing": bonsai_landing,
    })
}

/// Bonsai's public test key (vectors/pk.bin at commit 1459046f of
/// github.com/valargroup/bonsai): S || PK.root, 40 bytes.
pub const BONSAI_TEST_PUBLIC_KEY: &str =
    "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07";
