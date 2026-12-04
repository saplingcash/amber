"""Checks the bonsai_landing vector in recovery-vectors.json from the written
rules alone, with Python's hashlib and nothing else.

Usage: python3 vectors/check_bonsai_landing.py [path/to/recovery-vectors.json]
"""

import hashlib
import json
import struct
import sys
from pathlib import Path


def blake2b_256(person, *parts):
    h = hashlib.blake2b(digest_size=32, person=person)
    for p in parts:
        h.update(p)
    return h.digest()


def be32(x):
    return struct.pack(">I", x)


def bonsai_parameter_block():
    """P from section 4 of Bonsai's docs/spec.md (ZPQ-SHA2-160)."""
    ints = [20, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4]
    labels = [
        b"ZPQ-SHA2-160/FORS/v4",
        b"ZPQ-SHA2-160/DGST/v1",
        b"ZPQ-SHA2-160/WOTS/v1",
        b"ZPQ-SHA2-160/pruned-node/v3",
    ]
    return b"".join(be32(v) for v in ints) + b"".join(be32(len(l)) + l for l in labels)


# Published in Bonsai's docs/spec.md, section 4.
SPEC_PARAMETER_HASH = (
    "3051b200db3eff5d1829d183a981b7f6508f8c86959d553b00624b337f8f4498"
    "e7b4dcb187101ad3ee00c6288f80a52738420a54fb1181a4acf76a9cedaf1f10"
)
KIND_BONSAI = 0x02


def main():
    default = Path(__file__).resolve().parent / "recovery-vectors.json"
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    v = json.loads(path.read_text())["bonsai_landing"]
    h = bytes.fromhex

    pk = h(v["bonsai_public_key"])
    assert len(pk) == 40, "a Bonsai public key is S || PK.root, 40 bytes"
    assert hashlib.sha256(pk).hexdigest() == v["bonsai_public_key_sha256"]

    p = bonsai_parameter_block()
    assert len(p) == 167
    assert p.hex() == v["parameter_block"]
    assert hashlib.sha512(p).hexdigest() == SPEC_PARAMETER_HASH == v["parameter_hash"]

    label = v["key_label"].encode()
    assert label == b"ZPQ-SHA2-160/key/v4"
    descriptor = bytes([KIND_BONSAI, len(label)]) + label + hashlib.sha512(p).digest() + pk
    assert len(descriptor) == 125
    assert descriptor.hex() == v["landing_descriptor"]

    dest = blake2b_256(b"ZcashRecov_PQLnd", descriptor)
    assert dest.hex() == v["dest"]

    t = bytes([v["anchor_type"]])
    material = h(v["anchor_material"])
    commitment = blake2b_256(
        b"ZcashRecov_Commt",
        t,
        struct.pack("<I", len(material)),
        material,
        dest,
        h(v["salt"]),
        h(v["terms"]),
    )
    assert commitment.hex() == v["commitment"]
    assert blake2b_256(b"ZcashRecov_KeyTg", t, material).hex() == v["key_tag"]

    print("bonsai_landing: OK (parameter hash, descriptor, dest, commitment, key tag)")


if __name__ == "__main__":
    main()
