"""Export real PQ public keys and signatures for the Hardhat gas measurement.

Gas depends only on the bytes sent/stored, so we use genuine ML-DSA / SLH-DSA outputs
(produced exactly as in bflmec_pq: signature over a 32-byte digest with a FIPS 204/205
context) plus two references: no signature, and ECDSA-sized random bytes.

Usage:  python scripts/export_fixtures.py  ->  fixtures/pq_fixtures.json
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "bflmec_pq"))   # repo layout: <repo>/hardhat_gas, <repo>/bflmec_pq
from pq_auth import SCHEMES, load_scheme, make_context  # noqa: E402

rows = []
for name in SCHEMES:
    m = load_scheme(name)
    pk, sk = m.keygen()
    client, base, digest = os.urandom(32), os.urandom(32), os.urandom(32)
    sig = m.sign(sk, digest, context=make_context("client7", 6, base))
    rows.append({"scheme": name, "pk": pk.hex(), "sig": sig.hex()})
rows.append({"scheme": "no_signature (hash only)", "pk": "", "sig": ""})
rows.append({"scheme": "ECDSA secp256k1 (reference)", "pk": os.urandom(33).hex(), "sig": os.urandom(65).hex()})

out = os.path.join(HERE, "..", "fixtures", "pq_fixtures.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
json.dump(rows, open(out, "w"), indent=1)
print("wrote", out, [(r["scheme"], len(r["pk"]) // 2, len(r["sig"]) // 2) for r in rows])
