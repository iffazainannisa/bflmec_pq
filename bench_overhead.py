"""Overhead benchmark for the context-bound PQ scheme in BFL-MEC.

Measures, per scheme:
  * key/signature sizes, keygen/sign/verify time (median, p95)
  * digest time of a full Mnist_CNN update vs. the original str(params) message
  * block size and proof-of-work cost using the notebook's own Blockchain class
  * EVM gas (local py-evm, Prague rules) for registering a key and anchoring an update

Usage:  python bench_overhead.py --notebook ../FAIR-BFL+.ipynb --out results
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import sys
import time
from time import perf_counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from attacks import random_params                       # noqa: E402
from pq_auth import (SCHEMES, KeyRegistry, LegacyAuth,  # noqa: E402
                     load_scheme, make_context, sign_update, state_digest)


def stats_ms(xs):
    xs = sorted(xs)
    return {"median_ms": 1e3 * statistics.median(xs),
            "p95_ms": 1e3 * xs[min(len(xs) - 1, int(0.95 * len(xs)))], "n": len(xs)}


def timeit(fn, n):
    out = []
    for _ in range(n):
        t = perf_counter(); fn(); out.append(perf_counter() - t)
    return out


# ---------------------------------------------------------------------------
def crypto_bench(n_fast=200, n_slow=30):
    rows = []
    digest = os.urandom(32)
    ctx = make_context("client42", 7, os.urandom(32))
    for name in SCHEMES:
        m = load_scheme(name)
        n = n_slow if name.startswith("SLH") else n_fast
        kg = timeit(m.keygen, max(10, n // 4))
        pk, sk = m.keygen()
        sigs = []
        sg = timeit(lambda: sigs.append(m.sign(sk, digest, context=ctx)), n)
        s = sigs[-1]
        vf = timeit(lambda: m.verify(pk, digest, s, context=ctx), n)
        rows.append({"scheme": name, "pk_B": len(pk), "sk_B": len(sk), "sig_B": len(s),
                     **{f"keygen_{k}": v for k, v in stats_ms(kg).items()},
                     **{f"sign_{k}": v for k, v in stats_ms(sg).items()},
                     **{f"verify_{k}": v for k, v in stats_ms(vf).items()}})
    return rows


def message_bench(n=20):
    """Cost of preparing the signed message: original str(params) vs. SHA3-256 digest."""
    params = random_params(np.random.default_rng(1))
    n_param = sum(v.size for v in params.values())
    s_str = timeit(lambda: bytes(str(params), encoding="utf8"), n)
    s_dig = timeit(lambda: state_digest(params), n)
    legacy_len = len(bytes(str(params), encoding="utf8"))
    return {"n_parameters": n_param, "update_MB": sum(v.nbytes for v in params.values()) / 2**20,
            "legacy_message_B": legacy_len,
            "legacy_message_covers_all_params": False,
            **{f"legacy_str_{k}": v for k, v in stats_ms(s_str).items()},
            **{f"digest_{k}": v for k, v in stats_ms(s_dig).items()}}


# ---------------------------------------------------------------------------
def load_blockchain(notebook_path: str):
    """Exec the notebook's own Blockchain class (cell 2) so PoW is measured faithfully."""
    import hashlib  # noqa: F401  (used by exec'd code)
    from urllib.parse import urlparse  # noqa: F401
    from uuid import uuid4  # noqa: F401
    nb = json.load(open(notebook_path))
    src = next("".join(c["source"]) for c in nb["cells"] if "class Blockchain" in "".join(c["source"]))
    g = {"MINING_DIFFICULTY": 5, "json": json, "time": time.time, "uuid4": uuid4,
         "urlparse": urlparse, "hashlib": __import__("hashlib")}
    # the notebook's to_json_dict / test_mkdir may reference os
    g["os"] = os
    exec(src, g)
    return g["Blockchain"], g["to_json_dict"]


def block_bench(notebook_path, phi=15, n_clients=100, difficulty=5, attempts=300):
    Blockchain, to_json_dict = load_blockchain(notebook_path)
    rng = np.random.default_rng(2)
    global_params = random_params(rng)
    global_tx = to_json_dict(global_params)            # what the original notebook puts in a block
    rows = []

    def pow_rate(transactions):
        bc = Blockchain()
        last_hash = bc.hash(bc.chain[-1])
        t = perf_counter()
        for nonce in range(attempts):
            bc.valid_proof(transactions, last_hash, nonce, difficulty)
        return attempts / (perf_counter() - t)

    expected_attempts = 16 ** difficulty
    # The original notebook calls proof_of_work() BEFORE submit_transaction(), so the
    # nonce is computed over an empty transaction list (size-independent, but the PoW
    # does not commit to the block content). Measured once as a reference.
    rate_empty = pow_rate([])

    variants = {"original_notebook": None, "legacy_records": "legacy"}
    variants.update({name: name for name in SCHEMES})
    for label, kind in variants.items():
        txs = [global_tx]
        genesis_B = 0
        if kind == "legacy":
            leg = LegacyAuth("ML-DSA-44")
            sig = leg.sign(global_params)
            txs += [{"sender": f"client{i}", "receiver": "miner0", "signature": sig.hex()}
                    for i in range(phi)]
        elif kind is not None:
            reg = KeyRegistry(kind)
            sks = {f"client{i}": reg.enroll(f"client{i}") for i in range(n_clients)}
            genesis_B = len(json.dumps(reg.genesis_transactions()).encode())
            base = os.urandom(32)
            d = state_digest(global_params)
            for i in range(phi):
                cid = f"client{i}"
                upd = sign_update(reg.scheme, sks[cid], cid, 3, base, global_params, digest=d)
                txs.append(upd.to_json())
        block_json_B = len(json.dumps(txs).encode())
        pow_str_B = len(str(txs).encode())
        # mode "full_str": PoW hashes str(transactions) every attempt (notebook's
        # valid_proof applied to the real content; paper: T_bl grows with block size)
        rate_full = pow_rate(txs)
        # mode "tx_root": PoW over a fixed-size SHA-256 root of the transactions
        t0 = perf_counter()
        root = __import__("hashlib").sha256(json.dumps(txs, sort_keys=True).encode()).hexdigest()
        root_s = perf_counter() - t0
        rate_root = pow_rate([root])
        rows.append({"variant": label, "updates_per_block": 0 if kind is None else phi,
                     "block_json_B": block_json_B, "pow_input_B_full_str": pow_str_B,
                     "genesis_registry_B": genesis_B,
                     f"expected_pow_s_original_order_d{difficulty}": expected_attempts / rate_empty,
                     f"expected_pow_s_full_str_d{difficulty}": expected_attempts / rate_full,
                     f"expected_pow_s_tx_root_d{difficulty}": root_s + expected_attempts / rate_root})
    return rows


# ---------------------------------------------------------------------------
def gas_bench(contract_path):
    from eth_abi import encode
    from eth_tester import EthereumTester, PyEVMBackend
    from eth_utils import function_signature_to_4byte_selector as sel
    from vyper import compile_code

    out = compile_code(open(contract_path).read(), output_formats=["bytecode"])
    t = EthereumTester(PyEVMBackend())
    acct = t.get_accounts()[0]
    fork = type(t.backend.chain.get_vm()).__name__

    def tx(data, to=None):
        txd = {"from": acct, "gas": 29_000_000, "data": data}
        if to:
            txd["to"] = to
        rcpt = t.get_transaction_receipt(t.send_transaction(txd))
        return rcpt

    addr = tx(out["bytecode"])["contract_address"]

    def call(fn_sig, types, args):
        data = "0x" + (sel(fn_sig) + encode(types, args)).hex()
        return tx(data, addr)["gas_used"]

    def calldata_gas(b):  # EIP-2028 pricing of the raw bytes (before Prague floor)
        return sum(16 if x else 4 for x in b)

    anchor_types = ["bytes32", "uint64", "bytes32", "bytes32", "bytes"]
    rows = []
    refs = [("no_signature (hash only)", 0, 0), ("ECDSA secp256k1 (reference)", 33, 65)]
    for name in list(SCHEMES) + [r[0] for r in refs]:
        if name in SCHEMES:
            m = load_scheme(name)
            pk, sk = m.keygen()
            sig = m.sign(sk, os.urandom(32), context=b"x")
        else:
            pk_len, sig_len = next((p, s) for n_, p, s in refs if n_ == name)
            pk, sig = os.urandom(pk_len), os.urandom(sig_len)
        client = os.urandom(32)
        g_reg = call("register(bytes32,bytes)", ["bytes32", "bytes"], [client, pk]) if pk else 0
        args = lambda r: [client, r, os.urandom(32), os.urandom(32), sig]  # noqa: E731
        g_evt = call("anchor_event(bytes32,uint64,bytes32,bytes32,bytes)", anchor_types, args(1))
        g_sto = call("anchor_storage(bytes32,uint64,bytes32,bytes32,bytes)", anchor_types, args(2))
        rows.append({"scheme": name, "pk_B": len(pk), "sig_B": len(sig), "evm_fork": fork,
                     "gas_register_pk": g_reg,
                     "gas_anchor_sig_in_log": g_evt,
                     "gas_anchor_sig_in_storage": g_sto,
                     "sig_calldata_gas_eip2028": calldata_gas(sig)})
    return rows


# ---------------------------------------------------------------------------
def write_csv(path, rows):
    rows = rows if isinstance(rows, list) else [rows]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--notebook", default=os.path.join(here, "..", "FAIR-BFL+.ipynb"))
    ap.add_argument("--out", default=os.path.join(here, "results"))
    ap.add_argument("--quick", action="store_true", help="fewer repetitions")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    env = {"python": platform.python_version(), "machine": platform.machine(),
           "processor": platform.processor() or platform.uname().machine,
           "cpu_count": os.cpu_count()}
    try:
        import importlib.metadata as md
        env["pqcrypto"] = md.version("pqcrypto")
        env["vyper"] = md.version("vyper")
        env["py-evm"] = md.version("py-evm")
    except Exception:
        pass
    json.dump(env, open(os.path.join(a.out, "environment.json"), "w"), indent=1)

    n_fast, n_slow, n_msg = (40, 8, 5) if a.quick else (200, 30, 20)
    results = {
        "crypto_overhead.csv": crypto_bench(n_fast, n_slow),
        "message_overhead.csv": message_bench(n_msg),
        "block_overhead.csv": block_bench(a.notebook),
        "gas_overhead.csv": gas_bench(os.path.join(here, "contracts", "UpdateLedger.vy")),
    }
    for fname, rows in results.items():
        write_csv(os.path.join(a.out, fname), rows)
        print(f"\n== {fname}")
        for r in (rows if isinstance(rows, list) else [rows]):
            print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()})
    print("\nenvironment:", env)


if __name__ == "__main__":
    main()
