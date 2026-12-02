"""Smoke + invariant check for FAIR-BFL+_PQctx.ipynb (v2).

Runs the notebook with a reduced configuration (CPU-friendly) and asserts properties that
must hold regardless of training quality. Not a substitute for the full GPU experiment.

Usage (from the repository root):
    pip install nbclient ipykernel
    python bflmec_pq/tests/smoke_notebook_v2.py FAIR-BFL+_PQctx.ipynb
"""
import json
import os
import sys

import nbformat
import pandas as pd
from nbclient import NotebookClient

OVERRIDES = [("ROUND = 10", "ROUND = 6"), ("epoch = 5", "epoch = 1"), ("data_ts = 100", "data_ts = 20"),
             ("MINING_DIFFICULTY = 5", "MINING_DIFFICULTY = 3"), ("ATTACK_PROB = 0.3", "ATTACK_PROB = 0.6"),
             ("SEEDS = [0, 1, 2]", "SEEDS = [0, 1]"),
             ("RESULTS_DIR = './results_pqctx_v2'", "RESULTS_DIR = './results_smoke_v2'"),
             ("ATTACK_PROB_GRID = [0.0, 0.1, 0.3, 0.5]", "ATTACK_PROB_GRID = [0.0, 0.6]")]
SMOKE_GRID = """GRID = [
    ('ML-DSA-44', 'none', 0.0),
    ('ML-DSA-44', 'proposed', 0.0),
    ('ML-DSA-44', 'legacy', ATTACK_PROB),
    ('ML-DSA-44', 'hash_only', ATTACK_PROB),
    ('ML-DSA-44', 'proposed', ATTACK_PROB),
]
"""


def build_smoke(path):
    nb = json.load(open(path))
    cell = next(c for c in nb["cells"] if "RESULTS_DIR =" in "".join(c["source"]))
    s = "".join(cell["source"])
    for a, b in OVERRIDES:
        assert s.count(a) == 1, a
        s = s.replace(a, b)
    i, j = s.index("GRID = ["), s.index("]\n", s.index("GRID = [")) + 2
    s = s[:i] + SMOKE_GRID + s[j:]
    cell["source"] = s.splitlines(True)
    out = "smoke_v2.ipynb"
    json.dump(nb, open(out, "w"), indent=1)
    return out


def main(path):
    out = build_smoke(path)
    nb = nbformat.read(out, as_version=4)
    NotebookClient(nb, timeout=3600, kernel_name="python3", resources={"metadata": {"path": "."}}).execute()
    nbformat.write(nb, "smoke_v2_executed.ipynb")
    R = "results_smoke_v2"
    A = pd.read_csv(os.path.join(R, "expA_submissions.csv"))
    B = pd.read_csv(os.path.join(R, "expB_submissions.csv"))
    C = pd.read_csv(os.path.join(R, "expC_submissions.csv"))
    aggC = pd.read_csv(os.path.join(R, "expC_aggregations.csv"))
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))

    P = A[(A.auth_mode == "proposed") & (A.attack_prob > 0)]
    check("A: proposed accepts every on-time honest update", P[P.attack == "honest"].accepted.all())
    check("A: proposed rejects every attack", not P[P.attack != "honest"].accepted.any())
    imp = P[P.attack == "impersonation"]
    check("A: impersonation present", len(imp) > 0)
    check("A: impersonation rejected by the signature (bad_signature)", (imp.reason == "bad_signature").all())
    H = A[(A.auth_mode == "hash_only") & (A.attack_prob > 0)]
    check("A: hash_only rejects impersonation", not H[H.attack == "impersonation"].accepted.any())
    check("A: hash_only accepts replays", H[H.attack.isin(["replay", "replay_relabel"])].accepted.all())
    L = A[(A.auth_mode == "legacy") & (A.attack_prob > 0)]
    check("A: legacy accepts impersonation", L[L.attack == "impersonation"].accepted.all())
    check("A: v1-compatible clean runs have no late updates", (A.get("delay") is None) or A.delay.isna().all())

    late = B[B.attack == "honest_late"]
    check("B: late honest updates present", len(late) > 0)
    check("B: late honest accepted iff delay <= tau", (late.accepted == (late.delay <= late.tau)).all())
    check("B: replays never accepted", not B[B.attack.isin(["replay", "replay_relabel"])].accepted.any())
    check("B: on-time honest always accepted", B[B.attack == "honest"].accepted.all())

    check("C: all modes x probs ran", aggC.groupby(["auth_mode", "attack_prob"]).ngroups == 3 * 2)
    mal = C[(C.attack_prob > 0) & ~C.attack.isin(["honest", "honest_late"])]
    check("C: proposed accepts no malicious submission", not mal[mal.auth_mode == "proposed"].accepted.any())
    check("C: legacy accepts some malicious submissions", mal[mal.auth_mode == "legacy"].accepted.any())

    for name, ok in checks:
        print(("PASS " if ok else "FAIL ") + name)
    failed = [n for n, ok in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "FAIR-BFL+_PQctx.ipynb")
