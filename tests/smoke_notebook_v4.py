"""Smoke + invariant check for FAIR-BFL+_PQadmit.ipynb (v4), reduced CPU configuration.

Usage (repository root):  python bflmec_pq/tests/smoke_notebook_v4.py FAIR-BFL+_PQadmit.ipynb
Needs nbclient + ipykernel. Not a substitute for the full experiment.
"""
import json
import os
import sys

import nbformat
import pandas as pd
from nbclient import NotebookClient

OVERRIDES = [("TICKS = 30", "TICKS = 8"), ("epoch = 5", "epoch = 1"), ("data_ts = 100", "data_ts = 20"),
             ("SEEDS = [0, 1, 2]", "SEEDS = [0]"), ("ATTACK_PROB_GRID = [0.0, 0.3]", "ATTACK_PROB_GRID = [0.0, 0.6]"),
             ("RESTART_TICKS = (10, 20)", "RESTART_TICKS = (3, 6)"), ("MULTI_GATEWAY_PROB = 0.2", "MULTI_GATEWAY_PROB = 0.3"),
             ("LEDGER_DIFFICULTY = 4", "LEDGER_DIFFICULTY = 2"),
             ("RESULTS_DIR = './results_pqadmit_v4'", "RESULTS_DIR = './results_smoke_v4'")]
R = "results_smoke_v4"


def main(path):
    nb = json.load(open(path))
    cell = next(c for c in nb["cells"] if "RESULTS_DIR =" in "".join(c["source"]))
    s = "".join(cell["source"])
    for a, b in OVERRIDES:
        assert s.count(a) == 1, a
        s = s.replace(a, b)
    cell["source"] = s.splitlines(True)
    json.dump(nb, open("smoke_v4.ipynb", "w"), indent=1)
    n = nbformat.read("smoke_v4.ipynb", as_version=4)
    NotebookClient(n, timeout=7200, kernel_name="python3", resources={"metadata": {"path": "."}}).execute()
    nbformat.write(n, "smoke_v4_executed.ipynb")

    S = pd.read_csv(os.path.join(R, "run_summary.csv"))
    sub = pd.read_csv(os.path.join(R, "submissions.csv"))
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))

    check("28 runs (2 IID x 1 seed x 2 attack probs x 7 methods)", len(S) == 28)
    check("every ledger verifies", S.ledger_valid.all())
    dur = S[S.method.isin(["meta_base/sqlite", "meta_base/ledger"])]
    check("durable shared stores: no duplicate inclusion", (dur.duplicate_inclusions == 0).all())
    check("durable shared stores: no duplicate admission", (dur.duplicate_admissions == 0).all())
    check("durable shared stores: no malicious update included", (dur.malicious_included == 0).all())
    check("durable shared stores: nothing lost on restart", (dur.lost_on_restart == 0).all())
    loc = S[(S.method == "meta_base/local") & (S.attack_prob > 0)]
    check("per-gateway memory: duplicate inclusions occur", (loc.duplicate_inclusions > 0).any())
    n_hon = S.groupby(["iid", "seed", "attack_prob"]).apply(lambda d: (d.n_honest + d.n_honest_late).nunique())
    check("identical arrival trace for all methods", (n_hon == 1).all())
    att = sub[sub.attack_prob > 0]
    rate = att.groupby(["kind", "method"]).accepted.mean()

    def r(k, m):
        return rate.get((k, m), float("nan"))

    for k in ["tamper", "impersonation", "replay_dup", "replay_old", "relabel", "cross_job", "fork"]:
        if (k, "meta_base/sqlite") in rate:
            check(f"{k}: rejected by meta_base/sqlite and meta_base/ledger",
                  r(k, "meta_base/sqlite") == 0 and r(k, "meta_base/ledger") == 0)
    if ("fork", "meta_dup/local") in rate:
        check("fork: accepted by meta_dup (no base binding), rejected by meta_base",
              r("fork", "meta_dup/local") == 1 and r("fork", "meta_base/local") == 0)
    if ("relabel", "meta_dup/local") in rate:
        check("relabel: rejected by every meta_* method",
              all(r("relabel", m) == 0 for m in ["meta_dup/local", "meta_base/local", "meta_base/shared_mem",
                                                   "meta_base/sqlite", "meta_base/ledger"]))
    for k in ["replay_dup", "relabel", "cross_job"]:
        if (k, "digest_only/local") in rate:
            check(f"{k}: accepted by digest_only", r(k, "digest_only/local") == 1)
    check("multi_copy deduplicated by shared stores",
          r("multi_copy", "meta_base/sqlite") == 0 and r("multi_copy", "meta_base/shared_mem") == 0)
    check("honest on-time submissions accepted by every method",
          (sub[sub.kind == "honest"].groupby("method").accepted.mean() == 1).all())
    for f in ["T1_acceptance.csv", "T2_duplicates.csv", "T3_overhead.csv", "T4_accuracy.csv",
              "accuracy_vs_wallclock.png", "duplicates_by_method.png"]:
        check(f"output {f}", os.path.exists(os.path.join(R, f)))
    for name, ok in checks:
        print(("PASS " if ok else "FAIL ") + name)
    failed = [n_ for n_, ok in checks if not ok]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "FAIR-BFL+_PQadmit.ipynb")
