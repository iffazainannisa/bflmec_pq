#!/usr/bin/env python3
"""Estimate on-chain gas for the v4 admission runs (FAIR-BFL+_PQadmit.ipynb).

NEW FILE (v4). Combines two measured inputs:
  1. unit gas from Hardhat:   results/gas_v4_units_<fork>.csv, results/gas_v4_aggregation_<fork>.csv
     (produced by `npm run gas:v4` / `npm run gas:v4:osaka`)
  2. event counts from the notebook: <results_pqadmit_v4>/submissions.csv, aggregations.csv

Cost model per run (iid, seed, attack_prob, method), if that run's ledger were anchored on an EVM chain:
  register   = n_clients x gas_register_pk                       (one-time key enrolment)
  admit      = accepted submissions x gas_admit                  (signature in event log, or digest-only)
  dup_revert = submissions rejected as 'duplicate' x revert gas  (only if duplicates reach the chain;
                                                                  0 when the gateway filters them off-chain:
                                                                  see gas_run_offchain_dedup)
  aggregate  = sum over FedAvg steps of (base + per_id x n_included)   (linear fit of the measured points)
Signature verification itself stays off-chain (in the gateway); the contract only stores/logs.
ETH cost = gas x gas price; no price is assumed here.

Usage:
  python scripts/estimate_v4_gas.py ../results_pqadmit_v4 [--scheme ML-DSA-65] [--fork prague]
                                    [--n-clients 100] [--units-dir results]
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd

RUN_KEYS = ["iid", "seed", "attack_prob", "method"]


def load_units(units_dir, fork, scheme):
    units = pd.read_csv(os.path.join(units_dir, f"gas_v4_units_{fork}.csv"))
    row = units[units.scheme == scheme]
    if row.empty:
        sys.exit(f"scheme {scheme!r} not in units CSV; available: {list(units.scheme)}")
    row = row.iloc[0]
    agg = pd.read_csv(os.path.join(units_dir, f"gas_v4_aggregation_{fork}.csv"))
    # Linear fit gas = base + per_id * n over the measured points (n = 1..40).
    per_id, base = np.polyfit(agg.n_update_ids, agg.gas_record_aggregation, 1)
    resid = agg.gas_record_aggregation - (base + per_id * agg.n_update_ids)
    return row, float(base), float(per_id), float(np.abs(resid).max())


def estimate(results_dir, row, base, per_id, n_clients):
    sub = pd.read_csv(os.path.join(results_dir, "submissions.csv"))
    agg = pd.read_csv(os.path.join(results_dir, "aggregations.csv"))
    acc = sub[sub.accepted.astype(str) == "True"].groupby(RUN_KEYS).size().rename("n_accepted")
    dup = sub[sub.reason == "duplicate"].groupby(RUN_KEYS).size().rename("n_dup_rejected")
    a = agg.groupby(RUN_KEYS).agg(n_fedavg=("n_included", "size"), n_included=("n_included", "sum"),
                                  n_unique_included=("n_unique_included", "sum"))
    # ADD: accepted copies of an already-accepted digest = admissions paid for nothing.
    uniq = sub[sub.accepted.astype(str) == "True"].groupby(RUN_KEYS).digest.nunique().rename("n_unique_accepted")
    runs = pd.concat([acc, dup, a, uniq], axis=1).fillna(0).reset_index()
    runs["n_wasted_dup_admits"] = runs.n_accepted - runs.n_unique_accepted

    runs["gas_register"] = n_clients * int(row.gas_register_pk)
    # ADD: compact enrolment (keccak(pk) in storage, pk in log), measured as gas_register_pk_compact.
    if "gas_register_pk_compact" in row.index:
        runs["gas_register_compact"] = n_clients * int(row.gas_register_pk_compact)
    runs["gas_admit_sig"] = runs.n_accepted * int(row.gas_admit_sig_in_log)
    runs["gas_admit_digest"] = runs.n_accepted * int(row.gas_admit_digest_only)
    runs["gas_dup_revert_sig"] = runs.n_dup_rejected * int(row.gas_admit_duplicate_revert)
    runs["gas_aggregate"] = (runs.n_fedavg * base + runs.n_included * per_id).round()
    # Two headline totals (registration excluded: it is one-time, reported separately).
    runs["gas_run_sig"] = runs.gas_admit_sig + runs.gas_dup_revert_sig + runs.gas_aggregate
    runs["gas_run_digest"] = runs.gas_admit_digest + runs.gas_aggregate
    # ADD: gateway-side dedup (durable store rejects duplicates off-chain, so none reach the chain).
    # gas_run_sig above is the upper bound where duplicates are sent and reverted on-chain.
    runs["gas_run_offchain_dedup"] = runs.gas_admit_sig + runs.gas_aggregate
    runs["gas_per_unique_included"] = runs.gas_run_offchain_dedup / runs.n_unique_included.replace(0, np.nan)
    runs["gas_per_included_sig"] = runs.gas_run_sig / runs.n_included.replace(0, np.nan)
    runs["gas_per_fedavg_sig"] = runs.gas_run_sig / runs.n_fedavg.replace(0, np.nan)
    return runs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results_dir")
    ap.add_argument("--scheme", default="ML-DSA-65")
    ap.add_argument("--fork", default="prague")
    ap.add_argument("--n-clients", type=int, default=100)
    ap.add_argument("--units-dir", default=os.path.join(os.path.dirname(__file__), "..", "results"))
    args = ap.parse_args()

    row, base, per_id, max_resid = load_units(args.units_dir, args.fork, args.scheme)
    print(f"[units] {args.scheme} @ {args.fork}: register={row.gas_register_pk:,} "
          f"admit(sig in log)={row.gas_admit_sig_in_log:,} dup-revert={row.gas_admit_duplicate_revert:,} "
          f"admit(digest only)={row.gas_admit_digest_only:,}")
    print(f"[units] recordAggregation ~ {base:,.0f} + {per_id:,.1f} x n_ids (max fit residual {max_resid:.0f} gas)")

    runs = estimate(args.results_dir, row, base, per_id, args.n_clients)
    tag = f"{args.scheme.replace(' ', '_')}_{args.fork}"
    out_runs = os.path.join(args.results_dir, f"gas_v4_per_run_{tag}.csv")
    runs.to_csv(out_runs, index=False)

    cols = ["n_accepted", "n_dup_rejected", "n_wasted_dup_admits", "n_fedavg", "gas_run_sig", "gas_run_digest",
            "gas_run_offchain_dedup", "gas_per_included_sig", "gas_per_unique_included", "gas_per_fedavg_sig"]
    summ = runs.groupby(["iid", "attack_prob", "method"])[cols].agg(["mean", "std"]).round(0)
    summ.columns = [f"{c}_{s}" for c, s in summ.columns]
    out_summ = os.path.join(args.results_dir, f"gas_v4_summary_{tag}.csv")
    summ.to_csv(out_summ)
    print(f"[one-time] key registration for {args.n_clients} clients = {int(runs.gas_register.iloc[0]):,} gas")
    if "gas_register_compact" in runs:
        print(f"[one-time] compact registration (hash stored, key in log) = {int(runs.gas_register_compact.iloc[0]):,} gas")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(summ[["n_accepted_mean", "n_wasted_dup_admits_mean", "gas_run_offchain_dedup_mean",
                    "gas_run_sig_mean", "gas_run_digest_mean", "gas_per_unique_included_mean"]])
    print(f"wrote {out_runs}\nwrote {out_summ}")


if __name__ == "__main__":
    main()
