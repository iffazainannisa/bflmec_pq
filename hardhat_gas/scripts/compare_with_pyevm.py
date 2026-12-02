"""Compare Hardhat gas (results/gas_hardhat_prague.csv) with py-evm gas from bflmec_pq.

Usage:  python scripts/compare_with_pyevm.py [path/to/py-evm gas.csv]
Default py-evm file: ../bflmec_pq/results/gas_overhead.csv
"""
import os
import sys

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
py = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "bflmec_pq", "results", "gas_overhead.csv")
hh = pd.read_csv(os.path.join(HERE, "..", "results", "gas_hardhat_prague.csv"))
pe = pd.read_csv(py)
cols = ["gas_register_pk", "gas_anchor_sig_in_log", "gas_anchor_sig_in_storage"]
m = pe[["scheme"] + cols].merge(hh[["scheme"] + cols], on="scheme", suffixes=("_pyevm_vyper", "_hardhat_solidity"))
for c in cols:
    a, b = m[f"{c}_pyevm_vyper"], m[f"{c}_hardhat_solidity"]
    m[f"{c}_diff_pct"] = ((b - a) / a.where(a != 0)).mul(100).round(2)
out = os.path.join(HERE, "..", "results", "gas_compare_pyevm_vs_hardhat.csv")
m.to_csv(out, index=False)
pd.set_option("display.width", 200)
print(m.to_string(index=False))
print("wrote", out)
