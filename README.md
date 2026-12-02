# bflmec_pq — context-bound PQ update authentication for FAIR-BFL+ / BFL-MEC

Put this folder in the root of the `Post-Quantum-Secure-Blockchained-Federated-Learning`
repository (next to `FAIR-BFL+.ipynb`, `clients.py`, `data/`).

```
pip install "pqcrypto>=1.0" vyper "eth-tester[py-evm]"   # vyper/eth-tester only for the gas measurement
python bflmec_pq/tests/test_pq_auth.py                     # 12 unit tests incl. the attack matrix
python bflmec_pq/bench_overhead.py --out bflmec_pq/results # crypto, message, block/PoW and EVM-gas overhead
jupyter notebook FAIR-BFL+_PQctx.ipynb                     # full FL experiment grid -> ./results_pqctx/*.csv
```

## Files
| File | Purpose |
|---|---|
| `pq_auth.py` | Digest of the full state dict (SHA3-256), per-client key registry (genesis block), FIPS 204/205 context `client‖round‖H(global)`, verifier with staleness window `tau` and bounded replay cache; baselines `LegacyAuth` (original notebook) and `HashOnlyAuth` (PQS-BFL style). |
| `attacks.py` | Attack scenarios: tamper (hidden by `str()` / visible), impersonation, replay (same round / old round / relabelled). |
| `bench_overhead.py` | Sizes, keygen/sign/verify time, digest vs `str()` time, block size and expected PoW time (3 PoW modes), EVM gas. |
| `contracts/UpdateLedger.vy` | Minimal Vyper contract used only to measure gas: register a PQ public key; anchor `(client, round) → digest` with the signature in the event log or in storage. |
| `tests/test_pq_auth.py` | Unit and regression tests. |

## Reading the numbers
* **Gas** is the cost *if* the ledger were an Ethereum-compatible chain (local py-evm, Prague rules, which include
  the EIP-7623 calldata floor). BFL-MEC's own Python PoW chain has no gas. Signatures are verified **off-chain**
  by edge nodes, as in BFL-MEC; on-chain ML-DSA/SLH-DSA verification is not measured.
* **PoW modes.** The original notebook calls `proof_of_work()` before `submit_transaction()`, so the nonce is mined
  over an empty list and does not commit to the block content (`original`). `full_str` mines over `str(transactions)`
  (cost grows with block size, matching the paper's analysis); `tx_root` mines over a SHA-256 root (fixed cost, still
  commits to the content). The experiment notebook defaults to `tx_root`.
* Timings depend on the machine and on the `pqcrypto` build; compare schemes measured on the same machine only.

## Assumptions
* One accepted update per client per global round (replay cache key = `(client, round)`).
* Key enrollment is trusted (genesis block); key revocation/rotation is out of scope.
