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
| `tests/smoke_notebook_v2.py` | v2: runs the notebook with a reduced CPU configuration and checks 15 invariants (e.g. impersonation fails on the signature, late honest update accepted iff delay ≤ τ, no replay accepted). Needs `nbclient ipykernel`. |

## v2 notebook outputs (`results_pqctx_v2/`)
`expA_*` detection and overhead over `SEEDS`; `expB_tau.csv/.png` staleness-window trade-off;
`expC_accuracy.csv/.png` accuracy vs. attack probability; `detection_n.csv` sample counts.
Only updates submitted in an aggregation round enter FedAvg (unchanged from the original notebook),
so attacks in other rounds are counted in the detection tables but do not affect accuracy.

## v3: accuracy settings
Accuracy is set by how many FedAvg steps happen, not by the signature scheme. With the original
`ROUND = 10, internal = 15` there are only 3 FedAvg steps (rounds 3, 6, 9) → ≈0.60.
`results/accuracy_sweep_cpu/accuracy_sweep_summary.csv` (CPU, seed 0, `auth_mode='none'`):
`internal = 10` aggregates every round (≈0.88 after 10 rounds, ≈0.94 after 30, ≈0.96 after 50).
`ACCUMULATE_UPDATES = True` (default False) keeps updates of non-aggregation rounds until the next
FedAvg (30 updates per step instead of 10); with 3 FedAvg steps the gain is small (0.60 → 0.63).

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

## v4: replay-safe admission across gateways (`admission.py`, `async_sim.py`, `FAIR-BFL+_PQadmit.ipynb`)
Question: is a signed update **fresh, eligible and counted at most once** when it arrives late, reaches two
gateways, or is retried after a verifier restart?

* `admission.py` — envelope `(job, client, version, base-model hash, digest, signature)`; policies
  `none`, `digest_only` (PQS-BFL-style signing ablation), `meta_dup` (+job/client/version, window τ, one update per
  (job, client, version)), `meta_base` (+base-model hash); stores `local` (per-gateway memory), `shared_mem`,
  `sqlite` (shared, durable: atomic `UNIQUE` insert, idempotent `claim_ready` under `BEGIN IMMEDIATE`),
  `ledger` (mempool + PoW block = finality; mined state survives restart).
* `async_sim.py` — buffered asynchronous FedAvg (aggregate when ≥ K admitted updates are ready; nothing admitted is
  discarded), two gateways, method-independent arrival traces with heterogeneous delays, multi-gateway copies,
  restarts + retries, and attacks (tamper, impersonation, replay_dup, replay_old, relabel, cross_job, fork).
  Every aggregation block lists exactly the included update IDs.
* `tests/test_admission.py` — 23 tests incl. two-process concurrency (SQLite admits once, per-process memory twice),
  two aggregators claiming concurrently (no row twice), restart semantics, ledger tamper detection, full scenario matrix.
* `tests/smoke_notebook_v4.py` — reduced notebook run + invariants.

Assumptions: payloads of admitted updates are kept in memory by every store (for the durable stores this stands for
durable payload storage such as disk or IPFS); one accepted update per client per model version; key enrollment is
trusted; signatures are verified off-chain. Authentication does not prove correct local training or stop poisoning
by an enrolled client.
