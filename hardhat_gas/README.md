# hardhat_gas — gas cost of PQ keys and signed FL updates (Hardhat 3 + Solidity)

Solidity port of `bflmec_pq/contracts/UpdateLedger.vy`, measured on Hardhat's local EVM
(EDR). Gives a second, independent measurement next to the py-evm/Vyper numbers in
`bflmec_pq/results/gas_overhead.csv`.

Signatures are verified **off-chain** by the edge nodes (as in BFL-MEC). The contract only
(1) registers a client's PQ public key and (2) anchors `(client, round) → update digest`
with the signature either in the event log (cheap) or in storage (expensive).
On-chain ML-DSA/SLH-DSA verification is not measured.

## Place it in the repository
```
<repo>/
├── bflmec_pq/          (needed by scripts/export_fixtures.py)
└── hardhat_gas/        (this folder)
```

## Run (Node.js ≥ 22)
```
cd hardhat_gas
npm install
python scripts/export_fixtures.py     # optional: new real keys/signatures -> fixtures/pq_fixtures.json
npx hardhat build                     # downloads solc 0.8.30 on first use
npm run gas                           # Prague rules -> results/gas_hardhat_prague.csv
npm run gas:osaka                     # Osaka rules  -> results/gas_hardhat_osaka.csv
python scripts/compare_with_pyevm.py  # side-by-side with the py-evm/Vyper numbers
```
No internet for the compiler download? Use the bundled solcjs (same version and optimizer):
PowerShell `$env:USE_SOLCJS=1; npx hardhat run --no-compile scripts/measure-gas.ts`,
bash `USE_SOLCJS=1 npx hardhat run --no-compile scripts/measure-gas.ts`.

## Columns
`gas_register_pk` – store one client's public key (one-time, genesis);
`gas_anchor_sig_in_log` – per update, signature in the event log;
`gas_anchor_sig_in_storage` – per update, signature in contract storage.
All values are `gasUsed` from transaction receipts and include the 21 000 base cost and calldata.

## Notes
* Gas depends only on bytes sent/stored, so fixtures use genuine ML-DSA/SLH-DSA outputs.
* Solidity and Vyper compile to different bytecode, so gas differs slightly (≈0.1–0.3 %) from py-evm.
* Osaka adds EIP-7825 (max 2^24 ≈ 16.8 M gas per transaction); the largest call here
  (SLH-DSA signature in storage, ≈12.2 M) still fits.

## v4: gas for replay-safe admission (FAIR-BFL+_PQadmit.ipynb)

New files: `contracts/UpdateLedgerV4.sol`, `scripts/measure-gas-v4.ts`, `scripts/measure-gas-v4-osaka.ts`,
`scripts/estimate_v4_gas.py`. Existing contracts/scripts are unchanged.

1. Measure unit gas (once):
   ```bash
   npm run gas:v4            # Prague  -> results/gas_v4_units_prague.csv, results/gas_v4_aggregation_prague.csv
   npm run gas:v4:osaka      # optional, Osaka
   # if the solc download is blocked: USE_SOLCJS=1 npx hardhat run --no-compile scripts/measure-gas-v4.ts
   ```
2. Combine with the notebook's event counts:
   ```bash
   python scripts/estimate_v4_gas.py ../results_pqadmit_v4 --scheme ML-DSA-65 --fork prague
   ```
   Writes `gas_v4_per_run_<scheme>_<fork>.csv` and `gas_v4_summary_<scheme>_<fork>.csv` into the results folder.

Model: register (one-time, n_clients x register) + accepted x admit + duplicate-rejected x revert
(only if duplicates reach the chain) + sum over FedAvg of (base + per_id x n_included).
Signatures are verified off-chain by the gateway; the contract stores the dedup key and logs the envelope.
`gas_run_digest` is the cheaper variant that anchors only the digest (signature kept off-chain).

### v4b additions
- `registerCompact(client, pk)`: stores only `keccak256(pk)` and emits the key in `KeyRegistered`
  (column `gas_register_pk_compact`). Verifiers read the key from the log and check its hash.
- `estimate_v4_gas.py` now also reports `gas_run_offchain_dedup` (duplicates rejected by the durable
  gateway store, never sent on-chain), `n_wasted_dup_admits` and `gas_per_unique_included`.
  `gas_run_sig` remains the upper bound where duplicates are sent and reverted on-chain.
