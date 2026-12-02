/**
 * Unit gas costs of the v4 admission protocol (contracts/UpdateLedgerV4.sol):
 *   - register a client's PQ public key (one-time)
 *   - admit an update (signature in the event log, or digest only with the signature off-chain)
 *   - a duplicate admission that reverts (what a second gateway pays when it submits the same update)
 *   - record an aggregation listing n update IDs (n = 1, 5, 10, 20, 40 -> base + per-ID cost)
 *
 *   npx hardhat run scripts/measure-gas-v4.ts            (Prague rules)
 *   npx hardhat run scripts/measure-gas-v4-osaka.ts      (Osaka rules)
 * Offline compiler fallback: USE_SOLCJS=1 npx hardhat run --no-compile scripts/measure-gas-v4.ts
 * Output: results/gas_v4_units_<fork>.csv and results/gas_v4_aggregation_<fork>.csv
 */
import { network } from "hardhat";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { encodeFunctionData, getContract, type Hex } from "viem";

const fork = (process.env.HARDFORK ?? "prague").toLowerCase();
const { viem } = await network.create(fork === "osaka" ? "hardhatOsaka" : "hardhatPrague");
const publicClient = await viem.getPublicClient();
const [wallet] = await viem.getWalletClients();

async function deploy(): Promise<any> {
  if (process.env.USE_SOLCJS !== "1") return viem.deployContract("UpdateLedgerV4");
  const require = createRequire(import.meta.url);
  const solc = require("solc");
  const input = {
    language: "Solidity",
    sources: { "UpdateLedgerV4.sol": { content: readFileSync("contracts/UpdateLedgerV4.sol", "utf8") } },
    settings: {
      evmVersion: fork === "osaka" ? "osaka" : "prague",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors ?? []).filter((e: any) => e.severity === "error");
  if (errors.length) throw new Error(errors.map((e: any) => e.formattedMessage).join("\n"));
  const c = out.contracts["UpdateLedgerV4.sol"].UpdateLedgerV4;
  const hash = await wallet.deployContract({ abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` });
  const r = await publicClient.waitForTransactionReceipt({ hash });
  return getContract({ address: r.contractAddress!, abi: c.abi, client: { public: publicClient, wallet } });
}

const ledger = await deploy();
const fixtures: { scheme: string; pk: string; sig: string }[] = JSON.parse(
  readFileSync("fixtures/pq_fixtures.json", "utf8"),
);
const hex = (s: string): Hex => `0x${s}` as Hex;
const r32 = (): Hex => `0x${randomBytes(32).toString("hex")}` as Hex;

async function receipt(hash: Hex) {
  return publicClient.waitForTransactionReceipt({ hash });
}
async function gasOk(hash: Hex): Promise<number> {
  const r = await receipt(hash);
  if (r.status !== "success") throw new Error(`unexpected revert ${hash}`);
  return Number(r.gasUsed);
}

// Hardhat raises on a reverting transaction but still mines it: read its hash from the latest block.
async function sendReverting(data: Hex): Promise<Hex> {
  try {
    return await wallet.sendTransaction({ to: ledger.address, data, gas: 2_000_000n });
  } catch {
    const block = await publicClient.getBlock({ blockTag: "latest" });
    return block.transactions[block.transactions.length - 1] as Hex;
  }
}

const job = r32();
let version = 1n;
const units: Record<string, string | number>[] = [];
for (const f of fixtures) {
  if (f.scheme.startsWith("no_signature")) continue;
  const client = r32();
  const gReg = await gasOk(await ledger.write.register([client, hex(f.pk)]));
  // V4b: compact enrolment (hash in storage, key in log) for a fresh client id.
  const gRegCompact = await gasOk(await ledger.write.registerCompact([r32(), hex(f.pk)]));
  const v = version++;
  const args = [job, client, v, r32(), r32(), hex(f.sig)];
  const gAdmit = await gasOk(await ledger.write.admit(args));
  // the same (job, client, version) again: reverts with Duplicate(); sent with a fixed gas limit
  const data = encodeFunctionData({ abi: ledger.abi, functionName: "admit", args });
  const dupR = await receipt(await sendReverting(data));
  if (dupR.status !== "reverted") throw new Error("duplicate admission did not revert");
  // digest-only anchoring: signature kept off-chain
  const client2 = r32();
  const args2 = [job, client2, version++, r32(), r32(), "0x"];
  const gDigestOnly = await gasOk(await ledger.write.admit(args2));
  const dupR2 = await receipt(await sendReverting(encodeFunctionData({ abi: ledger.abi, functionName: "admit", args: args2 })));
  if (dupR2.status !== "reverted") throw new Error("digest-only duplicate did not revert");
  units.push({
    scheme: f.scheme, pk_B: f.pk.length / 2, sig_B: f.sig.length / 2, hardfork: fork,
    gas_register_pk: gReg, gas_register_pk_compact: gRegCompact, gas_admit_sig_in_log: gAdmit,
    gas_admit_duplicate_revert: Number(dupR.gasUsed), gas_admit_digest_only: gDigestOnly,
    gas_admit_digest_only_duplicate_revert: Number(dupR2.gasUsed),
  });
}

const agg: Record<string, number | string>[] = [];
let aggVersion = 1n;
for (const n of [1, 5, 10, 20, 40]) {
  const ids = Array.from({ length: n }, () => r32());
  const g = await gasOk(await ledger.write.recordAggregation([job, aggVersion++, r32(), ids]));
  agg.push({ n_update_ids: n, gas_record_aggregation: g, hardfork: fork });
}

mkdirSync("results", { recursive: true });
const toCsv = (rows: Record<string, string | number>[]) =>
  [Object.keys(rows[0]).join(","), ...rows.map((r) => Object.values(r).join(","))].join("\n") + "\n";
writeFileSync(`results/gas_v4_units_${fork}.csv`, toCsv(units));
writeFileSync(`results/gas_v4_aggregation_${fork}.csv`, toCsv(agg));
console.table(units);
console.table(agg);
console.log(`wrote results/gas_v4_units_${fork}.csv and results/gas_v4_aggregation_${fork}.csv`);
