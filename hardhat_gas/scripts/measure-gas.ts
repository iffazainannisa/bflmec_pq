/**
 * Measure gas for registering a PQ public key and anchoring a signed FL update,
 * for ML-DSA-44/65/87, SLH-DSA-SHA2-128f and two references.
 *
 *   npx hardhat run scripts/measure-gas.ts                 (Prague rules, default)
 *   HARDFORK=osaka npx hardhat run scripts/measure-gas.ts  (Osaka rules)
 *
 * Offline fallback (if Hardhat cannot download solc): compile with solcjs from npm
 *   USE_SOLCJS=1 npx hardhat run --no-compile scripts/measure-gas.ts
 */
import { network } from "hardhat";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { getContract, type Hex } from "viem";

const fork = (process.env.HARDFORK ?? "prague").toLowerCase();
const netName = fork === "osaka" ? "hardhatOsaka" : "hardhatPrague";
const { viem } = await network.create(netName);
const publicClient = await viem.getPublicClient();
const [wallet] = await viem.getWalletClients();

async function deployLedger() {
  if (process.env.USE_SOLCJS !== "1") {
    return viem.deployContract("UpdateLedger");
  }
  // Offline path: same source, same compiler version and optimizer settings, compiled by solcjs.
  const require = createRequire(import.meta.url);
  const solc = require("solc");
  const input = {
    language: "Solidity",
    sources: { "UpdateLedger.sol": { content: readFileSync("contracts/UpdateLedger.sol", "utf8") } },
    settings: {
      evmVersion: fork === "osaka" ? "osaka" : "prague",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors ?? []).filter((e: any) => e.severity === "error");
  if (errors.length) throw new Error(errors.map((e: any) => e.formattedMessage).join("\n"));
  const c = out.contracts["UpdateLedger.sol"].UpdateLedger;
  const hash = await wallet.deployContract({ abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` });
  const rcpt = await publicClient.waitForTransactionReceipt({ hash });
  return getContract({ address: rcpt.contractAddress!, abi: c.abi, client: { public: publicClient, wallet } });
}

const ledger: any = await deployLedger();
const fixtures: { scheme: string; pk: string; sig: string }[] = JSON.parse(
  readFileSync("fixtures/pq_fixtures.json", "utf8"),
);

const hex = (b: Buffer | string): Hex => (typeof b === "string" ? `0x${b}` : `0x${b.toString("hex")}`) as Hex;
const r32 = () => hex(randomBytes(32));

async function gasOf(txHash: Hex): Promise<bigint> {
  const r = await publicClient.waitForTransactionReceipt({ hash: txHash });
  if (r.status !== "success") throw new Error(`transaction reverted: ${txHash}`);
  return r.gasUsed;
}

const rows: Record<string, string | number>[] = [];
for (const f of fixtures) {
  const client = r32();
  const pk = hex(f.pk);
  const sig = hex(f.sig);
  const gReg = f.pk.length ? await gasOf(await ledger.write.register([client, pk])) : 0n;
  const gEvt = await gasOf(await ledger.write.anchorEvent([client, 1n, r32(), r32(), sig]));
  const gSto = await gasOf(await ledger.write.anchorStorage([client, 2n, r32(), r32(), sig]));
  rows.push({
    scheme: f.scheme,
    pk_B: f.pk.length / 2,
    sig_B: f.sig.length / 2,
    tool: process.env.USE_SOLCJS === "1" ? "hardhat-edr+solcjs" : "hardhat-edr",
    hardfork: fork,
    gas_register_pk: Number(gReg),
    gas_anchor_sig_in_log: Number(gEvt),
    gas_anchor_sig_in_storage: Number(gSto),
  });
}

mkdirSync("results", { recursive: true });
const cols = Object.keys(rows[0]);
const csv = [cols.join(","), ...rows.map((r) => cols.map((c) => r[c]).join(","))].join("\n") + "\n";
const outPath = `results/gas_hardhat_${fork}.csv`;
writeFileSync(outPath, csv);
console.table(rows);
console.log(`wrote ${outPath}`);
