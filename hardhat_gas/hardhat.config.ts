import { defineConfig } from "hardhat/config";
import hardhatViem from "@nomicfoundation/hardhat-viem";

export default defineConfig({
  plugins: [hardhatViem],
  solidity: {
    version: "0.8.30",
    settings: { optimizer: { enabled: true, runs: 200 } },
  },
  networks: {
    // Same EVM rules as the py-evm measurement (bflmec_pq/bench_overhead.py)
    hardhatPrague: { type: "edr-simulated", chainType: "l1", hardfork: "prague" },
    // Newer rules (EIP-7825 caps a transaction at 2^24 gas)
    hardhatOsaka: { type: "edr-simulated", chainType: "l1", hardfork: "osaka" },
  },
});
