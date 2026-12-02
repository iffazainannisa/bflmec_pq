// v4 unit gas under Osaka rules; avoids shell-specific env-var syntax (works on Windows too).
process.env.HARDFORK = "osaka";
await import("./measure-gas-v4.ts");
