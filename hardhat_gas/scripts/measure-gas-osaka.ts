// Same measurement under Osaka rules; avoids shell-specific env-var syntax (works on Windows too).
process.env.HARDFORK = "osaka";
await import("./measure-gas.ts");
