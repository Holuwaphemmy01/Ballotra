/**
 * new-account.ts - create a fresh TESTNET deployer/relayer account and store it in .env.
 *
 * - Generates a 24-word BIP-39 mnemonic with @qorechain/sdk and derives the unified account
 *   (secp256k1 for the EVM lane + ML-DSA-87 from the same mnemonic, as window.ts expects).
 * - Writes QORE_MNEMONIC and PRIVATE_KEY into contracts/.env (gitignored). Never prints them.
 * - Refuses to run if .env already holds a real key, so it can never overwrite one.
 * - Prints only the PUBLIC addresses, to fund from the QoreChain dashboard faucet.
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { generateMnemonic, deriveUnifiedAccount } from "@qorechain/sdk";

const ENV = new URL("../.env", import.meta.url);
const PLACEHOLDER = "0x" + "0".repeat(64);

const text = existsSync(ENV) ? readFileSync(ENV, "utf8") : "";
const get = (k: string) => text.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1]?.trim() ?? "";
if ((get("PRIVATE_KEY") && get("PRIVATE_KEY") !== PLACEHOLDER) || get("QORE_MNEMONIC")) {
  console.error("contracts/.env already has an account. Refusing to overwrite it.");
  process.exit(1);
}

const mnemonic = generateMnemonic(256);
const acc = await deriveUnifiedAccount(mnemonic, 0);

const set = (src: string, k: string, val: string) =>
  new RegExp(`^${k}=.*$`, "m").test(src) ? src.replace(new RegExp(`^${k}=.*$`, "m"), `${k}=${val}`) : `${src.trimEnd()}\n${k}=${val}\n`;
let out = set(text, "QORE_MNEMONIC", mnemonic);
out = set(out, "PRIVATE_KEY", acc.privateKey);
out = set(out, "QORE_NETWORK", "testnet");
writeFileSync(ENV, out);

console.log("New TESTNET account written to contracts/.env (gitignored). Public addresses:");
console.log(`  native (fund this from the faucet): ${acc.cosmos}`);
console.log(`  EVM:                                ${acc.evm}`);
