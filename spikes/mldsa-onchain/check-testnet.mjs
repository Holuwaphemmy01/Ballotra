// Phase 0 spike (b), on-chain half. Talks to the LIVE QoreChain testnet (qorechain-diana).
//
// What is real: every call below goes to https://evm-testnet.qore.host and is executed by the
// chain's own pqcVerify precompile (0x...0a01). What it is NOT: a committed transaction.
// eth_call executes against current chain state but nothing is written to a block (and the
// docs say eth_call needs no EVM window). The committed-transaction proof is step 3 in
// README.md and needs a funded testnet account.
//
// Input: the JSON printed by the Rust signer (`signer/`), path given as argv[2].

import { readFileSync } from "node:fs";
import { createPublicClient, http, encodeFunctionData, decodeAbiParameters, encodeDeployData, toHex, hexToBytes, bytesToHex } from "viem";
import { mldsa87 } from "@qorechain/pqc";

const RPC = process.env.QORE_EVM_RPC ?? "https://evm-testnet.qore.host";
const REST = process.env.QORE_REST_URL ?? "https://api-testnet.qore.host";
const PQC_VERIFY = "0x0000000000000000000000000000000000000a01";

const v = JSON.parse(readFileSync(process.argv[2], "utf8"));
const probe = JSON.parse(readFileSync(new URL("./probe/out/PassProbe.sol/PassProbe.json", import.meta.url), "utf8"));

const client = createPublicClient({ transport: http(RPC, { timeout: 60_000, retryCount: 3 }) });
const ABI = [{ type: "function", name: "pqcVerify", stateMutability: "view",
  inputs: [{ name: "pubkey", type: "bytes" }, { name: "signature", type: "bytes" }, { name: "message", type: "bytes" }],
  outputs: [{ name: "valid", type: "bool" }] }];

const checks = [];
const metrics = {};
const check = (name, pass, detail) => { checks.push({ name, pass, detail }); console.log(`${pass ? "PASS" : "FAIL"}  ${name}${detail !== undefined ? `  (${detail})` : ""}`); };

function flip(hex, byteFromEnd = 10) {
  const b = hexToBytes(hex); b[b.length - byteFromEnd] ^= 0x01; return bytesToHex(b);
}

async function directVerify(pubkey, signature, message) {
  const data = encodeFunctionData({ abi: ABI, functionName: "pqcVerify", args: [pubkey, signature, message] });
  const ret = await client.call({ to: PQC_VERIFY, data });
  if (!ret.data || ret.data === "0x") return { available: false };
  const [valid] = decodeAbiParameters([{ type: "bool" }], ret.data);
  return { available: true, valid, inputBytes: (data.length - 2) / 2 };
}

async function probeCall(signerIdx, sigs, overrides = {}) {
  const args = [overrides.contract ?? v.contract, v.electionId, overrides.passId ?? v.passId, v.issuerPubkeys, signerIdx, sigs];
  const data = encodeDeployData({ abi: probe.abi, bytecode: probe.bytecode.object, args });
  const ret = await client.call({ data }); // no `to`: simulates a contract creation
  const [ok, valid, gasUsed, msgHash] = decodeAbiParameters(
    [{ type: "bool" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes32" }], ret.data);
  return { ok, valid: Number(valid), gasUsed: Number(gasUsed), msgHash, calldataBytes: (data.length - 2) / 2 };
}

// 0. Network facts, read live.
const chainId = await client.getChainId();
const block = await client.getBlockNumber();
const params = await (await fetch(`${REST}/cosmos/evm/vm/v1/params`)).json();
const active = params.params.active_static_precompiles;
metrics.chainId = chainId; metrics.block = Number(block); metrics.activePrecompiles = active;
check("connected to QoreChain testnet EVM (chain id 9800)", chainId === 9800, `block ${block}`);
check("pqcVerify 0x…0a01 is listed in active_static_precompiles", active.includes(PQC_VERIFY));
check("Rust signer bound the same chain id", v.chainId === chainId);

// 1. Cross-implementation: Rust signatures verify in QoreChain's TS library too.
const msg = hexToBytes(v.message);
check("Rust sig verifies in @qorechain/pqc (TS) — issuer1", mldsa87.verify(hexToBytes(v.issuerPubkeys[0]), msg, hexToBytes(v.signatures.issuer1)));
check("Rust sig verifies in @qorechain/pqc (TS) — issuer3", mldsa87.verify(hexToBytes(v.issuerPubkeys[2]), msg, hexToBytes(v.signatures.issuer3)));

// 2. Direct eth_call to the precompile.
const d1 = await directVerify(v.issuerPubkeys[0], v.signatures.issuer1, v.message);
check("precompile returns data (it is really there, not an empty account)", d1.available);
check("on-chain pqcVerify: valid Rust signature → true", d1.valid === true, `input ${d1.inputBytes} bytes`);
const d1h = await directVerify(v.issuerPubkeys[0], v.signatures.issuer1_hedged, v.message);
check("on-chain pqcVerify: hedged (randomised) signature → true", d1h.valid === true);
const d2 = await directVerify(v.issuerPubkeys[0], v.signatures.issuer1, flip(v.message, 1));
check("on-chain pqcVerify: one bit flipped in message → false", d2.available && d2.valid === false);
const d3 = await directVerify(v.issuerPubkeys[1], v.signatures.issuer1, v.message);
check("on-chain pqcVerify: wrong issuer key → false", d3.available && d3.valid === false);
const d4 = await directVerify(v.issuerPubkeys[0], flip(v.signatures.issuer1), v.message);
check("on-chain pqcVerify: tampered signature → false", d4.available && d4.valid === false);
const d5 = await directVerify(v.issuerPubkeys[0], v.signatures.issuer1.slice(0, -2), v.message);
check("on-chain pqcVerify: truncated signature → false (no revert)", d5.available && d5.valid === false);

// 3. Contract → precompile, the 2-of-3 rule, message rebuilt in Solidity.
const p1 = await probeCall([0, 2], [v.signatures.issuer1, v.signatures.issuer3]);
const localHash = (await import("viem")).keccak256(v.message);
check("Solidity rebuilds the exact message the Rust signer signed", p1.msgHash === localHash);
check("contract 2-of-3: issuers 1+3 → accepted", p1.ok && p1.valid === 2, `2 verifies = ${p1.gasUsed} gas in-EVM; calldata ${p1.calldataBytes} B`);
metrics.twoOfThreeVerifyGas = p1.gasUsed;
const p2 = await probeCall([0], [v.signatures.issuer1]);
check("contract 2-of-3: only 1 signature → rejected", !p2.ok && p2.valid === 1);
const p3 = await probeCall([0, 0], [v.signatures.issuer1, v.signatures.issuer1_hedged]);
check("contract 2-of-3: same issuer twice (two different valid sigs) → rejected", !p3.ok && p3.valid === 1);
const p4 = await probeCall([0, 1], [v.signatures.issuer1, v.signatures.issuer3]);
check("contract 2-of-3: issuer3's sig claimed as issuer2 → rejected", !p4.ok && p4.valid === 1);
const p5 = await probeCall([0, 2], [v.signatures.issuer1, v.signatures.issuer3], { passId: toHex(1n, { size: 32 }) });
check("contract 2-of-3: signatures replayed for another pass id → rejected", !p5.ok && p5.valid === 0);
const p6 = await probeCall([0, 2], [v.signatures.issuer1, v.signatures.issuer3], { contract: "0x000000000000000000000000000000000000dEaD" });
check("contract 2-of-3: signatures replayed to another contract → rejected", !p6.ok && p6.valid === 0);

// 4. Whole-call gas estimate for the probe (no funds needed for an estimate).
try {
  const data = encodeDeployData({ abi: probe.abi, bytecode: probe.bytecode.object,
    args: [v.contract, v.electionId, v.passId, v.issuerPubkeys, [0, 2], [v.signatures.issuer1, v.signatures.issuer3]] });
  metrics.probeTxGasEstimate = Number(await client.estimateGas({ data, account: "0x0000000000000000000000000000000000000001" }));
} catch (e) { metrics.probeTxGasEstimate = `estimate failed: ${e.shortMessage ?? e.message}`; }

const allPass = checks.every((c) => c.pass);
console.log(JSON.stringify({ spike: "b-mldsa-onchain", allPass, signer: v.impl, sizes: v.sizes, signerTiming: v.timing_ms, metrics }, null, 2));
process.exitCode = allPass ? 0 : 1;
