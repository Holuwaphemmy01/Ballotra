/**
 * verify-deploy.ts - verify a deployed Ballotra contract on QoreChain EVM and
 * confirm the deployer/relayer EVM authorisation window is scoped to it.
 *
 * Usage:
 *   tsx --env-file=.env scripts/verify-deploy.ts <contractAddress> [--smoke-tx]
 */
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, defineChain, getAddress, http, isAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { evmWindowStatus, qorechain, qorechainTestnet, toQorAddress } from "@qorechain/evm";
import { deriveUnifiedAccount, getNetwork } from "@qorechain/sdk";

const addrArg = process.argv[2];
if (!addrArg || !isAddress(addrArg)) {
  console.error("Usage: tsx --env-file=.env scripts/verify-deploy.ts <0xContractAddress> [--smoke-tx]");
  process.exit(1);
}
const contractAddr = getAddress(addrArg);
const runSmokeTx = process.argv.includes("--smoke-tx");

const netName = (process.env.QORE_NETWORK ?? "testnet") as "testnet" | "mainnet";
const sdkNet = getNetwork(netName);
const qorePreset = netName === "mainnet" ? qorechain : qorechainTestnet;
const rest = process.env.QORE_REST_URL?.trim() || sdkNet.endpoints.rest;
const evmRpc = process.env.QORE_EVM_RPC?.trim() || qorePreset.rpcUrls.default.http[0];
const chain = defineChain({
  id: qorePreset.id,
  name: qorePreset.name,
  nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
  rpcUrls: { default: { http: [evmRpc] } },
});

const mnemonic = process.env.QORE_MNEMONIC?.trim();
const privKey = (process.env.PRIVATE_KEY?.trim() ||
  (mnemonic ? (await deriveUnifiedAccount(mnemonic, 0)).privateKey : "")) as `0x${string}`;
if (!/^0x[0-9a-fA-F]{64}$/.test(privKey)) {
  throw new Error("Set QORE_MNEMONIC or PRIVATE_KEY in contracts/.env");
}
const account = privateKeyToAccount(privKey);
const deployerCosmos = toQorAddress(account.address);

const artifact = JSON.parse(
  readFileSync(new URL("../out/Ballotra.sol/Ballotra.json", import.meta.url), "utf8"),
) as { abi: readonly unknown[] };

const publicClient = createPublicClient({ chain, transport: http(evmRpc, { timeout: 60_000 }) });

const bytecode = await publicClient.getCode({ address: contractAddr });
if (!bytecode || bytecode === "0x") {
  throw new Error(`No bytecode deployed at ${contractAddr} on ${chain.name}`);
}

const [owner, relayerActive, count] = await Promise.all([
  publicClient.readContract({ address: contractAddr, abi: artifact.abi, functionName: "owner" }),
  publicClient.readContract({
    address: contractAddr,
    abi: artifact.abi,
    functionName: "isRelayer",
    args: [account.address],
  }),
  publicClient.readContract({ address: contractAddr, abi: artifact.abi, functionName: "electionCount" }),
]);

const w = await evmWindowStatus({ rest, address: deployerCosmos });
const scopedMatch =
  w.live &&
  w.allowedTargets.length === 1 &&
  w.allowedTargets[0].toLowerCase() === contractAddr.toLowerCase();

let smokeTxHash: string | undefined;
if (runSmokeTx) {
  if (!scopedMatch) {
    throw new Error("Refusing --smoke-tx: EVM window is not live and scoped exclusively to Ballotra");
  }
  const walletClient = createWalletClient({ account, chain, transport: http(evmRpc, { timeout: 60_000 }) });
  smokeTxHash = await walletClient.writeContract({
    address: contractAddr,
    abi: artifact.abi,
    functionName: "setRelayer",
    args: [account.address, true],
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash: smokeTxHash as `0x${string}` });
  if (receipt.status !== "success") {
    throw new Error(`Smoke transaction reverted: ${smokeTxHash}`);
  }
}

console.log(
  JSON.stringify(
    {
      network: sdkNet.chainId,
      evmChainId: chain.id,
      contractEvm: contractAddr,
      contractCosmos: toQorAddress(contractAddr),
      bytecodeBytes: (bytecode.length - 2) / 2,
      owner,
      deployer: account.address,
      deployerCosmos,
      deployerIsRelayer: relayerActive,
      electionCount: Number(count),
      window: {
        live: w.live,
        remainingBlocks: w.remainingBlocks.toString(),
        remainingTxs: w.remainingTxs.toString(),
        remainingUqor: w.remainingValue.toString(),
        allowedTargets: w.allowedTargets,
        scopedToBallotra: scopedMatch,
      },
      ...(smokeTxHash ? { smokeTxHash } : {}),
    },
    null,
    2,
  ),
);
