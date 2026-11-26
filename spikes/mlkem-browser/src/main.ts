// Phase 0 spike (a). Runs in the browser. REAL crypto, no mocks:
//   - AES-256-GCM via WebCrypto (crypto.subtle)
//   - Shamir 2-of-3 via `shamir-secret-sharing` (Privy; independently audited)
//   - ML-KEM-1024 sealing via @qorechain/qoreseal (mode "mlkem" = ML-KEM-1024 only)
// The trustee key pairs are generated here only for the spike. In the product each trustee
// generates their own key pair in their own browser and only the public key leaves it.

import { generateSealKeys, open, recipientOf, seal, parseEnvelope, type SealKeyPair, type SealMode } from "@qorechain/qoreseal";
import { split, combine } from "shamir-secret-sharing";

type Check = { name: string; pass: boolean; detail?: string };
const checks: Check[] = [];
const metrics: Record<string, number | string> = {};
const enc = new TextEncoder();
const dec = new TextDecoder();

function check(name: string, pass: boolean, detail?: string) {
  checks.push({ name, pass, detail });
}
async function throws(fn: () => unknown | Promise<unknown>): Promise<string | null> {
  try { await fn(); return null; } catch (e) { return (e as Error).message ?? String(e); }
}
function eq(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

const CHAIN_ID = "qorechain-diana";
const PURPOSE = "ballotra-share-v0";

async function run(mode: SealMode) {
  const t0 = performance.now();
  const trustees: SealKeyPair[] = [generateSealKeys(), generateSealKeys(), generateSealKeys()];
  metrics[`${mode}.keygen3_ms`] = +(performance.now() - t0).toFixed(1);

  // Context binding: what a ballot is for. The real contract will bind election id + pass id.
  const context = enc.encode("ballotra|election:demo-001|pass:0xabc123");
  const choices = enc.encode(JSON.stringify({ president: "cand-2", treasurer: "cand-5" }));

  // 1. Voter browser: random per-ballot AES key, encrypt choices.
  const t1 = performance.now();
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", aesKey));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ballotCt = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: context }, aesKey, choices));

  // 2. Shamir split the key 2-of-3.
  const shares = await split(rawKey, 3, 2);

  // 3. Seal share i to trustee i with ML-KEM-1024.
  const envelopes = shares.map((share, i) =>
    seal({ chainId: CHAIN_ID, purpose: PURPOSE, recipients: [recipientOf(trustees[i])], plaintext: share, aad: context, mode }),
  );
  metrics[`${mode}.voter_side_ms`] = +(performance.now() - t1).toFixed(1);
  metrics[`${mode}.share_bytes`] = shares[0].length;
  metrics[`${mode}.envelope_bytes_each`] = envelopes[0].length;
  metrics[`${mode}.ballot_ct_bytes`] = ballotCt.length;
  metrics[`${mode}.onchain_payload_bytes`] = ballotCt.length + iv.length + envelopes.reduce((n, e) => n + e.length, 0);
  check(`${mode}: envelope mode recorded as "${mode}"`, parseEnvelope(envelopes[0]).mode === mode);

  // 4. Trustees unseal; every pair of trustees recovers the key and the ballot.
  const t2 = performance.now();
  const opened = envelopes.map((env, i) => open({ chainId: CHAIN_ID, purpose: PURPOSE, envelope: env, keys: trustees[i], aad: context }));
  metrics[`${mode}.unseal3_ms`] = +(performance.now() - t2).toFixed(1);
  check(`${mode}: each trustee recovers exactly their share`, opened.every((s, i) => eq(s, shares[i])));

  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    const k = await combine([opened[a], opened[b]]);
    const key = await crypto.subtle.importKey("raw", k, "AES-GCM", false, ["decrypt"]);
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: context }, key, ballotCt));
    check(`${mode}: trustees ${a + 1}+${b + 1} decrypt the ballot`, dec.decode(pt) === dec.decode(choices), dec.decode(pt));
  }

  // 5. Negative cases.
  // One share alone must not give the key.
  const lone = await throws(async () => {
    const k = await combine([opened[0]]);
    const key = await crypto.subtle.importKey("raw", k, "AES-GCM", false, ["decrypt"]);
    await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: context }, key, ballotCt);
  });
  check(`${mode}: a single trustee cannot decrypt`, lone !== null, lone ?? "decrypted with one share!");

  const wrongTrustee = await throws(() => open({ chainId: CHAIN_ID, purpose: PURPOSE, envelope: envelopes[0], keys: trustees[1], aad: context }));
  check(`${mode}: trustee 2 cannot open trustee 1's envelope`, wrongTrustee !== null, wrongTrustee ?? "opened!");

  const tampered = envelopes[0].slice();
  tampered[tampered.length - 5] ^= 0x01;
  const tamper = await throws(() => open({ chainId: CHAIN_ID, purpose: PURPOSE, envelope: tampered, keys: trustees[0], aad: context }));
  check(`${mode}: a tampered envelope is rejected`, tamper !== null, tamper ?? "accepted!");

  const otherCtx = await throws(() => open({ chainId: CHAIN_ID, purpose: PURPOSE, envelope: envelopes[0], keys: trustees[0], aad: enc.encode("ballotra|election:demo-001|pass:0xOTHER") }));
  check(`${mode}: an envelope moved to another pass/ballot is rejected (AAD)`, otherCtx !== null, otherCtx ?? "accepted!");

  const otherPurpose = await throws(() => open({ chainId: CHAIN_ID, purpose: "chat", envelope: envelopes[0], keys: trustees[0], aad: context }));
  check(`${mode}: wrong purpose/domain is rejected`, otherPurpose !== null, otherPurpose ?? "accepted!");
}

async function main() {
  metrics.userAgent = navigator.userAgent;
  metrics.webcrypto = typeof crypto?.subtle?.encrypt === "function" ? "yes" : "no";
  await run("mlkem");
  await run("hybrid");
  const allPass = checks.every((c) => c.pass);
  const result = { spike: "a-mlkem-browser", allPass, checks, metrics };
  (window as unknown as { __SPIKE_RESULT__: unknown }).__SPIKE_RESULT__ = result;
  const status = document.getElementById("status")!;
  status.textContent = allPass ? `PASS: ${checks.length}/${checks.length} checks` : `FAIL: ${checks.filter((c) => !c.pass).length} failed`;
  status.className = allPass ? "pass" : "fail";
  document.getElementById("result")!.textContent = JSON.stringify(result, null, 2);
}

main().catch((e) => {
  (window as unknown as { __SPIKE_RESULT__: unknown }).__SPIKE_RESULT__ = { spike: "a-mlkem-browser", allPass: false, error: String(e?.stack ?? e) };
  document.getElementById("status")!.textContent = "ERROR: " + e;
});
