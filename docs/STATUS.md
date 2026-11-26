# Ballotra status: what is real, what is not

Updated: 2026-11-26 (Phase 0).

## Phase 0: feasibility spikes

| Spike | Result | Real? |
| --- | --- | --- |
| (a) ML-KEM-1024 seal/unseal in the browser with `@qorechain/qoreseal` | **PASS** 18/18 checks in headless Microsoft Edge | Real crypto in a real browser. Trustee keys generated in the page for the test only. |
| (b) ML-DSA-87 signed off-chain → verified on testnet through `pqcVerify` | **PASS** 19/19 checks against the live `qorechain-diana` EVM | Real Rust signatures, real precompile, live chain, run via `eth_call`. A **committed** transaction is still pending, because the account needs testnet funds (see below). |

### Spike (a): what it proves
The full ballot path runs client-side: a per-ballot AES-256-GCM key (WebCrypto), Shamir 2-of-3
(`shamir-secret-sharing`, independently audited), and each share sealed to one trustee with
qoreseal. Every pair of trustees decrypts. A single trustee cannot. A trustee cannot open another
trustee's envelope. A tampered envelope, or an envelope moved to another pass (AAD binding), is
rejected. Tested in both qoreseal modes:

| Mode | Envelope per share | On-chain bytes per ballot | Voter-side time |
| --- | --- | --- | --- |
| `mlkem` (ML-KEM-1024 only, what the brief specifies) | 1,721 B | 5,234 B | ~68 ms |
| `hybrid` (ML-KEM-1024 + X25519, qoreseal's default) | 1,753 B | 5,330 B | ~35 ms |

### Spike (b): what it proves
- Rust `qorechain-pqc` 0.2.3 signatures (deterministic and hedged) verify on-chain, and also in
  QoreChain's TS library (cross-implementation).
- The precompile returns `false` (not a revert) for a flipped message bit, the wrong key, a tampered
  signature or a truncated signature.
- A Solidity contract rebuilds the exact pass message and enforces 2-of-3 distinct issuers. It
  rejects one signature, the same issuer twice, a signature under the wrong issuer index, and replay
  to another pass id or another contract.
- Gas: 2 verifications ≈ **181k gas** inside the EVM. The probe transaction as a whole estimated
  **771k gas** (it carried all three public keys in calldata).

### Not done yet in Phase 0
- **A committed on-chain transaction.** The testnet account below must be funded first, then:
  `pnpm window register` → `pnpm window open` → deploy a contract that verifies a pass in a real tx.
  - native: `qor1me58mvuy4vrwcud0tlxycavn0dfgj8xwy694ap`
  - EVM: `0xDe687dB384aB06Ec71Af5fcc4c75937B52891CCE`

## Where the docs disagreed with the brief or with each other

1. **Precompile activation.** `qorechain-core/docs/EVM_PRECOMPILES.md` (status 2026-10-25) says no
   QoreChain precompile is active on testnet. The live chain (`GET /cosmos/evm/vm/v1/params`) lists
   `0x…0901`, `0x…0C01`, `0x…0a01`, `0x…0a02` as active, which matches the newer `@qorechain/evm`
   README. The live chain wins.
2. **pqcVerify gas.** The brief says "~25k + 8 gas/byte". The docs agree, but the 8 gas/byte is on
   the *whole calldata* (selector included), so one verify is ~85k. A whole transaction is dominated
   by calldata for keys and signatures (~313k for a single-verify tx).
3. **Every EVM sender needs a registered ML-DSA-87 key and a live window**, including the relayer.
   A window lasts at most 17,280 blocks and 1,000 txs, so the relayer has to reopen it regularly.
   Opening one is a hybrid-signed native-lane tx: `@qorechain/sdk` supports it; the Rust
   `qorechain-sdk` crate exists but is not yet checked.
4. **No public faucet API.** The faucet is on the QoreChain dashboard only (manual claim).
5. **Fee floor.** `min_gas_multiplier` is 0.5: a tx pays for at least half its gas limit.
6. **qoreseal maturity.** Its README says the construction is "pending external review before 1.0".
   This goes in the README's honest-limits section.
