# Phase 0 spikes

Throwaway feasibility code, kept for the record. Not used by the product. Results: [docs/STATUS.md](../docs/STATUS.md).

## (a) `mlkem-browser/`: ML-KEM-1024 in the browser
```sh
cd spikes/mlkem-browser && npm install && npm run spike   # headless Edge/Chrome via playwright-core
npm run dev                                               # or open it in your own browser
```

## (b) `mldsa-onchain/`: ML-DSA-87 (Rust) → testnet pqcVerify
```sh
cd spikes/mldsa-onchain && npm install
(cd probe && forge build)
(cd signer && cargo run --release -q -- 9800 > ../out/vectors.json)   # create out/ first
node check-testnet.mjs out/vectors.json
```
Uses `eth_call` against the live testnet: real execution, but nothing is committed to a block.
The three issuer keys are generated fresh on every run, and their secret keys are never written.
