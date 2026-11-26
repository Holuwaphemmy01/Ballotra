# Ballotra

> Nobody in the middle. Every vote sealed, counted in public, and safe even against future quantum computers.

Ballotra is a post-quantum, **trust-minimized** voting platform on QoreChain, built for the
*Build Before Q-Day* hackathon. Voters cast their own vote from their own phone. No officer collects,
carries or types in anyone's vote.

**Status: Phase 0 (scaffold + feasibility spikes).** Nothing here is a working product yet.
This README will be rewritten as phases land; see [`docs/STATUS.md`](docs/STATUS.md) for what is
real and what is not.

## Repository layout

| Path | What | Phase |
| --- | --- | --- |
| `contracts/` | Solidity on QoreChain's EVM lane (Foundry). Scaffolded with `create-qorechain-dapp --template foundry` (Apache-2.0 template). | 1 |
| `backend/` | Rust (axum): OTP, WebAuthn, salted-hash roll, 2-of-3 ML-DSA pass issuing, gas relayer. | 2 |
| `web/` | Mobile-first PWA (voter), organiser console, trustee unlock, public results. | 3–4 |
| `packages/ballot-crypto/` | Shared browser crypto: AES-GCM ballot, Shamir 2-of-3, ML-KEM-1024 sealing (qoreseal). Also used by the public recount tool. | 3–4 |
| `spikes/` | Phase 0 feasibility spikes. Throwaway code, kept for the record. | 0 |
| `docs/` | Design notes, status, audit reports. | all |

## Licence

MIT — see [LICENSE](LICENSE).
