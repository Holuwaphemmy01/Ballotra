# Ballotra

> Nobody in the middle. Every vote sealed, counted in public, and safe even against future quantum computers.

Ballotra is a post-quantum, **trust-minimized** voting platform on QoreChain, built for the
*Build Before Q-Day* hackathon. Voters cast their own vote from their own phone. No officer collects,
carries or types in anyone's vote.

**Status: Phase 1 complete (`Ballotra.sol` tested, QCAI audited, and deployed to `qorechain-diana` testnet).** Backend (`backend/`) and frontend (`web/`) phases are next; see [`docs/STATUS.md`](docs/STATUS.md) for what is real and what is not.

## Testnet Deployment (`qorechain-diana`)

| Field | Value |
| --- | --- |
| Network | QoreChain Testnet (`qorechain-diana`, EVM Chain ID `9800`) |
| `Ballotra` Contract (EVM) | `0x8F20D8020820A3F008E5222522B48bb5865E8Bc3` |
| `Ballotra` Contract (Cosmos) | `qor13usdsqsgyz3lqz89ygjj9dytkkr9az7rrfrwm0` |
| Deployer / Owner / Initial Relayer | `0xDe687dB384aB06Ec71Af5fcc4c75937B52891CCE` (`qor1me58mvuy4vrwcud0tlxycavn0dfgj8xwy694ap`) |
| Deploy Tx | `0x7a4dac4915d1067b6f02d33b2caf6a49418034ec88991ce70269238539e80f1f` |
| Scoped EVM Window Tx | `53CA8BE8EDF0571BA64C94D7769A2F7F061944896C89E7A2B526FEBF37809714` (`allowedTargets: ["0x8f20d8020820a3f008e5222522b48bb5865e8bc3"]`) |
| Verification Smoke Tx (`setRelayer`) | `0x242096a1c0424fd0e65950c44b80b507fabf8f9e4739cde3f6dd3e6495e39429` |
| Runtime Bytecode Size | `20,885` B (EIP-170 limit: `24,576` B) |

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
