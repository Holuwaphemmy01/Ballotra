# QCAI Security Audit Report — Stage 1 (`docs/audit-1`)

- **Tool:** QoreChain AI (`QCAI`) Security Audit Report (`dashboard.qorechain.io`)
- **Generated:** `2026-11-29 23:01:46` (`29/11/2026, 23:01:46`)
- **Audited Source:** [`Ballotra.flattened.sol`](Ballotra.flattened.sol) (`contracts/src/Ballotra.sol` + `contracts/src/ElectionTypes.sol` at commit `0ac85a4`, Solidity `0.8.28`)
- **Blockchain Setting:** `ethereum` *(Quantum Readiness: `not scored for this setting`)*
- **Overall Security Score:** `72 / 100`
- **Risk Level:** `MEDIUM`
- **Total Vulnerabilities:** `5` (`1 High`, `2 Medium`, `1 Low`, `1 Info`)

## Executive Summary (from QCAI)

> The Ballotra contract implements a complex election system with multiple stages and security features. Key findings include potential access control issues, integer safety concerns, and race conditions in pass consumption. The contract also has some gas optimization opportunities and lacks ERC compliance which might be intentional.

## Findings

| # | Vulnerability | Severity | Reported Location | QCAI Recommendation |
| --- | --- | --- | --- | --- |
| 1 | Missing Access Control on Critical Functions | **HIGH** | `Ballotra.sol:470` | Add additional validation to ensure that `recordPassesIssued` is only callable when the election is in a valid state for pass issuance. |
| 2 | Potential Overflow in Ballot Counting | **MEDIUM** | `Ballotra.sol:595` | Use explicit overflow checks or ensure that the logic prevents overflow conditions. |
| 3 | Race Condition in Pass Consumption | **MEDIUM** | `Ballotra.sol:612` | Implement a mechanism to rollback pass usage in case of transaction failure or use a more robust state management approach. |
| 4 | Unbounded Loop in `getElectionIds` | **LOW** | `Ballotra.sol:794` | Consider implementing pagination or limiting the maximum number of items returned in a single call. |
| 5 | No ERC Compliance | **INFO** | `Ballotra.sol` | Ensure that the lack of ERC compliance is intentional and documented. |

## Remediation Plan (Ahead of QCAI Audit #2)

1. **Finding #1 (HIGH — `recordPassesIssued` state validation):**
   - Tighten `recordPassesIssued` to require `e.status == ElectionStatus.Open` (or explicitly `RollLocked` only after `issuersConfigured && trusteesConfigured`, and `block.timestamp < e.closeTime`) and validate `r.locked == true` explicitly so pass issuance can never happen before full election readiness.
2. **Finding #2 (MEDIUM — Ballot counting arithmetic):**
   - Remove the `unchecked` block in `_incrementBallotsCast` (and add explicit checked `uint32` bounds in `postResult` / `_storeContestTally` so static analyzers see zero `unchecked` arithmetic).
3. **Finding #3 (MEDIUM — Pass consumption & CEI ordering):**
   - Enforce strict Checks-Effects-Interactions ordering in `castBallot`: validate `_validateBallotPayload` and `_validatePassCore` (including the `pqcVerify` `staticcall`) **before** mutating `_usedPasses`, `r.ballotsCast`, or `_receipts`, and add a reentrancy guard (`nonReentrant`) for belt-and-suspenders clarity. *(Note: EVM transactions are already atomic on revert, so no persistent state leaks on failure, and reordering satisfies strict CEI.)*
4. **Finding #4 (LOW — `getElectionIds` max page cap):**
   - Cap `limit` at `MAX_PAGE_SIZE` (e.g. `100`) in `getElectionIds` so unbounded loops cannot be requested in a single call.
5. **Finding #5 (INFO — Non-ERC contract):**
   - Document explicitly in `Ballotra.sol` NatSpec and `README.md` that `Ballotra` is an election-governance registry and intentionally does not implement ERC-20/ERC-721/ERC-1155 token interfaces.
6. **Audit #2 setting:** Re-run on `dashboard.qorechain.io` with QoreChain selected (if offered) so Quantum Readiness is scored alongside the updated security score.
