// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Interface as documented in qorechain-core docs/EVM_PRECOMPILES.md.
interface IQorePQC {
    function pqcVerify(bytes calldata pubkey, bytes calldata signature, bytes calldata message) external view returns (bool);
}

/// Phase 0 spike (b), on-chain half. NOT the product contract.
///
/// The work happens in the constructor so the whole check can run on the live testnet with
/// `eth_call` (no funds, no window): the call "deploys" this contract in a simulation and the
/// constructor returns its result as the would-be runtime code.
///
/// It rebuilds the pass message in Solidity (so the Rust and Solidity encodings must match),
/// then runs the 2-of-3 rule the real contract will use: count distinct issuer indices whose
/// ML-DSA-87 signature verifies through the pqcVerify precompile at 0x0A01.
contract PassProbe {
    IQorePQC constant PQC = IQorePQC(address(0x0A01));

    constructor(
        address ballotra,
        bytes32 electionId,
        bytes32 passId,
        bytes[3] memory issuerPubkeys,
        uint8[] memory signerIdx,
        bytes[] memory sigs
    ) {
        bytes memory message = abi.encodePacked("BALLOTRA_PASS_V0", block.chainid, ballotra, electionId, passId);
        uint256 gasStart = gasleft();
        uint256 valid;
        uint256 seen; // bitmap: each issuer counted once
        for (uint256 i = 0; i < sigs.length; i++) {
            uint8 idx = signerIdx[i];
            require(idx < 3, "bad issuer index");
            if (seen & (1 << idx) != 0) continue;
            if (PQC.pqcVerify(issuerPubkeys[idx], sigs[i], message)) {
                seen |= 1 << idx;
                valid++;
            }
        }
        uint256 gasUsed = gasStart - gasleft();
        bytes memory out = abi.encode(valid >= 2, valid, gasUsed, keccak256(message));
        assembly {
            return(add(out, 32), mload(out))
        }
    }
}
