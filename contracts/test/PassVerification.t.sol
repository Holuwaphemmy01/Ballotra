// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    Contest,
    ElectionConfig,
    ElectionStatus,
    PassProof,
    Registrar,
    Trustee,
    Unauthorized,
    InvalidElectionStatus,
    IssuersNotConfigured,
    InvalidIssuerKeyHash,
    DuplicateIssuerKey,
    InvalidIssuerIndex,
    DuplicateIssuerSigner,
    InvalidIssuerKeyLength,
    InvalidPassSignatureLength,
    InvalidPassId,
    PassAlreadyUsed,
    InvalidPassSignature
} from "../src/ElectionTypes.sol";

/// @dev Test-only harness exposing internal `_consumePass` without adding
///      a standalone pass-burning entry point to production `Ballotra.sol`.
contract BallotraPassHarness is Ballotra {
    constructor(address initialRelayer) Ballotra(initialRelayer) {}

    function harnessConsumePass(
        bytes32 electionId,
        bytes32 passId,
        PassProof calldata proof
    ) external {
        _consumePass(electionId, passId, proof);
    }
}

contract PassVerificationTest is Test {
    BallotraPassHarness internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal registrar = makeAddr("registrar");
    address internal stranger = makeAddr("stranger");

    bytes internal pk0;
    bytes internal pk1;
    bytes internal pk2;
    bytes internal sig0;
    bytes internal sig1;
    bytes internal sig2;
    bytes32[3] internal issuerHashes;

    event IssuersConfigured(
        bytes32 indexed electionId,
        bytes32[3] issuerKeyHashes,
        address indexed actor
    );
    event PassConsumed(
        bytes32 indexed electionId,
        bytes32 indexed passId,
        uint8[2] signerIndices
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new BallotraPassHarness(relayer);

        pk0 = _filledBytes(2592, 0x01);
        pk1 = _filledBytes(2592, 0x02);
        pk2 = _filledBytes(2592, 0x03);
        sig0 = _filledBytes(4627, 0xA1);
        sig1 = _filledBytes(4627, 0xB2);
        sig2 = _filledBytes(4627, 0xC3);

        issuerHashes = [keccak256(pk0), keccak256(pk1), keccak256(pk2)];
    }

    function _filledBytes(uint256 len, bytes1 fill) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = fill;
        }
    }

    function _createElection(string memory title) internal returns (bytes32 id) {
        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](2);
        opts[0] = "Yes";
        opts[1] = "No";
        contests[0] = Contest({title: "Question", maxChoices: 1, options: opts});

        ElectionConfig memory cfg = ElectionConfig({
            title: title,
            openTime: uint64(block.timestamp + 1 hours),
            closeTime: uint64(block.timestamp + 25 hours),
            organiser: organiser,
            contests: contests
        });

        vm.prank(organiser);
        id = ballotra.createElection(cfg);
    }

    function _lockRoll(bytes32 id) internal {
        Registrar[] memory regs = new Registrar[](1);
        regs[0] = Registrar({addr: registrar, pqcKeyHash: bytes32(0)});
        bytes32 root = keccak256("pass-test-roll");

        vm.prank(organiser);
        ballotra.setRegistrars(id, regs, 1);

        vm.prank(organiser);
        ballotra.proposeRoll(id, root, 50);

        vm.prank(registrar);
        ballotra.approveRoll(id, root, 50);
    }

    function _mockPqc(bytes memory pk, bytes memory sig, bytes memory message, bool ok) internal {
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk, sig, message),
            abi.encode(ok)
        );
    }

    function test_SetIssuersValidationAndFreeze() public {
        bytes32 id = _createElection("Pass Issuer Test");
        _lockRoll(id);

        // Cannot open before issuers are configured
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(IssuersNotConfigured.selector, id));
        ballotra.openElection(id);

        // Unauthorized caller rejected
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.setIssuers(id, issuerHashes);

        // Zero key hash rejected
        vm.prank(organiser);
        vm.expectRevert(InvalidIssuerKeyHash.selector);
        ballotra.setIssuers(id, [bytes32(0), issuerHashes[1], issuerHashes[2]]);

        // Duplicate key hashes rejected (0==1, 0==2, 1==2)
        vm.startPrank(organiser);
        vm.expectRevert(abi.encodeWithSelector(DuplicateIssuerKey.selector, issuerHashes[0]));
        ballotra.setIssuers(id, [issuerHashes[0], issuerHashes[0], issuerHashes[2]]);

        vm.expectRevert(abi.encodeWithSelector(DuplicateIssuerKey.selector, issuerHashes[0]));
        ballotra.setIssuers(id, [issuerHashes[0], issuerHashes[1], issuerHashes[0]]);

        vm.expectRevert(abi.encodeWithSelector(DuplicateIssuerKey.selector, issuerHashes[1]));
        ballotra.setIssuers(id, [issuerHashes[0], issuerHashes[1], issuerHashes[1]]);

        // Valid setIssuers while RollLocked succeeds
        vm.expectEmit(true, true, false, true, address(ballotra));
        emit IssuersConfigured(id, issuerHashes, organiser);
        ballotra.setIssuers(id, issuerHashes);
        vm.stopPrank();

        assertTrue(ballotra.issuersConfigured(id));
        bytes32[3] memory stored = ballotra.getIssuers(id);
        assertEq(stored[0], issuerHashes[0]);
        assertEq(stored[1], issuerHashes[1]);
        assertEq(stored[2], issuerHashes[2]);

        // Configure trustees and open election, then issuers are frozen
        vm.startPrank(organiser);
        ballotra.setTrustees(id, [
            Trustee({addr: makeAddr("t0"), kemPubkey: _filledBytes(1568, 0x10)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: _filledBytes(1568, 0x20)}),
            Trustee({addr: makeAddr("t2"), kemPubkey: _filledBytes(1568, 0x30)})
        ]);
        ballotra.openElection(id);
        vm.stopPrank();

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Open, ElectionStatus.Draft)
        );
        ballotra.setIssuers(id, issuerHashes);
    }

    function test_PassMessageLayout() public {
        bytes32 id = _createElection("Message Layout");
        bytes32 passId = keccak256("pass-001");

        bytes memory expected = abi.encodePacked(
            "BALLOTRA_PASS_V1",
            uint256(block.chainid),
            address(ballotra),
            id,
            passId
        );
        bytes memory actual = ballotra.passMessage(id, passId);
        assertEq(actual.length, 132);
        assertEq(actual, expected);
    }

    function test_VerifyAndConsumeAllValidPairs() public {
        bytes32 id = _createElection("2-of-3 Pairs");
        vm.prank(relayer);
        ballotra.setIssuers(id, issuerHashes);

        bytes32[3] memory passes = [keccak256("p1"), keccak256("p2"), keccak256("p3")];
        uint8[2][3] memory pairs = [[uint8(0), uint8(1)], [uint8(0), uint8(2)], [uint8(1), uint8(2)]];
        bytes[3] memory pks = [pk0, pk1, pk2];
        bytes[3] memory sigs = [sig0, sig1, sig2];

        for (uint256 i = 0; i < 3; i++) {
            uint8 a = pairs[i][0];
            uint8 b = pairs[i][1];
            bytes memory msgBytes = ballotra.passMessage(id, passes[i]);
            _mockPqc(pks[a], sigs[a], msgBytes, true);
            _mockPqc(pks[b], sigs[b], msgBytes, true);

            PassProof memory proof = PassProof({
                signerIndices: [a, b],
                pubkeys: [pks[a], pks[b]],
                signatures: [sigs[a], sigs[b]]
            });

            assertFalse(ballotra.isPassUsed(id, passes[i]));
            assertTrue(ballotra.verifyPass(id, passes[i], proof));

            vm.expectEmit(true, true, false, true, address(ballotra));
            emit PassConsumed(id, passes[i], [a, b]);
            ballotra.harnessConsumePass(id, passes[i], proof);

            assertTrue(ballotra.isPassUsed(id, passes[i]));
            assertFalse(ballotra.verifyPass(id, passes[i], proof));

            vm.expectRevert(abi.encodeWithSelector(PassAlreadyUsed.selector, id, passes[i]));
            ballotra.harnessConsumePass(id, passes[i], proof);
        }
    }

    function test_VerifyAndConsumeNegativeCases() public {
        bytes32 id1 = _createElection("Negative Cases 1");
        bytes32 id2 = _createElection("Negative Cases 2");
        bytes32 passId = keccak256("pass-neg");

        PassProof memory validProof = PassProof({
            signerIndices: [uint8(0), uint8(2)],
            pubkeys: [pk0, pk2],
            signatures: [sig0, sig2]
        });

        // Issuers not configured yet
        assertFalse(ballotra.verifyPass(id1, passId, validProof));
        vm.expectRevert(abi.encodeWithSelector(IssuersNotConfigured.selector, id1));
        ballotra.harnessConsumePass(id1, passId, validProof);

        vm.prank(organiser);
        ballotra.setIssuers(id1, issuerHashes);
        vm.prank(organiser);
        ballotra.setIssuers(id2, issuerHashes);

        // Zero passId
        assertFalse(ballotra.verifyPass(id1, bytes32(0), validProof));
        vm.expectRevert(InvalidPassId.selector);
        ballotra.harnessConsumePass(id1, bytes32(0), validProof);

        // Out-of-range issuer index (>= 3)
        PassProof memory badIdx = PassProof({
            signerIndices: [uint8(0), uint8(3)],
            pubkeys: [pk0, pk2],
            signatures: [sig0, sig2]
        });
        assertFalse(ballotra.verifyPass(id1, passId, badIdx));
        vm.expectRevert(abi.encodeWithSelector(InvalidIssuerIndex.selector, uint8(3)));
        ballotra.harnessConsumePass(id1, passId, badIdx);

        // Duplicate issuer index
        PassProof memory dupIdx = PassProof({
            signerIndices: [uint8(1), uint8(1)],
            pubkeys: [pk1, pk1],
            signatures: [sig1, sig1]
        });
        assertFalse(ballotra.verifyPass(id1, passId, dupIdx));
        vm.expectRevert(abi.encodeWithSelector(DuplicateIssuerSigner.selector, uint8(1)));
        ballotra.harnessConsumePass(id1, passId, dupIdx);

        // Invalid pubkey length (!= 2592)
        PassProof memory shortPk = PassProof({
            signerIndices: [uint8(0), uint8(2)],
            pubkeys: [_filledBytes(100, 0x01), pk2],
            signatures: [sig0, sig2]
        });
        assertFalse(ballotra.verifyPass(id1, passId, shortPk));
        vm.expectRevert(abi.encodeWithSelector(InvalidIssuerKeyLength.selector, 100));
        ballotra.harnessConsumePass(id1, passId, shortPk);

        // Invalid signature length (!= 4627)
        PassProof memory shortSig = PassProof({
            signerIndices: [uint8(0), uint8(2)],
            pubkeys: [pk0, pk2],
            signatures: [sig0, _filledBytes(4626, 0xC3)]
        });
        bytes memory msg1 = ballotra.passMessage(id1, passId);
        _mockPqc(pk0, sig0, msg1, true);
        assertFalse(ballotra.verifyPass(id1, passId, shortSig));
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignatureLength.selector, 4626));
        ballotra.harnessConsumePass(id1, passId, shortSig);

        // Pubkey hash mismatch (pk1 passed under index 0)
        PassProof memory wrongPk = PassProof({
            signerIndices: [uint8(0), uint8(2)],
            pubkeys: [pk1, pk2],
            signatures: [sig0, sig2]
        });
        assertFalse(ballotra.verifyPass(id1, passId, wrongPk));
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(0)));
        ballotra.harnessConsumePass(id1, passId, wrongPk);

        // First signature valid, second signature rejected by pqcVerify
        _mockPqc(pk0, sig0, msg1, true);
        _mockPqc(pk2, sig2, msg1, false);
        assertFalse(ballotra.verifyPass(id1, passId, validProof));
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(2)));
        ballotra.harnessConsumePass(id1, passId, validProof);

        // Cross-election replay: valid on id1, rejected on id2 (where id2's message returns false)
        _mockPqc(pk2, sig2, msg1, true);
        bytes memory msg2 = ballotra.passMessage(id2, passId);
        _mockPqc(pk0, sig0, msg2, false);
        _mockPqc(pk2, sig2, msg2, false);
        assertTrue(ballotra.verifyPass(id1, passId, validProof));
        assertFalse(ballotra.verifyPass(id2, passId, validProof));
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(0)));
        ballotra.harnessConsumePass(id2, passId, validProof);
    }

    function testFuzz_PassVerificationPairsAndIds(uint8 pairChoice, bytes32 passId) public {
        vm.assume(passId != bytes32(0));
        uint8[2][3] memory pairs = [[uint8(0), uint8(1)], [uint8(0), uint8(2)], [uint8(1), uint8(2)]];
        uint8[2] memory pair = pairs[pairChoice % 3];
        bytes[3] memory pks = [pk0, pk1, pk2];
        bytes[3] memory sigs = [sig0, sig1, sig2];

        bytes32 id = _createElection("Fuzz Pass");
        vm.prank(organiser);
        ballotra.setIssuers(id, issuerHashes);

        bytes memory msgBytes = ballotra.passMessage(id, passId);
        _mockPqc(pks[pair[0]], sigs[pair[0]], msgBytes, true);
        _mockPqc(pks[pair[1]], sigs[pair[1]], msgBytes, true);

        PassProof memory proof = PassProof({
            signerIndices: pair,
            pubkeys: [pks[pair[0]], pks[pair[1]]],
            signatures: [sigs[pair[0]], sigs[pair[1]]]
        });

        assertTrue(ballotra.verifyPass(id, passId, proof));
        ballotra.harnessConsumePass(id, passId, proof);
        assertTrue(ballotra.isPassUsed(id, passId));
        assertFalse(ballotra.verifyPass(id, passId, proof));
    }
}
