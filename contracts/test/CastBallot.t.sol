// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    BallotPayload,
    BallotReceipt,
    Contest,
    ElectionConfig,
    ElectionStatus,
    PassProof,
    PublicCounters,
    Registrar,
    Trustee,
    InvalidElectionStatus,
    VotingWindowNotStarted,
    VotingWindowEnded,
    BallotsExceedPasses,
    PassAlreadyUsed,
    InvalidBallotIvLength,
    InvalidCiphertextLength,
    InvalidSealedShareLength,
    ReceiptNotFound
} from "../src/ElectionTypes.sol";

contract CastBallotTest is Test {
    Ballotra internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal registrar = makeAddr("registrar");
    address internal voterProxy = makeAddr("voterProxy");

    bytes internal pk0;
    bytes internal pk1;
    bytes internal pk2;
    bytes internal sig0;
    bytes internal sig1;
    bytes internal sig2;
    bytes32[3] internal issuerHashes;

    bytes32 internal constant ROLL_ROOT = keccak256("cast-ballot-roll-v1");

    event BallotCast(
        bytes32 indexed electionId,
        uint32 indexed ballotIndex,
        bytes32 indexed receiptCode,
        bytes32 passId,
        bytes32 payloadHash,
        bytes iv,
        bytes ciphertext,
        bytes[3] sealedShares
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new Ballotra(relayer);

        pk0 = _filledBytes(2592, 0x11);
        pk1 = _filledBytes(2592, 0x22);
        pk2 = _filledBytes(2592, 0x33);
        sig0 = _filledBytes(4627, 0xA0);
        sig1 = _filledBytes(4627, 0xB0);
        sig2 = _filledBytes(4627, 0xC0);
        issuerHashes = [keccak256(pk0), keccak256(pk1), keccak256(pk2)];
    }

    function _filledBytes(uint256 len, bytes1 fill) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = fill;
        }
    }

    function _setupElection(uint32 eligible, uint32 passesToIssue)
        internal
        returns (bytes32 id, uint64 openTime, uint64 closeTime)
    {
        openTime = uint64(block.timestamp + 1 hours);
        closeTime = uint64(block.timestamp + 25 hours);

        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](2);
        opts[0] = "Ada";
        opts[1] = "Bola";
        contests[0] = Contest({title: "President", maxChoices: 1, options: opts});

        ElectionConfig memory cfg = ElectionConfig({
            title: "Ballot Casting Election",
            openTime: openTime,
            closeTime: closeTime,
            organiser: organiser,
            contests: contests
        });

        vm.prank(organiser);
        id = ballotra.createElection(cfg);

        Registrar[] memory regs = new Registrar[](1);
        regs[0] = Registrar({addr: registrar, pqcKeyHash: bytes32(0)});

        vm.startPrank(organiser);
        ballotra.setRegistrars(id, regs, 1);
        ballotra.setIssuers(id, issuerHashes);
        ballotra.setTrustees(id, [
            Trustee({addr: makeAddr("t0"), kemPubkey: _filledBytes(1568, 0x10)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: _filledBytes(1568, 0x20)}),
            Trustee({addr: makeAddr("t2"), kemPubkey: _filledBytes(1568, 0x30)})
        ]);
        ballotra.proposeRoll(id, ROLL_ROOT, eligible);
        vm.stopPrank();

        vm.prank(registrar);
        ballotra.approveRoll(id, ROLL_ROOT, eligible);

        vm.prank(organiser);
        ballotra.openElection(id);

        if (passesToIssue > 0) {
            vm.prank(relayer);
            ballotra.recordPassesIssued(id, passesToIssue);
        }
    }

    function _mockValidProof(bytes32 electionId, bytes32 passId, uint8 a, uint8 b)
        internal
        returns (PassProof memory proof)
    {
        bytes[3] memory pks = [pk0, pk1, pk2];
        bytes[3] memory sigs = [sig0, sig1, sig2];
        bytes memory msgBytes = ballotra.passMessage(electionId, passId);

        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pks[a], sigs[a], msgBytes),
            abi.encode(true)
        );
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pks[b], sigs[b], msgBytes),
            abi.encode(true)
        );

        proof = PassProof({
            signerIndices: [a, b],
            pubkeys: [pks[a], pks[b]],
            signatures: [sigs[a], sigs[b]]
        });
    }

    function _sampleBallot(uint256 shareLen, uint256 ctLen) internal pure returns (BallotPayload memory) {
        return BallotPayload({
            iv: _filledBytes(12, 0x09),
            ciphertext: _filledBytes(ctLen, 0x44),
            sealedShares: [
                _filledBytes(shareLen, 0x51),
                _filledBytes(shareLen, 0x52),
                _filledBytes(shareLen, 0x53)
            ]
        });
    }

    function test_CastBallotMlkemPayload() public {
        (bytes32 id, uint64 openTime,) = _setupElection(20, 5);
        vm.warp(openTime);

        bytes32 pass1 = keccak256("pass-1");
        PassProof memory proof1 = _mockValidProof(id, pass1, 0, 2);
        BallotPayload memory ballot1 = _sampleBallot(1721, 96);

        bytes32 expectedHash1 = keccak256(
            abi.encode(
                ballot1.iv,
                ballot1.ciphertext,
                ballot1.sealedShares[0],
                ballot1.sealedShares[1],
                ballot1.sealedShares[2]
            )
        );
        bytes32 expectedReceipt1 = keccak256(
            abi.encodePacked(
                "BALLOTRA_RECEIPT_V1",
                uint256(block.chainid),
                address(ballotra),
                id,
                pass1,
                expectedHash1,
                uint32(1)
            )
        );

        vm.prank(relayer);
        vm.expectEmit(true, true, true, true, address(ballotra));
        emit BallotCast(
            id,
            1,
            expectedReceipt1,
            pass1,
            expectedHash1,
            ballot1.iv,
            ballot1.ciphertext,
            ballot1.sealedShares
        );
        (bytes32 receipt1, uint32 idx1) = ballotra.castBallot(id, pass1, proof1, ballot1);

        assertEq(idx1, 1);
        assertEq(receipt1, expectedReceipt1);
        assertTrue(ballotra.isPassUsed(id, pass1));
        assertTrue(ballotra.hasReceipt(id, receipt1));

        BallotReceipt memory stored1 = ballotra.getBallotReceipt(id, receipt1);
        assertEq(stored1.ballotIndex, 1);
        assertEq(stored1.payloadHash, expectedHash1);

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.eligible, 20);
        assertEq(c.passesIssued, 5);
        assertEq(c.ballotsCast, 1);
        assertEq(c.uncastPasses, 4);
    }

    function test_CastBallotHybridPayloadPermissionless() public {
        (bytes32 id, uint64 openTime,) = _setupElection(20, 5);
        vm.warp(openTime);

        bytes32 pass1 = keccak256("pass-1");
        vm.prank(relayer);
        (bytes32 receipt1,) = ballotra.castBallot(
            id,
            pass1,
            _mockValidProof(id, pass1, 0, 2),
            _sampleBallot(1721, 96)
        );

        bytes32 pass2 = keccak256("pass-2");
        vm.prank(voterProxy);
        (bytes32 receipt2, uint32 idx2) = ballotra.castBallot(
            id,
            pass2,
            _mockValidProof(id, pass2, 1, 2),
            _sampleBallot(1753, 128)
        );

        assertEq(idx2, 2);
        assertTrue(receipt2 != receipt1);
        assertTrue(ballotra.hasReceipt(id, receipt2));
        assertEq(ballotra.getPublicCounters(id).ballotsCast, 2);
        assertEq(ballotra.getPublicCounters(id).uncastPasses, 3);
    }

    function test_DoubleVotePrevention() public {
        (bytes32 id, uint64 openTime,) = _setupElection(10, 4);
        vm.warp(openTime);

        bytes32 passId = keccak256("single-use-pass");
        PassProof memory proof = _mockValidProof(id, passId, 0, 1);
        BallotPayload memory ballot = _sampleBallot(1721, 64);

        vm.prank(relayer);
        ballotra.castBallot(id, passId, proof, ballot);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PassAlreadyUsed.selector, id, passId));
        ballotra.castBallot(id, passId, proof, ballot);

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 1);
    }

    function test_PassCapEnforcementDoesNotBurnPass() public {
        (bytes32 id, uint64 openTime,) = _setupElection(10, 1);
        vm.warp(openTime);

        bytes32 pass1 = keccak256("p1");
        PassProof memory proof1 = _mockValidProof(id, pass1, 0, 1);
        BallotPayload memory ballot = _sampleBallot(1721, 64);

        vm.prank(relayer);
        ballotra.castBallot(id, pass1, proof1, ballot);

        // Second pass exists off-chain, but passesIssued == 1
        bytes32 pass2 = keccak256("p2");
        PassProof memory proof2 = _mockValidProof(id, pass2, 0, 2);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(BallotsExceedPasses.selector, id, uint32(1), uint32(1)));
        ballotra.castBallot(id, pass2, proof2, ballot);

        assertFalse(ballotra.isPassUsed(id, pass2));
    }

    function test_VotingWindowAndStatusGuards() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _setupElection(10, 2);
        bytes32 passId = keccak256("window-pass");
        PassProof memory proof = _mockValidProof(id, passId, 0, 2);
        BallotPayload memory ballot = _sampleBallot(1753, 64);

        // Before openTime
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowNotStarted.selector, id, openTime, uint64(block.timestamp))
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // At/after closeTime
        vm.warp(closeTime);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, closeTime)
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // After close()
        ballotra.close(id);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Closed, ElectionStatus.Open)
        );
        ballotra.castBallot(id, passId, proof, ballot);

        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_PayloadValidationRevertsAndPreservesPass() public {
        (bytes32 id, uint64 openTime,) = _setupElection(10, 3);
        vm.warp(openTime);

        bytes32 passId = keccak256("payload-pass");
        PassProof memory proof = _mockValidProof(id, passId, 0, 1);

        // Invalid IV length (!= 12)
        BallotPayload memory badIv = _sampleBallot(1721, 64);
        badIv.iv = _filledBytes(16, 0x09);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidBallotIvLength.selector, 16));
        ballotra.castBallot(id, passId, proof, badIv);

        // Ciphertext too short (< 17)
        BallotPayload memory shortCt = _sampleBallot(1721, 16);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidCiphertextLength.selector, 16));
        ballotra.castBallot(id, passId, proof, shortCt);

        // Ciphertext too long (> 4096)
        BallotPayload memory longCt = _sampleBallot(1721, 4097);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidCiphertextLength.selector, 4097));
        ballotra.castBallot(id, passId, proof, longCt);

        // Sealed share too short (< 1600) on trustee 1
        BallotPayload memory shortShare = _sampleBallot(1721, 64);
        shortShare.sealedShares[1] = _filledBytes(1599, 0x52);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidSealedShareLength.selector, uint8(1), 1599));
        ballotra.castBallot(id, passId, proof, shortShare);

        // Sealed share too long (> 2048) on trustee 2
        BallotPayload memory longShare = _sampleBallot(1753, 64);
        longShare.sealedShares[2] = _filledBytes(2049, 0x53);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidSealedShareLength.selector, uint8(2), 2049));
        ballotra.castBallot(id, passId, proof, longShare);

        // Pass must remain unspent and ballotsCast == 0 after all validation reverts
        assertFalse(ballotra.isPassUsed(id, passId));
        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
    }

    function test_CastBallotChecksRunBeforePassAndEffects() public {
        (bytes32 id, uint64 openTime,) = _setupElection(10, 1);

        // Even before voting opens and with an unverified proof, payload check runs first under CEI.
        bytes32 passId = keccak256("cei-pass");
        PassProof memory unverifiedProof = PassProof({
            signerIndices: [uint8(0), uint8(1)],
            pubkeys: [pk0, pk1],
            signatures: [sig0, sig1]
        });
        BallotPayload memory badIv = _sampleBallot(1721, 64);
        badIv.iv = _filledBytes(8, 0x01);

        vm.expectRevert(abi.encodeWithSelector(InvalidBallotIvLength.selector, 8));
        ballotra.castBallot(id, passId, unverifiedProof, badIv);

        // Once open, a failing PQC precompile staticcall leaves pass unused and ballotsCast unchanged.
        vm.warp(openTime);
        BallotPayload memory goodBallot = _sampleBallot(1721, 64);
        bytes memory msgBytes = ballotra.passMessage(id, passId);
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk0, sig0, msgBytes),
            abi.encode(false)
        );
        vm.expectRevert();
        ballotra.castBallot(id, passId, unverifiedProof, goodBallot);

        assertFalse(ballotra.isPassUsed(id, passId));
        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
    }

    function test_UnknownReceiptReverts() public {
        (bytes32 id,,) = _setupElection(10, 1);
        bytes32 missing = keccak256("missing");

        assertFalse(ballotra.hasReceipt(id, missing));
        vm.expectRevert(abi.encodeWithSelector(ReceiptNotFound.selector, id, missing));
        ballotra.getBallotReceipt(id, missing);
    }

    function testFuzz_CastMultipleBallots(uint16 rawCtLen, uint16 rawShareLen, bytes32 passId) public {
        vm.assume(passId != bytes32(0));
        uint256 ctLen = bound(rawCtLen, 17, 512);
        uint256 shareLen = bound(rawShareLen, 1600, 2048);

        (bytes32 id, uint64 openTime,) = _setupElection(5, 2);
        vm.warp(openTime);

        PassProof memory proof = _mockValidProof(id, passId, 0, 2);
        BallotPayload memory ballot = _sampleBallot(shareLen, ctLen);

        vm.prank(relayer);
        (bytes32 receipt, uint32 idx) = ballotra.castBallot(id, passId, proof, ballot);

        assertEq(idx, 1);
        assertTrue(ballotra.hasReceipt(id, receipt));
        assertTrue(ballotra.isPassUsed(id, passId));
        assertEq(ballotra.getPublicCounters(id).ballotsCast, 1);
    }
}
