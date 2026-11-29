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
    RollStatus,
    Trustee,
    InvalidElectionStatus,
    VotingWindowNotStarted,
    VotingWindowEnded,
    PassesExceedEligible,
    BallotsExceedPasses,
    InvalidIssuerIndex,
    DuplicateIssuerSigner,
    InvalidIssuerKeyLength,
    InvalidPassSignatureLength,
    InvalidPassId,
    PassAlreadyUsed,
    InvalidPassSignature
} from "../src/ElectionTypes.sol";

/// @notice Adversarial security tests covering the four core invariants end-to-end
///         against Ballotra.sol: double voting, forged passes, voting after close,
///         and roll/ballot tampering after lock.
/// @dev Local Foundry runs mock QoreChain's Go precompile at 0x...0a01 via `vm.mockCall`.
contract SecurityAttacksTest is Test {
    Ballotra internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal attacker = makeAddr("attacker");

    address internal reg1 = makeAddr("reg1");
    address internal reg2 = makeAddr("reg2");
    address internal reg3 = makeAddr("reg3");

    address internal t0 = makeAddr("t0");
    address internal t1 = makeAddr("t1");
    address internal t2 = makeAddr("t2");

    bytes internal pk0;
    bytes internal pk1;
    bytes internal pk2;
    bytes internal roguePk;
    bytes internal sig0;
    bytes internal sig1;
    bytes internal sig2;
    bytes32[3] internal issuerHashes;

    bytes32 internal constant ROLL_ROOT = keccak256("security-roll-root-v1");

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new Ballotra(relayer);

        pk0 = _filledBytes(2592, 0x11);
        pk1 = _filledBytes(2592, 0x22);
        pk2 = _filledBytes(2592, 0x33);
        roguePk = _filledBytes(2592, 0x99);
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

    function _defaultConfig(string memory title)
        internal
        view
        returns (ElectionConfig memory cfg, uint64 openTime, uint64 closeTime)
    {
        openTime = uint64(block.timestamp + 1 hours);
        closeTime = uint64(block.timestamp + 25 hours);

        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](3);
        opts[0] = "Candidate A";
        opts[1] = "Candidate B";
        opts[2] = "Abstain";
        contests[0] = Contest({title: "President", maxChoices: 1, options: opts});

        cfg = ElectionConfig({
            title: title,
            openTime: openTime,
            closeTime: closeTime,
            organiser: organiser,
            contests: contests
        });
    }

    function _defaultRegistrars() internal view returns (Registrar[] memory regs) {
        regs = new Registrar[](3);
        regs[0] = Registrar({addr: reg1, pqcKeyHash: bytes32(0)});
        regs[1] = Registrar({addr: reg2, pqcKeyHash: bytes32(0)});
        regs[2] = Registrar({addr: reg3, pqcKeyHash: bytes32(0)});
    }

    function _defaultTrustees() internal view returns (Trustee[3] memory trustees) {
        trustees = [
            Trustee({addr: t0, kemPubkey: _filledBytes(1568, 0x41)}),
            Trustee({addr: t1, kemPubkey: _filledBytes(1568, 0x42)}),
            Trustee({addr: t2, kemPubkey: _filledBytes(1568, 0x43)})
        ];
    }

    function _createDraftElection(string memory title)
        internal
        returns (bytes32 id, uint64 openTime, uint64 closeTime)
    {
        ElectionConfig memory cfg;
        (cfg, openTime, closeTime) = _defaultConfig(title);
        vm.prank(organiser);
        id = ballotra.createElection(cfg);
    }

    function _lockElection(bytes32 id, uint32 eligible) internal {
        vm.startPrank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);
        ballotra.setIssuers(id, issuerHashes);
        ballotra.setTrustees(id, _defaultTrustees());
        ballotra.proposeRoll(id, ROLL_ROOT, eligible);
        vm.stopPrank();

        vm.prank(reg1);
        ballotra.approveRoll(id, ROLL_ROOT, eligible);
        vm.prank(reg2);
        ballotra.approveRoll(id, ROLL_ROOT, eligible);
    }

    function _openElection(string memory title, uint32 eligible, uint32 passesToIssue)
        internal
        returns (bytes32 id, uint64 openTime, uint64 closeTime)
    {
        (id, openTime, closeTime) = _createDraftElection(title);
        _lockElection(id, eligible);

        vm.prank(organiser);
        ballotra.openElection(id);

        if (passesToIssue > 0) {
            vm.prank(relayer);
            ballotra.recordPassesIssued(id, passesToIssue);
        }
    }

    function _mockPassVerify(bytes32 electionId, bytes32 passId, uint8 a, uint8 b, bool okA, bool okB)
        internal
        returns (PassProof memory proof)
    {
        bytes[3] memory pks = [pk0, pk1, pk2];
        bytes[3] memory sigs = [sig0, sig1, sig2];
        bytes memory msgBytes = ballotra.passMessage(electionId, passId);

        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pks[a], sigs[a], msgBytes),
            abi.encode(okA)
        );
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pks[b], sigs[b], msgBytes),
            abi.encode(okB)
        );

        proof = PassProof({
            signerIndices: [a, b],
            pubkeys: [pks[a], pks[b]],
            signatures: [sigs[a], sigs[b]]
        });
    }

    function _sampleBallot(bytes1 ctFill) internal pure returns (BallotPayload memory) {
        return BallotPayload({
            iv: _filledBytes(12, 0x05),
            ciphertext: _filledBytes(64, ctFill),
            sealedShares: [
                _filledBytes(1753, 0x61),
                _filledBytes(1753, 0x62),
                _filledBytes(1753, 0x63)
            ]
        });
    }

    // =========================================================================
    // 1. DOUBLE VOTE ATTACKS
    // =========================================================================

    function test_Attack_DoubleVote_SamePassDifferentIssuerPair() public {
        (bytes32 id, uint64 openTime,) = _openElection("Double Vote Pair", 10, 5);
        vm.warp(openTime);

        bytes32 passId = keccak256("pass-pair-swap");
        PassProof memory proof01 = _mockPassVerify(id, passId, 0, 1, true, true);
        PassProof memory proof12 = _mockPassVerify(id, passId, 1, 2, true, true);

        vm.prank(relayer);
        ballotra.castBallot(id, passId, proof01, _sampleBallot(0x41));

        // Even with a fresh valid 2-of-3 signature pair [1, 2], the same passId is rejected
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(PassAlreadyUsed.selector, id, passId));
        ballotra.castBallot(id, passId, proof12, _sampleBallot(0x41));

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 1);
    }

    function test_Attack_DoubleVote_SamePassDifferentPayload() public {
        (bytes32 id, uint64 openTime,) = _openElection("Double Vote Payload", 10, 5);
        vm.warp(openTime);

        bytes32 passId = keccak256("pass-revote");
        PassProof memory proof = _mockPassVerify(id, passId, 0, 2, true, true);
        BallotPayload memory firstBallot = _sampleBallot(0x10);
        BallotPayload memory secondBallot = _sampleBallot(0x20);

        vm.prank(relayer);
        (bytes32 receipt1,) = ballotra.castBallot(id, passId, proof, firstBallot);
        BallotReceipt memory storedBefore = ballotra.getBallotReceipt(id, receipt1);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PassAlreadyUsed.selector, id, passId));
        ballotra.castBallot(id, passId, proof, secondBallot);

        BallotReceipt memory storedAfter = ballotra.getBallotReceipt(id, receipt1);
        assertEq(storedAfter.ballotIndex, storedBefore.ballotIndex);
        assertEq(storedAfter.payloadHash, storedBefore.payloadHash);
        assertEq(ballotra.getPublicCounters(id).ballotsCast, 1);
    }

    function test_Attack_DoubleVote_CrossElectionReplay() public {
        (bytes32 idA, uint64 openA,) = _openElection("Election A", 10, 2);
        (bytes32 idB,,) = _openElection("Election B", 10, 2);
        vm.warp(openA);

        bytes32 passId = keccak256("cross-election-pass");
        PassProof memory proofA = _mockPassVerify(idA, passId, 0, 2, true, true);
        // On Election B, passMessage(idB, passId) differs, so pqcVerify returns false
        _mockPassVerify(idB, passId, 0, 2, false, false);

        vm.prank(relayer);
        ballotra.castBallot(idA, passId, proofA, _sampleBallot(0x31));

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(0)));
        ballotra.castBallot(idB, passId, proofA, _sampleBallot(0x31));

        assertEq(ballotra.getPublicCounters(idA).ballotsCast, 1);
        assertEq(ballotra.getPublicCounters(idB).ballotsCast, 0);
        assertFalse(ballotra.isPassUsed(idB, passId));
    }

    function test_Attack_DoubleVote_ExceedingEligibleCap() public {
        (bytes32 id, uint64 openTime,) = _openElection("Eligible Cap", 2, 2);
        vm.warp(openTime);

        bytes32 p1 = keccak256("cap-1");
        bytes32 p2 = keccak256("cap-2");
        bytes32 p3 = keccak256("cap-3");

        vm.startPrank(relayer);
        ballotra.castBallot(id, p1, _mockPassVerify(id, p1, 0, 1, true, true), _sampleBallot(0x01));
        ballotra.castBallot(id, p2, _mockPassVerify(id, p2, 1, 2, true, true), _sampleBallot(0x02));

        // Relayer cannot issue pass #3 above eligible == 2
        vm.expectRevert(abi.encodeWithSelector(PassesExceedEligible.selector, id, uint64(3), uint32(2)));
        ballotra.recordPassesIssued(id, 1);

        // Extra ballot #3 rejected even with valid signatures
        PassProof memory proof3 = _mockPassVerify(id, p3, 0, 2, true, true);
        vm.expectRevert(abi.encodeWithSelector(BallotsExceedPasses.selector, id, uint32(2), uint32(2)));
        ballotra.castBallot(id, p3, proof3, _sampleBallot(0x03));
        vm.stopPrank();

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.eligible, 2);
        assertEq(c.passesIssued, 2);
        assertEq(c.ballotsCast, 2);
    }

    // =========================================================================
    // 2. FORGED PASS ATTACKS (DIRECTLY VIA castBallot)
    // =========================================================================

    function test_Attack_ForgedPass_RogueIssuerKey() public {
        (bytes32 id, uint64 openTime,) = _openElection("Rogue Key", 5, 2);
        vm.warp(openTime);

        bytes32 passId = keccak256("forged-rogue");
        bytes memory msgBytes = ballotra.passMessage(id, passId);
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", roguePk, sig0, msgBytes),
            abi.encode(true)
        );
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk2, sig2, msgBytes),
            abi.encode(true)
        );

        PassProof memory rogueProof = PassProof({
            signerIndices: [uint8(0), uint8(2)],
            pubkeys: [roguePk, pk2],
            signatures: [sig0, sig2]
        });

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(0)));
        ballotra.castBallot(id, passId, rogueProof, _sampleBallot(0x77));

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_Attack_ForgedPass_SingleIssuerAndDuplicateIndex() public {
        (bytes32 id, uint64 openTime,) = _openElection("Dup Index", 5, 2);
        vm.warp(openTime);

        bytes32 passId = keccak256("forged-1of3");
        bytes memory msgBytes = ballotra.passMessage(id, passId);
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk0, sig0, msgBytes),
            abi.encode(true)
        );

        PassProof memory dupProof = PassProof({
            signerIndices: [uint8(0), uint8(0)],
            pubkeys: [pk0, pk0],
            signatures: [sig0, sig0]
        });

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(DuplicateIssuerSigner.selector, uint8(0)));
        ballotra.castBallot(id, passId, dupProof, _sampleBallot(0x78));

        PassProof memory oobProof = PassProof({
            signerIndices: [uint8(0), uint8(3)],
            pubkeys: [pk0, pk2],
            signatures: [sig0, sig2]
        });
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidIssuerIndex.selector, uint8(3)));
        ballotra.castBallot(id, passId, oobProof, _sampleBallot(0x78));

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_Attack_ForgedPass_OneValidOneForgedSig() public {
        (bytes32 id, uint64 openTime,) = _openElection("One Forged Sig", 5, 2);
        vm.warp(openTime);

        bytes32 passId = keccak256("forged-half");
        PassProof memory halfForged = _mockPassVerify(id, passId, 0, 2, true, false);

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignature.selector, uint8(2)));
        ballotra.castBallot(id, passId, halfForged, _sampleBallot(0x79));

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_Attack_ForgedPass_ZeroIdAndBadLengths() public {
        (bytes32 id, uint64 openTime,) = _openElection("Bad Lengths", 5, 2);
        vm.warp(openTime);

        PassProof memory validShell = _mockPassVerify(id, keccak256("x"), 0, 1, true, true);
        BallotPayload memory ballot = _sampleBallot(0x7A);

        vm.prank(attacker);
        vm.expectRevert(InvalidPassId.selector);
        ballotra.castBallot(id, bytes32(0), validShell, ballot);

        bytes32 passId = keccak256("bad-len-pass");
        PassProof memory shortPk = PassProof({
            signerIndices: [uint8(0), uint8(1)],
            pubkeys: [_filledBytes(2591, 0x11), pk1],
            signatures: [sig0, sig1]
        });
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidIssuerKeyLength.selector, 2591));
        ballotra.castBallot(id, passId, shortPk, ballot);

        bytes memory msgBytes = ballotra.passMessage(id, passId);
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pk0, sig0, msgBytes),
            abi.encode(true)
        );
        PassProof memory longSig = PassProof({
            signerIndices: [uint8(0), uint8(1)],
            pubkeys: [pk0, pk1],
            signatures: [sig0, _filledBytes(4628, 0xB2)]
        });
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(InvalidPassSignatureLength.selector, 4628));
        ballotra.castBallot(id, passId, longSig, ballot);

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
    }

    // =========================================================================
    // 3. VOTE AFTER CLOSE & NON-OPEN STATES
    // =========================================================================

    function test_Attack_VoteAfterClose_AtAndPastCloseTime() public {
        (bytes32 id,, uint64 closeTime) = _openElection("Expired Window", 5, 2);
        bytes32 passId = keccak256("late-pass");
        PassProof memory proof = _mockPassVerify(id, passId, 0, 2, true, true);
        BallotPayload memory ballot = _sampleBallot(0x50);

        // Exact boundary closeTime
        vm.warp(closeTime);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, closeTime));
        ballotra.castBallot(id, passId, proof, ballot);

        // Well past closeTime, before close() is called
        uint64 wayAfter = closeTime + 1 days;
        vm.warp(wayAfter);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, wayAfter));
        ballotra.castBallot(id, passId, proof, ballot);

        assertEq(ballotra.getPublicCounters(id).ballotsCast, 0);
        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_Attack_VoteAfterClose_ClosedAutoClosedAndTallied() public {
        (bytes32 id,, uint64 closeTime) = _openElection("Closed & Tallied", 5, 2);
        bytes32 passId = keccak256("after-close-pass");
        PassProof memory proof = _mockPassVerify(id, passId, 0, 1, true, true);
        BallotPayload memory ballot = _sampleBallot(0x51);

        vm.warp(closeTime);

        // Trustee 0 unlocks -> auto-closes Open -> Closed
        vm.prank(t0);
        ballotra.publishTrusteeKey(id, 0, _filledBytes(32, 0x01));

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Closed, ElectionStatus.Open)
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // Trustee 1 unlocks & result is posted -> Tallied
        vm.prank(t1);
        ballotra.publishTrusteeKey(id, 1, _filledBytes(32, 0x02));

        uint32[][] memory tallies = new uint32[][](1);
        tallies[0] = new uint32[](3);
        vm.prank(organiser);
        ballotra.postResult(id, tallies, 0, keccak256("zero-votes-tally"));

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Tallied, ElectionStatus.Open)
        );
        ballotra.castBallot(id, passId, proof, ballot);

        assertFalse(ballotra.isPassUsed(id, passId));
    }

    function test_Attack_VoteInNonOpenStates() public {
        (bytes32 id, uint64 openTime,) = _createDraftElection("Non-Open States");
        bytes32 passId = keccak256("early-pass");
        PassProof memory proof = _mockPassVerify(id, passId, 0, 1, true, true);
        BallotPayload memory ballot = _sampleBallot(0x52);

        // Draft
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Draft, ElectionStatus.Open)
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // RollLocked
        _lockElection(id, 5);
        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 1);
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id,
                ElectionStatus.RollLocked,
                ElectionStatus.Open
            )
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // Open, but before openTime
        vm.prank(organiser);
        ballotra.openElection(id);
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowNotStarted.selector, id, openTime, uint64(block.timestamp))
        );
        ballotra.castBallot(id, passId, proof, ballot);

        // Cancelled election
        (bytes32 cancelledId,,) = _createDraftElection("Cancelled");
        _lockElection(cancelledId, 5);
        vm.prank(organiser);
        ballotra.cancelElection(cancelledId, "Aborted");
        PassProof memory cancelledProof = _mockPassVerify(cancelledId, passId, 0, 1, true, true);
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                cancelledId,
                ElectionStatus.Cancelled,
                ElectionStatus.Open
            )
        );
        ballotra.castBallot(cancelledId, passId, cancelledProof, ballot);
    }

    // =========================================================================
    // 4. ROLL CHANGE AFTER LOCK ATTACKS
    // =========================================================================

    function _assertLockedRollMutatorsRevert(
        bytes32 id,
        ElectionStatus currentStatus,
        uint64 origOpen,
        uint64 origClose
    ) internal {
        ElectionConfig memory alteredCfg;
        (alteredCfg,,) = _defaultConfig("Hijacked Election");
        alteredCfg.closeTime = origClose + 7 days;

        Registrar[] memory rogueRegs = new Registrar[](1);
        rogueRegs[0] = Registrar({addr: attacker, pqcKeyHash: bytes32(0)});

        bytes32 fakeRoot = keccak256("fake-padded-roll");

        // Attempt by both organiser and relayer
        address[2] memory actors = [organiser, relayer];
        for (uint256 i = 0; i < 2; i++) {
            vm.startPrank(actors[i]);

            vm.expectRevert(
                abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
            );
            ballotra.setRegistrars(id, rogueRegs, 1);

            vm.expectRevert(
                abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
            );
            ballotra.proposeRoll(id, fakeRoot, 99_999);

            vm.expectRevert(
                abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
            );
            ballotra.updateElectionDraft(id, alteredCfg);

            vm.stopPrank();
        }

        // Attempt extra approvals directly, via EIP-712, and via PQC
        vm.prank(reg3);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
        );
        ballotra.approveRoll(id, ROLL_ROOT, 10);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
        );
        ballotra.approveRollWithSig(id, ROLL_ROOT, 10, reg3, _filledBytes(65, 0x01));

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, currentStatus, ElectionStatus.Draft)
        );
        ballotra.approveRollWithPqc(id, ROLL_ROOT, 10, reg3, pk0, sig0);

        // Verify locked snapshot remained completely unchanged
        RollStatus memory rs = ballotra.getRollStatus(id);
        assertEq(rs.rollRoot, ROLL_ROOT);
        assertEq(rs.eligibleCount, 10);
        assertEq(rs.threshold, 2);
        assertTrue(rs.locked);
        assertEq(ballotra.getElection(id).openTime, origOpen);
        assertEq(ballotra.getElection(id).closeTime, origClose);
        assertEq(ballotra.getRegistrars(id).length, 3);
    }

    function test_Attack_RollChangeAfterLock_AcrossAllPostLockStates() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createDraftElection("Roll Lock Immutability");
        _lockElection(id, 10);

        // 1. RollLocked
        _assertLockedRollMutatorsRevert(id, ElectionStatus.RollLocked, openTime, closeTime);

        // 2. Open
        vm.prank(organiser);
        ballotra.openElection(id);
        _assertLockedRollMutatorsRevert(id, ElectionStatus.Open, openTime, closeTime);

        // 3. Closed
        vm.warp(closeTime);
        ballotra.close(id);
        _assertLockedRollMutatorsRevert(id, ElectionStatus.Closed, openTime, closeTime);

        // 4. Tallied
        vm.prank(t0);
        ballotra.publishTrusteeKey(id, 0, _filledBytes(32, 0x01));
        vm.prank(t2);
        ballotra.publishTrusteeKey(id, 2, _filledBytes(32, 0x03));

        uint32[][] memory tallies = new uint32[][](1);
        tallies[0] = new uint32[](3);
        vm.prank(organiser);
        ballotra.postResult(id, tallies, 0, keccak256("empty-tally"));

        _assertLockedRollMutatorsRevert(id, ElectionStatus.Tallied, openTime, closeTime);
    }

    function testFuzz_Attack_CannotMutateLockedRollOrReplayPass(
        bytes32 rogueRoot,
        uint32 inflatedEligible,
        bytes32 passId
    ) public {
        vm.assume(rogueRoot != bytes32(0));
        vm.assume(passId != bytes32(0));
        uint32 fakeCount = uint32(bound(inflatedEligible, 1, 1_000_000));

        (bytes32 id, uint64 openTime, uint64 closeTime) = _openElection("Fuzz Security", 5, 2);
        vm.warp(openTime);

        // Roll cannot be mutated even with fuzzed root/count
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Open, ElectionStatus.Draft)
        );
        ballotra.proposeRoll(id, rogueRoot, fakeCount);
        assertEq(ballotra.getRollStatus(id).rollRoot, ROLL_ROOT);
        assertEq(ballotra.getRollStatus(id).eligibleCount, 5);

        // Pass can be used once and never replayed (neither during Open nor after closeTime)
        PassProof memory proof = _mockPassVerify(id, passId, 0, 2, true, true);
        BallotPayload memory ballot = _sampleBallot(0x33);

        vm.prank(relayer);
        ballotra.castBallot(id, passId, proof, ballot);

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(PassAlreadyUsed.selector, id, passId));
        ballotra.castBallot(id, passId, proof, ballot);

        vm.warp(closeTime);
        bytes32 unusedPass = keccak256(abi.encode("unused", passId));
        PassProof memory unusedProof = _mockPassVerify(id, unusedPass, 0, 1, true, true);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, closeTime));
        ballotra.castBallot(id, unusedPass, unusedProof, ballot);
    }
}
