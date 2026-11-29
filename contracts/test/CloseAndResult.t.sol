// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    BallotPayload,
    Contest,
    ElectionConfig,
    ElectionResult,
    ElectionStatus,
    PassProof,
    Registrar,
    Trustee,
    TrusteeStatus,
    Unauthorized,
    InvalidAddress,
    InvalidElectionStatus,
    VotingWindowStillOpen,
    InvalidApprovalSignature,
    TrusteesNotConfigured,
    DuplicateTrustee,
    DuplicateTrusteeKey,
    InvalidTrusteePubkeyLength,
    InvalidTrusteeIndex,
    InvalidDecryptionKeyLength,
    TrusteeAlreadyUnlocked,
    TrusteesNotUnlocked,
    InvalidTallyContestCount,
    InvalidTallyOptionCount,
    TallyExceedsBallotsCast,
    InvalidBallotsExceedCast,
    ResultNotPosted
} from "../src/ElectionTypes.sol";

contract CloseAndResultTest is Test {
    Ballotra internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal registrar = makeAddr("registrar");
    address internal stranger = makeAddr("stranger");

    uint256 internal t0Pk = 0x7001;
    uint256 internal t1Pk = 0x7002;
    uint256 internal t2Pk = 0x7003;
    address internal t0;
    address internal t1;
    address internal t2;

    bytes internal issPk0;
    bytes internal issPk2;
    bytes internal issSig0;
    bytes internal issSig2;
    bytes32[3] internal issuerHashes;

    bytes32 internal constant ROLL_ROOT = keccak256("close-result-roll-v1");

    event TrusteesConfigured(
        bytes32 indexed electionId,
        address[3] addrs,
        bytes[3] kemPubkeys,
        address indexed actor
    );
    event TrusteeKeyPublished(
        bytes32 indexed electionId,
        uint8 indexed trusteeIndex,
        address indexed trustee,
        bytes decryptionKey,
        uint8 unlockedCount
    );
    event ResultPosted(
        bytes32 indexed electionId,
        uint32 ballotsCast,
        uint32 invalidBallots,
        bytes32 tallyDigest,
        address indexed actor
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new Ballotra(relayer);

        t0 = vm.addr(t0Pk);
        t1 = vm.addr(t1Pk);
        t2 = vm.addr(t2Pk);

        issPk0 = _filledBytes(2592, 0x01);
        bytes memory issPk1 = _filledBytes(2592, 0x02);
        issPk2 = _filledBytes(2592, 0x03);
        issSig0 = _filledBytes(4627, 0xA1);
        issSig2 = _filledBytes(4627, 0xC3);
        issuerHashes = [keccak256(issPk0), keccak256(issPk1), keccak256(issPk2)];
    }

    function _filledBytes(uint256 len, bytes1 fill) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = fill;
        }
    }

    function _defaultTrustees() internal view returns (Trustee[3] memory trustees) {
        trustees = [
            Trustee({addr: t0, kemPubkey: _filledBytes(1568, 0x11)}),
            Trustee({addr: t1, kemPubkey: _filledBytes(1600, 0x22)}),
            Trustee({addr: t2, kemPubkey: _filledBytes(1568, 0x33)})
        ];
    }

    function _createLockedElection() internal returns (bytes32 id, uint64 openTime, uint64 closeTime) {
        openTime = uint64(block.timestamp + 1 hours);
        closeTime = uint64(block.timestamp + 25 hours);

        Contest[] memory contests = new Contest[](2);
        string[] memory presOpts = new string[](3);
        presOpts[0] = "Ada";
        presOpts[1] = "Bola";
        presOpts[2] = "Abstain";
        contests[0] = Contest({title: "President", maxChoices: 1, options: presOpts});

        string[] memory boardOpts = new string[](3);
        boardOpts[0] = "Chidi";
        boardOpts[1] = "Zainab";
        boardOpts[2] = "Kemi";
        contests[1] = Contest({title: "Board (Pick 2)", maxChoices: 2, options: boardOpts});

        ElectionConfig memory cfg = ElectionConfig({
            title: "Close & Result Election",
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
        ballotra.proposeRoll(id, ROLL_ROOT, 10);
        vm.stopPrank();

        vm.prank(registrar);
        ballotra.approveRoll(id, ROLL_ROOT, 10);
    }

    function _castSampleVotes(bytes32 id, uint64 openTime, uint8 count) internal {
        vm.prank(organiser);
        ballotra.openElection(id);

        if (count > 0) {
            vm.prank(relayer);
            ballotra.recordPassesIssued(id, count);
        }

        vm.warp(openTime);

        BallotPayload memory ballot = BallotPayload({
            iv: _filledBytes(12, 0x07),
            ciphertext: _filledBytes(64, 0x55),
            sealedShares: [_filledBytes(1753, 0x61), _filledBytes(1753, 0x62), _filledBytes(1753, 0x63)]
        });

        for (uint8 i = 0; i < count; i++) {
            bytes32 passId = keccak256(abi.encode("close-pass", i));
            bytes memory msgBytes = ballotra.passMessage(id, passId);
            vm.mockCall(
                ballotra.PQC_VERIFY_PRECOMPILE(),
                abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", issPk0, issSig0, msgBytes),
                abi.encode(true)
            );
            vm.mockCall(
                ballotra.PQC_VERIFY_PRECOMPILE(),
                abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", issPk2, issSig2, msgBytes),
                abi.encode(true)
            );

            PassProof memory proof = PassProof({
                signerIndices: [uint8(0), uint8(2)],
                pubkeys: [issPk0, issPk2],
                signatures: [issSig0, issSig2]
            });

            vm.prank(relayer);
            ballotra.castBallot(id, passId, proof, ballot);
        }
    }

    function _signUnlock(uint256 pk, bytes32 id, uint8 idx, bytes memory key) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(ballotra.TRUSTEE_UNLOCK_TYPEHASH(), id, idx, keccak256(key))
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", ballotra.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _sampleTallies(uint32 p0, uint32 p1, uint32 p2, uint32 b0, uint32 b1, uint32 b2)
        internal
        pure
        returns (uint32[][] memory tallies)
    {
        tallies = new uint32[][](2);
        tallies[0] = new uint32[](3);
        tallies[0][0] = p0;
        tallies[0][1] = p1;
        tallies[0][2] = p2;

        tallies[1] = new uint32[](3);
        tallies[1][0] = b0;
        tallies[1][1] = b1;
        tallies[1][2] = b2;
    }

    function test_SetTrusteesValidationAndOpenGate() public {
        (bytes32 id,,) = _createLockedElection();

        // Cannot open before trustees are configured
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(TrusteesNotConfigured.selector, id));
        ballotra.openElection(id);

        Trustee[3] memory trustees = _defaultTrustees();

        // Unauthorized caller rejected
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.setTrustees(id, trustees);

        // Zero address rejected
        trustees[1].addr = address(0);
        vm.prank(organiser);
        vm.expectRevert(InvalidAddress.selector);
        ballotra.setTrustees(id, trustees);
        trustees = _defaultTrustees();

        // Invalid KEM pubkey length rejected
        trustees[0].kemPubkey = _filledBytes(1567, 0x11);
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidTrusteePubkeyLength.selector, 1567));
        ballotra.setTrustees(id, trustees);
        trustees = _defaultTrustees();

        // Duplicate trustee address rejected
        trustees[2].addr = t0;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(DuplicateTrustee.selector, t0));
        ballotra.setTrustees(id, trustees);
        trustees = _defaultTrustees();

        // Duplicate trustee KEM key rejected
        trustees[2].kemPubkey = trustees[0].kemPubkey;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(DuplicateTrusteeKey.selector, keccak256(trustees[0].kemPubkey)));
        ballotra.setTrustees(id, trustees);
        trustees = _defaultTrustees();

        // Valid setTrustees succeeds and emits TrusteesConfigured
        vm.prank(relayer);
        vm.expectEmit(true, true, false, false, address(ballotra));
        emit TrusteesConfigured(id, [t0, t1, t2], [trustees[0].kemPubkey, trustees[1].kemPubkey, trustees[2].kemPubkey], relayer);
        ballotra.setTrustees(id, trustees);

        TrusteeStatus memory ts = ballotra.getTrusteeStatus(id);
        assertTrue(ts.configured);
        assertEq(ts.unlockedCount, 0);
        assertEq(ts.addrs[0], t0);
        assertEq(ts.addrs[1], t1);
        assertEq(ts.addrs[2], t2);
        assertEq(ts.pubkeyHashes[1], keccak256(trustees[1].kemPubkey));

        // Open election, then trustees are frozen
        vm.prank(organiser);
        ballotra.openElection(id);

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Open, ElectionStatus.Draft)
        );
        ballotra.setTrustees(id, trustees);
    }

    function test_CloseOnlyAfterCloseTime() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createLockedElection();
        vm.prank(organiser);
        ballotra.setTrustees(id, _defaultTrustees());

        // Cannot close while RollLocked
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.RollLocked, ElectionStatus.Open)
        );
        ballotra.close(id);

        vm.prank(organiser);
        ballotra.openElection(id);
        vm.warp(openTime);

        // Cannot close before closeTime
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowStillOpen.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.close(id);

        // Permissionless close succeeds at closeTime, second close reverts
        vm.warp(closeTime);
        vm.prank(stranger);
        ballotra.close(id);
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Closed));

        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Closed, ElectionStatus.Open)
        );
        ballotra.close(id);
    }

    function test_PublishTrusteeKeyDirectAndAutoClose() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createLockedElection();
        vm.prank(organiser);
        ballotra.setTrustees(id, _defaultTrustees());
        _castSampleVotes(id, openTime, 3);

        bytes memory seed0 = _filledBytes(32, 0x91);

        // Trustee cannot publish key before closeTime
        vm.prank(t0);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowStillOpen.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.publishTrusteeKey(id, 0, seed0);

        vm.warp(closeTime);

        // Invalid index, unauthorized caller, and bad key length rejected
        vm.prank(t0);
        vm.expectRevert(abi.encodeWithSelector(InvalidTrusteeIndex.selector, uint8(3)));
        ballotra.publishTrusteeKey(id, 3, seed0);

        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.publishTrusteeKey(id, 0, seed0);

        vm.prank(t0);
        vm.expectRevert(abi.encodeWithSelector(InvalidDecryptionKeyLength.selector, 31));
        ballotra.publishTrusteeKey(id, 0, _filledBytes(31, 0x91));

        // Trustee 0 publishes 32-byte seed: auto-closes Open -> Closed!
        vm.prank(t0);
        vm.expectEmit(true, true, true, true, address(ballotra));
        emit TrusteeKeyPublished(id, 0, t0, seed0, 1);
        ballotra.publishTrusteeKey(id, 0, seed0);

        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Closed));
        assertEq(ballotra.getTrusteeStatus(id).unlockedCount, 1);

        // Duplicate unlock by trustee 0 rejected
        vm.prank(t0);
        vm.expectRevert(abi.encodeWithSelector(TrusteeAlreadyUnlocked.selector, id, uint8(0)));
        ballotra.publishTrusteeKey(id, 0, seed0);

        // Trustee 1 publishes 3168-byte ML-KEM SK, Trustee 2 publishes 3200-byte hybrid SK
        vm.prank(t1);
        ballotra.publishTrusteeKey(id, 1, _filledBytes(3168, 0x92));

        vm.prank(t2);
        ballotra.publishTrusteeKey(id, 2, _filledBytes(3200, 0x93));

        TrusteeStatus memory ts = ballotra.getTrusteeStatus(id);
        assertEq(ts.unlockedCount, 3);
        assertTrue(ts.unlocked[0] && ts.unlocked[1] && ts.unlocked[2]);
    }

    function test_PublishTrusteeKeyWithSigViaRelayer() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createLockedElection();
        vm.prank(organiser);
        ballotra.setTrustees(id, _defaultTrustees());
        _castSampleVotes(id, openTime, 2);

        vm.warp(closeTime);
        ballotra.close(id);

        bytes memory key0 = _filledBytes(32, 0x71);
        bytes memory key2 = _filledBytes(32, 0x73);

        // Signature from t1 claiming trusteeIndex 0 must fail
        bytes memory wrongSig = _signUnlock(t1Pk, id, 0, key0);
        vm.prank(relayer);
        vm.expectRevert(InvalidApprovalSignature.selector);
        ballotra.publishTrusteeKeyWithSig(id, 0, key0, wrongSig);

        // Valid signatures from t0 and t2 via relayer unlock 2-of-3
        vm.prank(relayer);
        ballotra.publishTrusteeKeyWithSig(id, 0, key0, _signUnlock(t0Pk, id, 0, key0));

        vm.prank(relayer);
        ballotra.publishTrusteeKeyWithSig(id, 2, key2, _signUnlock(t2Pk, id, 2, key2));

        assertEq(ballotra.getTrusteeStatus(id).unlockedCount, 2);
    }

    function test_PostResultGuardsAndFinalization() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createLockedElection();
        vm.prank(organiser);
        ballotra.setTrustees(id, _defaultTrustees());
        _castSampleVotes(id, openTime, 4);

        uint32[][] memory validTallies = _sampleTallies(2, 1, 1, 3, 3, 1);
        bytes32 digest = keccak256("canonical-recount-json-v1");

        // Querying before posting reverts
        vm.expectRevert(abi.encodeWithSelector(ResultNotPosted.selector, id));
        ballotra.getResult(id);

        vm.expectRevert(abi.encodeWithSelector(ResultNotPosted.selector, id));
        ballotra.getContestTally(id, 0);

        // Cannot post before closeTime
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowStillOpen.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.postResult(id, validTallies, 0, digest);

        vm.warp(closeTime);

        // Unauthorized caller rejected
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.postResult(id, validTallies, 0, digest);

        // Cannot post with 0 or 1 trustee unlocks
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(TrusteesNotUnlocked.selector, id, uint8(0)));
        ballotra.postResult(id, validTallies, 0, digest);

        vm.prank(t0);
        ballotra.publishTrusteeKey(id, 0, _filledBytes(32, 0x10));

        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(TrusteesNotUnlocked.selector, id, uint8(1)));
        ballotra.postResult(id, validTallies, 0, digest);

        // Unlock 2nd trustee
        vm.prank(t2);
        ballotra.publishTrusteeKey(id, 2, _filledBytes(32, 0x20));

        // Invalid ballots > ballotsCast (4) rejected
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidBallotsExceedCast.selector, uint32(5), uint32(4)));
        ballotra.postResult(id, validTallies, 5, digest);

        // Wrong contest array length rejected
        uint32[][] memory oneContest = new uint32[][](1);
        oneContest[0] = new uint32[](3);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidTallyContestCount.selector, 1, 2));
        ballotra.postResult(id, oneContest, 0, digest);

        // Wrong option array length rejected
        uint32[][] memory badOpts = new uint32[][](2);
        badOpts[0] = new uint32[](2);
        badOpts[1] = new uint32[](3);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(InvalidTallyOptionCount.selector, 0, 2, 3));
        ballotra.postResult(id, badOpts, 0, digest);

        // Sum > ballotsCast * maxChoices rejected (contest 0 maxChoices=1 -> max 4; contest 1 maxChoices=2 -> max 8)
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(TallyExceedsBallotsCast.selector, 0, 5, 4));
        ballotra.postResult(id, _sampleTallies(3, 2, 0, 3, 3, 1), 0, digest);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(TallyExceedsBallotsCast.selector, 1, 9, 8));
        ballotra.postResult(id, _sampleTallies(2, 1, 1, 4, 4, 1), 0, digest);

        // Valid postResult finalizes Tallied state
        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(ballotra));
        emit ResultPosted(id, 4, 0, digest, relayer);
        ballotra.postResult(id, validTallies, 0, digest);

        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Tallied));
        ElectionResult memory res = ballotra.getResult(id);
        assertTrue(res.posted);
        assertEq(res.ballotsCast, 4);
        assertEq(res.invalidBallots, 0);
        assertEq(res.tallyDigest, digest);
        assertEq(res.postedBy, relayer);

        uint32[] memory c0 = ballotra.getContestTally(id, 0);
        assertEq(c0[0], 2);
        assertEq(c0[1], 1);
        assertEq(c0[2], 1);

        uint32[] memory c1 = ballotra.getContestTally(id, 1);
        assertEq(c1[0], 3);
        assertEq(c1[1], 3);
        assertEq(c1[2], 1);

        // Cannot post result a second time
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Tallied, ElectionStatus.Closed)
        );
        ballotra.postResult(id, validTallies, 0, digest);
    }

    function testFuzz_PostResultValidTallies(uint8 rawBallots, uint8 rawInvalid, uint8 v0, uint8 v1) public {
        uint8 ballots = uint8(bound(rawBallots, 0, 10));
        uint32 invalid = uint32(bound(rawInvalid, 0, ballots));

        (bytes32 id, uint64 openTime, uint64 closeTime) = _createLockedElection();
        vm.prank(organiser);
        ballotra.setTrustees(id, _defaultTrustees());
        _castSampleVotes(id, openTime, ballots);

        vm.warp(closeTime);

        vm.prank(t0);
        ballotra.publishTrusteeKey(id, 0, _filledBytes(32, 0x01));
        vm.prank(t1);
        ballotra.publishTrusteeKey(id, 1, _filledBytes(32, 0x02));

        uint32 p0 = ballots == 0 ? 0 : uint32(v0 % (ballots + 1));
        uint32 p1 = ballots - p0;
        uint32 bMax = uint32(ballots) * 2;
        uint32 b0 = bMax == 0 ? 0 : uint32(v1 % (bMax + 1));
        uint32 b1 = bMax - b0;

        uint32[][] memory tallies = _sampleTallies(p0, p1, 0, b0, b1, 0);
        bytes32 digest = keccak256(abi.encode(ballots, invalid, p0, b0));

        vm.prank(organiser);
        ballotra.postResult(id, tallies, invalid, digest);

        ElectionResult memory res = ballotra.getResult(id);
        assertEq(res.ballotsCast, ballots);
        assertEq(res.invalidBallots, invalid);
        assertEq(ballotra.getContestTally(id, 0)[0], p0);
        assertEq(ballotra.getContestTally(id, 1)[0], b0);
    }
}
