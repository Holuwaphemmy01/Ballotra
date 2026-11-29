// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    Contest,
    ElectionConfig,
    ElectionStatus,
    PublicCounters,
    Registrar,
    Trustee,
    Unauthorized,
    ElectionNotFound,
    InvalidElectionStatus,
    VotingWindowEnded,
    InvalidPassDelta,
    PassesExceedEligible,
    BallotsExceedPasses,
    VotingWindowNotStarted,
    IssuersNotConfigured,
    TrusteesNotConfigured
} from "../src/ElectionTypes.sol";

/// @dev Test-only harness exposing internal `_incrementBallotsCast` without adding
///      an unauthenticated public entry point to production `Ballotra.sol`.
contract BallotraCounterHarness is Ballotra {
    constructor(address initialRelayer) Ballotra(initialRelayer) {}

    function harnessIncrementBallotsCast(bytes32 electionId) external returns (uint32) {
        return _incrementBallotsCast(electionId);
    }
}

contract PublicCountersTest is Test {
    BallotraCounterHarness internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal registrar = makeAddr("registrar");
    address internal stranger = makeAddr("stranger");

    bytes32 internal constant ROLL_ROOT = keccak256("counters-roll-v1");
    uint32 internal constant ELIGIBLE = 100;

    event PassesIssuedRecorded(
        bytes32 indexed electionId,
        uint32 delta,
        uint32 passesIssued,
        uint32 eligibleCount,
        address indexed actor
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new BallotraCounterHarness(relayer);
    }

    function _createDraftElection() internal returns (bytes32 id, uint64 openTime, uint64 closeTime) {
        openTime = uint64(block.timestamp + 1 hours);
        closeTime = uint64(block.timestamp + 25 hours);

        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](2);
        opts[0] = "Option A";
        opts[1] = "Option B";
        contests[0] = Contest({title: "Motion 1", maxChoices: 1, options: opts});

        ElectionConfig memory cfg = ElectionConfig({
            title: "Counters Test Election",
            openTime: openTime,
            closeTime: closeTime,
            organiser: organiser,
            contests: contests
        });

        vm.prank(organiser);
        id = ballotra.createElection(cfg);
    }

    function _lockRoll(bytes32 id, uint32 eligibleCount) internal {
        Registrar[] memory regs = new Registrar[](1);
        regs[0] = Registrar({addr: registrar, pqcKeyHash: bytes32(0)});

        vm.prank(organiser);
        ballotra.setRegistrars(id, regs, 1);

        vm.prank(organiser);
        ballotra.setIssuers(id, [keccak256("iss-0"), keccak256("iss-1"), keccak256("iss-2")]);

        vm.prank(organiser);
        ballotra.setTrustees(id, [
            Trustee({addr: makeAddr("t0"), kemPubkey: new bytes(1568)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: abi.encodePacked(uint8(1), new bytes(1567))}),
            Trustee({addr: makeAddr("t2"), kemPubkey: abi.encodePacked(uint8(2), new bytes(1567))})
        ]);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, eligibleCount);

        vm.prank(registrar);
        ballotra.approveRoll(id, ROLL_ROOT, eligibleCount);
    }

    function test_CountersBeforeAndAfterRollLock() public {
        vm.expectRevert(abi.encodeWithSelector(ElectionNotFound.selector, bytes32(uint256(1))));
        ballotra.getPublicCounters(bytes32(uint256(1)));

        (bytes32 id,,) = _createDraftElection();

        PublicCounters memory draftCounters = ballotra.getPublicCounters(id);
        assertEq(draftCounters.eligible, 0);
        assertEq(draftCounters.passesIssued, 0);
        assertEq(draftCounters.ballotsCast, 0);
        assertEq(draftCounters.unissuedEligible, 0);
        assertEq(draftCounters.uncastPasses, 0);

        _lockRoll(id, ELIGIBLE);

        PublicCounters memory lockedCounters = ballotra.getPublicCounters(id);
        assertEq(lockedCounters.eligible, ELIGIBLE);
        assertEq(lockedCounters.passesIssued, 0);
        assertEq(lockedCounters.ballotsCast, 0);
        assertEq(lockedCounters.unissuedEligible, ELIGIBLE);
        assertEq(lockedCounters.uncastPasses, 0);
    }

    function test_RecordPassesIssuedAuthorizationAndLifecycleBounds() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createDraftElection();

        // Only relayer can record passes (organiser and stranger rejected)
        vm.prank(organiser);
        vm.expectRevert(Unauthorized.selector);
        ballotra.recordPassesIssued(id, 1);

        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.recordPassesIssued(id, 1);

        // Delta 0 rejected
        vm.prank(relayer);
        vm.expectRevert(InvalidPassDelta.selector);
        ballotra.recordPassesIssued(id, 0);

        // Draft status rejected
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Draft, ElectionStatus.Open)
        );
        ballotra.recordPassesIssued(id, 1);

        _lockRoll(id, ELIGIBLE);

        // Allowed once RollLocked (pre-open pass issuance)
        vm.prank(relayer);
        vm.expectEmit(true, true, false, true, address(ballotra));
        emit PassesIssuedRecorded(id, 5, 5, ELIGIBLE, relayer);
        ballotra.recordPassesIssued(id, 5);

        // Allowed while Open before closeTime
        vm.prank(organiser);
        ballotra.openElection(id);
        vm.warp(openTime);

        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 10);

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.eligible, ELIGIBLE);
        assertEq(c.passesIssued, 15);
        assertEq(c.unissuedEligible, 85);
        assertEq(c.uncastPasses, 15);

        // Reverts once closeTime is reached even before close()
        vm.warp(closeTime);
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.recordPassesIssued(id, 1);

        // Cancelled election also rejects
        (bytes32 id2,,) = _createDraftElection();
        _lockRoll(id2, ELIGIBLE);
        vm.prank(organiser);
        ballotra.cancelElection(id2, "Cancelled");
        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id2, ElectionStatus.Cancelled, ElectionStatus.Open)
        );
        ballotra.recordPassesIssued(id2, 1);
    }

    function test_RecordPassesRequiresIssuersAndTrustees() public {
        (bytes32 id,,) = _createDraftElection();

        Registrar[] memory regs = new Registrar[](1);
        regs[0] = Registrar({addr: registrar, pqcKeyHash: bytes32(0)});
        vm.prank(organiser);
        ballotra.setRegistrars(id, regs, 1);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE);
        vm.prank(registrar);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE);

        // Roll is locked, but issuers are not configured yet
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IssuersNotConfigured.selector, id));
        ballotra.recordPassesIssued(id, 1);

        // Configure issuers; trustees still not configured
        vm.prank(organiser);
        ballotra.setIssuers(id, [keccak256("iss-0"), keccak256("iss-1"), keccak256("iss-2")]);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(TrusteesNotConfigured.selector, id));
        ballotra.recordPassesIssued(id, 1);

        // Configure trustees; now pre-open issuance succeeds
        vm.prank(organiser);
        ballotra.setTrustees(id, [
            Trustee({addr: makeAddr("t0"), kemPubkey: new bytes(1568)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: abi.encodePacked(uint8(1), new bytes(1567))}),
            Trustee({addr: makeAddr("t2"), kemPubkey: abi.encodePacked(uint8(2), new bytes(1567))})
        ]);

        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 1);
        assertEq(ballotra.getPublicCounters(id).passesIssued, 1);
    }

    function test_RecordPassesIssuedCapAndOverflowGuard() public {
        (bytes32 id,,) = _createDraftElection();
        _lockRoll(id, 10);

        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 6);

        // Exceeding eligible by 1 reverts
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PassesExceedEligible.selector, id, uint64(11), uint32(10)));
        ballotra.recordPassesIssued(id, 5);

        // Large delta (type(uint32).max) reverts cleanly with PassesExceedEligible instead of wrapping
        uint64 hugeTotal = uint64(6) + uint64(type(uint32).max);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PassesExceedEligible.selector, id, hugeTotal, uint32(10)));
        ballotra.recordPassesIssued(id, type(uint32).max);

        // Exact cap succeeds
        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 4);

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.passesIssued, 10);
        assertEq(c.unissuedEligible, 0);
    }

    function test_BallotsCastWindowAndPassCapEnforcement() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createDraftElection();
        _lockRoll(id, 10);

        // Cannot cast while RollLocked
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.RollLocked, ElectionStatus.Open)
        );
        ballotra.harnessIncrementBallotsCast(id);

        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 2);

        vm.prank(organiser);
        ballotra.openElection(id);

        // Cannot cast before openTime
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowNotStarted.selector, id, openTime, uint64(block.timestamp))
        );
        ballotra.harnessIncrementBallotsCast(id);

        vm.warp(openTime);

        // Cast 2 ballots matching 2 issued passes
        assertEq(ballotra.harnessIncrementBallotsCast(id), 1);
        assertEq(ballotra.harnessIncrementBallotsCast(id), 2);

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.eligible, 10);
        assertEq(c.passesIssued, 2);
        assertEq(c.ballotsCast, 2);
        assertEq(c.unissuedEligible, 8);
        assertEq(c.uncastPasses, 0);

        // 3rd ballot fails because ballotsCast == passesIssued (even though passesIssued < eligible)
        vm.expectRevert(abi.encodeWithSelector(BallotsExceedPasses.selector, id, uint32(2), uint32(2)));
        ballotra.harnessIncrementBallotsCast(id);

        // Issuing 1 more pass unlocks the 3rd ballot
        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 1);
        assertEq(ballotra.harnessIncrementBallotsCast(id), 3);

        // Cannot cast at/after closeTime
        vm.warp(closeTime);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, closeTime)
        );
        ballotra.harnessIncrementBallotsCast(id);
    }

    function test_CountersFrozenAfterClose() public {
        (bytes32 id, uint64 openTime, uint64 closeTime) = _createDraftElection();
        _lockRoll(id, 5);

        vm.prank(organiser);
        ballotra.openElection(id);
        vm.prank(relayer);
        ballotra.recordPassesIssued(id, 3);

        vm.warp(openTime);
        ballotra.harnessIncrementBallotsCast(id);

        vm.warp(closeTime);
        ballotra.close(id);

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Closed, ElectionStatus.Open)
        );
        ballotra.recordPassesIssued(id, 1);

        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Closed, ElectionStatus.Open)
        );
        ballotra.harnessIncrementBallotsCast(id);

        PublicCounters memory c = ballotra.getPublicCounters(id);
        assertEq(c.eligible, 5);
        assertEq(c.passesIssued, 3);
        assertEq(c.ballotsCast, 1);
        assertEq(c.unissuedEligible, 2);
        assertEq(c.uncastPasses, 2);
    }

    function testFuzz_CounterInvariants(uint32 rawEligible, uint16[4] memory rawDeltas, uint8[4] memory rawCasts) public {
        uint32 eligible = uint32(bound(rawEligible, 1, 50_000));
        (bytes32 id, uint64 openTime,) = _createDraftElection();
        _lockRoll(id, eligible);

        vm.prank(organiser);
        ballotra.openElection(id);
        vm.warp(openTime);

        for (uint256 step = 0; step < 4; step++) {
            PublicCounters memory before = ballotra.getPublicCounters(id);
            uint32 remainingEligible = before.unissuedEligible;

            if (remainingEligible > 0 && rawDeltas[step] > 0) {
                uint32 delta = uint32(bound(rawDeltas[step], 1, remainingEligible));
                vm.prank(relayer);
                ballotra.recordPassesIssued(id, delta);
            }

            PublicCounters memory mid = ballotra.getPublicCounters(id);
            uint32 casts = uint32(bound(rawCasts[step], 0, mid.uncastPasses));
            for (uint32 i = 0; i < casts; i++) {
                ballotra.harnessIncrementBallotsCast(id);
            }

            PublicCounters memory afterStep = ballotra.getPublicCounters(id);
            assertLe(afterStep.ballotsCast, afterStep.passesIssued);
            assertLe(afterStep.passesIssued, afterStep.eligible);
            assertEq(afterStep.passesIssued + afterStep.unissuedEligible, afterStep.eligible);
            assertEq(afterStep.ballotsCast + afterStep.uncastPasses, afterStep.passesIssued);
        }
    }
}
