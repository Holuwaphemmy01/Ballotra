// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    Contest,
    ElectionConfig,
    ElectionStatus,
    ElectionSummary,
    Registrar,
    Trustee,
    Unauthorized,
    InvalidAddress,
    ElectionNotFound,
    InvalidElectionStatus,
    CannotCancelAfterOpen,
    InvalidTitle,
    InvalidSchedule,
    InvalidContestCount,
    InvalidContestTitle,
    InvalidOptionCount,
    InvalidOptionText,
    InvalidMaxChoices,
    VotingWindowStillOpen,
    VotingWindowEnded,
    PageLimitExceeded
} from "../src/ElectionTypes.sol";

contract ElectionTest is Test {
    Ballotra internal ballotra;

    address internal owner = address(this);
    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal registrar = makeAddr("registrar");
    address internal stranger = makeAddr("stranger");

    event ElectionCreated(
        bytes32 indexed electionId,
        address indexed organiser,
        string title,
        uint64 openTime,
        uint64 closeTime,
        uint256 contestCount,
        address indexed submittedBy
    );
    event ElectionDraftUpdated(
        bytes32 indexed electionId,
        string title,
        uint64 openTime,
        uint64 closeTime,
        uint256 contestCount,
        address indexed submittedBy
    );
    event ElectionStatusChanged(
        bytes32 indexed electionId,
        ElectionStatus previousStatus,
        ElectionStatus newStatus,
        address indexed actor,
        string reason
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new Ballotra(relayer);
    }

    function _studentUnionConfig(uint64 openTime, uint64 closeTime) internal view returns (ElectionConfig memory cfg) {
        Contest[] memory contests = new Contest[](2);

        string[] memory presOpts = new string[](3);
        presOpts[0] = "Adaeze Okafor";
        presOpts[1] = "Tunde Bakare";
        presOpts[2] = "Abstain";
        contests[0] = Contest({title: "President", maxChoices: 1, options: presOpts});

        string[] memory treasOpts = new string[](2);
        treasOpts[0] = "Chidi Nwosu";
        treasOpts[1] = "Zainab Musa";
        contests[1] = Contest({title: "Treasurer", maxChoices: 1, options: treasOpts});

        cfg = ElectionConfig({
            title: "2026 Student Union General Election",
            openTime: openTime,
            closeTime: closeTime,
            organiser: organiser,
            contests: contests
        });
    }

    function _coopConfig(uint64 openTime, uint64 closeTime) internal view returns (ElectionConfig memory cfg) {
        Contest[] memory contests = new Contest[](2);

        string[] memory boardOpts = new string[](4);
        boardOpts[0] = "Kemi Adeyemi";
        boardOpts[1] = "Sani Bello";
        boardOpts[2] = "Ngozi Eze";
        boardOpts[3] = "Yusuf Danjuma";
        contests[0] = Contest({title: "Board of Directors (Pick 2)", maxChoices: 2, options: boardOpts});

        string[] memory resOpts = new string[](3);
        resOpts[0] = "For";
        resOpts[1] = "Against";
        resOpts[2] = "Abstain";
        contests[1] = Contest({title: "Approve 2026 Surplus Dividend", maxChoices: 1, options: resOpts});

        cfg = ElectionConfig({
            title: "GreenHarvest Cooperative AGM 2026",
            openTime: openTime,
            closeTime: closeTime,
            organiser: organiser,
            contests: contests
        });
    }

    function test_CreateStudentUnionElection() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 25 hours);
        ElectionConfig memory cfg = _studentUnionConfig(openTime, closeTime);

        vm.prank(organiser);
        vm.expectEmit(false, true, true, false, address(ballotra));
        emit ElectionCreated(bytes32(0), organiser, cfg.title, openTime, closeTime, 2, organiser);
        bytes32 id = ballotra.createElection(cfg);

        ElectionSummary memory s = ballotra.getElection(id);
        assertEq(s.id, id);
        assertEq(s.organiser, organiser);
        assertEq(s.openTime, openTime);
        assertEq(s.closeTime, closeTime);
        assertEq(uint8(s.status), uint8(ElectionStatus.Draft));
        assertEq(uint8(s.effectiveStatus), uint8(ElectionStatus.Draft));
        assertEq(s.createdAt, uint64(block.timestamp));
        assertEq(s.contestCount, 2);
        assertEq(s.title, "2026 Student Union General Election");

        Contest[] memory stored = ballotra.getElectionContests(id);
        assertEq(stored.length, 2);
        assertEq(stored[0].title, "President");
        assertEq(stored[0].maxChoices, 1);
        assertEq(stored[0].options.length, 3);
        assertEq(stored[0].options[0], "Adaeze Okafor");
        assertEq(stored[1].title, "Treasurer");
        assertEq(stored[1].options[1], "Zainab Musa");
    }

    function test_RelayerCanCreateCoopElection() public {
        uint64 openTime = uint64(block.timestamp + 10 minutes);
        uint64 closeTime = uint64(block.timestamp + 2 days);
        ElectionConfig memory cfg = _coopConfig(openTime, closeTime);

        vm.prank(relayer);
        bytes32 id = ballotra.createElection(cfg);

        ElectionSummary memory s = ballotra.getElection(id);
        assertEq(s.organiser, organiser);
        assertEq(s.title, "GreenHarvest Cooperative AGM 2026");

        Contest[] memory stored = ballotra.getElectionContests(id);
        assertEq(stored[0].maxChoices, 2);
        assertEq(stored[0].options.length, 4);
    }

    function test_CreateRevertsForUnauthorizedCaller() public {
        ElectionConfig memory cfg = _studentUnionConfig(
            uint64(block.timestamp + 1 hours),
            uint64(block.timestamp + 2 hours)
        );
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.createElection(cfg);
    }

    function test_CreateValidationReverts() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 2 hours);

        // Zero organiser
        ElectionConfig memory cfg = _studentUnionConfig(openTime, closeTime);
        cfg.organiser = address(0);
        vm.prank(relayer);
        vm.expectRevert(InvalidAddress.selector);
        ballotra.createElection(cfg);

        // Empty title
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.title = "";
        vm.prank(organiser);
        vm.expectRevert(InvalidTitle.selector);
        ballotra.createElection(cfg);

        // Overlong title (> 160 bytes)
        cfg = _studentUnionConfig(openTime, closeTime);
        bytes memory longTitle = new bytes(161);
        for (uint256 i = 0; i < 161; i++) longTitle[i] = "a";
        cfg.title = string(longTitle);
        vm.prank(organiser);
        vm.expectRevert(InvalidTitle.selector);
        ballotra.createElection(cfg);

        // closeTime <= openTime
        cfg = _studentUnionConfig(openTime, openTime);
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidSchedule.selector, openTime, openTime));
        ballotra.createElection(cfg);

        // closeTime in the past
        uint64 pastOpen = uint64(block.timestamp - 2 hours);
        uint64 pastClose = uint64(block.timestamp - 1 hours);
        cfg = _studentUnionConfig(pastOpen, pastClose);
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidSchedule.selector, pastOpen, pastClose));
        ballotra.createElection(cfg);

        // Zero contests
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.contests = new Contest[](0);
        vm.prank(organiser);
        vm.expectRevert(InvalidContestCount.selector);
        ballotra.createElection(cfg);

        // Empty contest title
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.contests[0].title = "";
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidContestTitle.selector, 0));
        ballotra.createElection(cfg);

        // Fewer than 2 options
        cfg = _studentUnionConfig(openTime, closeTime);
        string[] memory oneOpt = new string[](1);
        oneOpt[0] = "Only Choice";
        cfg.contests[1].options = oneOpt;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidOptionCount.selector, 1));
        ballotra.createElection(cfg);

        // Empty option text
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.contests[0].options[1] = "";
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidOptionText.selector, 0, 1));
        ballotra.createElection(cfg);

        // maxChoices == 0
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.contests[0].maxChoices = 0;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidMaxChoices.selector, 0, uint8(0), 3));
        ballotra.createElection(cfg);

        // maxChoices > options.length
        cfg = _studentUnionConfig(openTime, closeTime);
        cfg.contests[1].maxChoices = 3;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidMaxChoices.selector, 1, uint8(3), 2));
        ballotra.createElection(cfg);
    }

    function _lockRoll(bytes32 id) internal {
        Registrar[] memory regs = new Registrar[](1);
        regs[0] = Registrar({addr: registrar, pqcKeyHash: bytes32(0)});
        bytes32 root = keccak256("test-roll-root");

        vm.prank(organiser);
        ballotra.setRegistrars(id, regs, 1);

        vm.prank(organiser);
        ballotra.setIssuers(id, [keccak256("iss-0"), keccak256("iss-1"), keccak256("iss-2")]);

        Trustee[3] memory trustees = [
            Trustee({addr: makeAddr("t0"), kemPubkey: new bytes(1568)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: abi.encodePacked(uint8(1), new bytes(1567))}),
            Trustee({addr: makeAddr("t2"), kemPubkey: abi.encodePacked(uint8(2), new bytes(1567))})
        ];
        vm.prank(organiser);
        ballotra.setTrustees(id, trustees);

        vm.prank(organiser);
        ballotra.proposeRoll(id, root, 100);

        vm.prank(registrar);
        ballotra.approveRoll(id, root, 100);
    }

    function test_CannotOpenWithoutLockedRoll() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 5 hours);

        vm.prank(organiser);
        bytes32 id = ballotra.createElection(_studentUnionConfig(openTime, closeTime));

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Draft, ElectionStatus.RollLocked)
        );
        ballotra.openElection(id);
    }

    function test_UpdateDraftAndLockAfterOpen() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 5 hours);

        vm.prank(organiser);
        bytes32 id = ballotra.createElection(_studentUnionConfig(openTime, closeTime));

        ElectionConfig memory updated = _coopConfig(openTime + 1 hours, closeTime + 2 hours);
        vm.prank(relayer);
        ballotra.updateElectionDraft(id, updated);

        ElectionSummary memory s = ballotra.getElection(id);
        assertEq(s.title, "GreenHarvest Cooperative AGM 2026");
        assertEq(s.openTime, openTime + 1 hours);
        assertEq(s.closeTime, closeTime + 2 hours);
        assertEq(ballotra.getElectionContests(id)[0].maxChoices, 2);

        // Cannot swap organiser in updateElectionDraft
        updated.organiser = stranger;
        vm.prank(organiser);
        vm.expectRevert(Unauthorized.selector);
        ballotra.updateElectionDraft(id, updated);

        // Lock roll and open the election, then draft updates must fail
        _lockRoll(id);
        vm.prank(organiser);
        ballotra.openElection(id);

        updated.organiser = organiser;
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(InvalidElectionStatus.selector, id, ElectionStatus.Open, ElectionStatus.Draft)
        );
        ballotra.updateElectionDraft(id, updated);
    }

    function test_LifecycleOpenWindowAndPermissionlessClose() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 3 hours);

        vm.prank(organiser);
        bytes32 id = ballotra.createElection(_studentUnionConfig(openTime, closeTime));
        _lockRoll(id);

        // Open before openTime starts (scheduled open)
        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(ballotra));
        emit ElectionStatusChanged(id, ElectionStatus.RollLocked, ElectionStatus.Open, relayer, "");
        ballotra.openElection(id);

        // Not live until openTime arrives
        assertFalse(ballotra.isVotingLive(id));

        // Live during [openTime, closeTime)
        vm.warp(openTime);
        assertTrue(ballotra.isVotingLive(id));

        // Cannot close before closeTime
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowStillOpen.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.close(id);

        // At closeTime: voting stops, effectiveStatus is Closed, anyone can close
        vm.warp(closeTime);
        assertFalse(ballotra.isVotingLive(id));
        ElectionSummary memory beforeClose = ballotra.getElection(id);
        assertEq(uint8(beforeClose.status), uint8(ElectionStatus.Open));
        assertEq(uint8(beforeClose.effectiveStatus), uint8(ElectionStatus.Closed));

        vm.prank(stranger);
        ballotra.close(id);

        ElectionSummary memory afterClose = ballotra.getElection(id);
        assertEq(uint8(afterClose.status), uint8(ElectionStatus.Closed));
        assertEq(uint8(afterClose.effectiveStatus), uint8(ElectionStatus.Closed));
    }

    function test_CannotOpenAfterCloseTime() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 2 hours);

        vm.prank(organiser);
        bytes32 id = ballotra.createElection(_studentUnionConfig(openTime, closeTime));
        _lockRoll(id);

        vm.warp(closeTime);
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(VotingWindowEnded.selector, id, closeTime, uint64(block.timestamp))
        );
        ballotra.openElection(id);
    }

    function test_CancelOnlyBeforeOpen() public {
        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 2 hours);

        vm.prank(organiser);
        bytes32 id1 = ballotra.createElection(_studentUnionConfig(openTime, closeTime));

        vm.prank(organiser);
        ballotra.cancelElection(id1, "Rescheduled");
        assertEq(uint8(ballotra.getElection(id1).status), uint8(ElectionStatus.Cancelled));

        // Cannot open a cancelled election
        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id1,
                ElectionStatus.Cancelled,
                ElectionStatus.RollLocked
            )
        );
        ballotra.openElection(id1);

        // Cannot cancel once Open
        vm.prank(organiser);
        bytes32 id2 = ballotra.createElection(_coopConfig(openTime, closeTime));
        _lockRoll(id2);
        vm.prank(organiser);
        ballotra.openElection(id2);

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(CannotCancelAfterOpen.selector, id2, ElectionStatus.Open)
        );
        ballotra.cancelElection(id2, "Too late");
    }

    function test_PaginationAndNotFound() public {
        vm.expectRevert(abi.encodeWithSelector(ElectionNotFound.selector, bytes32(uint256(999))));
        ballotra.getElection(bytes32(uint256(999)));

        uint64 openTime = uint64(block.timestamp + 1 hours);
        uint64 closeTime = uint64(block.timestamp + 4 hours);

        vm.startPrank(organiser);
        bytes32 id1 = ballotra.createElection(_studentUnionConfig(openTime, closeTime));
        bytes32 id2 = ballotra.createElection(_coopConfig(openTime, closeTime));
        bytes32 id3 = ballotra.createElection(_studentUnionConfig(openTime + 10, closeTime + 10));
        vm.stopPrank();

        assertEq(ballotra.electionCount(), 3);

        bytes32[] memory page1 = ballotra.getElectionIds(0, 2);
        assertEq(page1.length, 2);
        assertEq(page1[0], id1);
        assertEq(page1[1], id2);

        bytes32[] memory page2 = ballotra.getElectionIds(2, 5);
        assertEq(page2.length, 1);
        assertEq(page2[0], id3);

        assertEq(ballotra.getElectionIds(3, 2).length, 0);
        assertEq(ballotra.getElectionIds(0, 0).length, 0);

        uint256 maxPage = ballotra.MAX_PAGE_SIZE();
        assertEq(ballotra.getElectionIds(0, maxPage).length, 3);
        vm.expectRevert(abi.encodeWithSelector(PageLimitExceeded.selector, maxPage + 1, maxPage));
        ballotra.getElectionIds(0, maxPage + 1);
    }

    function test_RelayerAdminAccessControl() public {
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.setRelayer(stranger, true);

        ballotra.setRelayer(relayer, false);
        assertFalse(ballotra.isRelayer(relayer));

        ElectionConfig memory cfg = _studentUnionConfig(
            uint64(block.timestamp + 1 hours),
            uint64(block.timestamp + 2 hours)
        );
        vm.prank(relayer);
        vm.expectRevert(Unauthorized.selector);
        ballotra.createElection(cfg);
    }

    function testFuzz_CreateAndSchedule(uint32 openOffset, uint32 duration, uint8 maxChoices) public {
        uint64 openTime = uint64(block.timestamp) + uint64(openOffset);
        uint64 dur = uint64(bound(duration, 1, 365 days));
        uint64 closeTime = openTime + dur;
        uint8 boundedMax = uint8(bound(maxChoices, 1, 4));

        ElectionConfig memory cfg = _coopConfig(openTime, closeTime);
        cfg.contests[0].maxChoices = boundedMax;

        vm.prank(organiser);
        bytes32 id = ballotra.createElection(cfg);

        ElectionSummary memory s = ballotra.getElection(id);
        assertEq(s.openTime, openTime);
        assertEq(s.closeTime, closeTime);
        assertEq(ballotra.getElectionContests(id)[0].maxChoices, boundedMax);
    }
}
