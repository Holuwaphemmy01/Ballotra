// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ballotra} from "../src/Ballotra.sol";
import {
    Contest,
    ElectionConfig,
    ElectionStatus,
    Registrar,
    RollStatus,
    Trustee,
    Unauthorized,
    InvalidAddress,
    InvalidElectionStatus,
    InvalidRegistrarCount,
    InvalidRegistrarThreshold,
    DuplicateRegistrar,
    OrganiserCannotBeRegistrar,
    RegistrarsNotConfigured,
    RollNotProposed,
    InvalidRollRoot,
    InvalidEligibleCount,
    RollProposalMismatch,
    NotRegistrar,
    AlreadyApprovedRoll,
    InvalidApprovalSignature,
    PqcKeyNotConfigured
} from "../src/ElectionTypes.sol";

contract RollApprovalTest is Test {
    Ballotra internal ballotra;

    address internal relayer = makeAddr("relayer");
    address internal organiser = makeAddr("organiser");
    address internal stranger = makeAddr("stranger");

    uint256 internal reg1Pk = 0xA11CE;
    uint256 internal reg2Pk = 0xB0B;
    uint256 internal reg3Pk = 0xCA401;
    address internal reg1;
    address internal reg2;
    address internal reg3;

    bytes32 internal constant ROLL_ROOT = keccak256("merkle-roll-v1");
    uint32 internal constant ELIGIBLE_COUNT = 250;

    event RegistrarsUpdated(
        bytes32 indexed electionId,
        uint256 registrarCount,
        uint8 threshold,
        address indexed submittedBy
    );
    event RollProposed(
        bytes32 indexed electionId,
        uint32 indexed proposalNonce,
        bytes32 rollRoot,
        uint32 eligibleCount,
        address indexed submittedBy
    );
    event RollApproved(
        bytes32 indexed electionId,
        uint32 indexed proposalNonce,
        address indexed registrar,
        uint8 approvalCount,
        uint8 threshold,
        address submittedBy
    );
    event RollLocked(
        bytes32 indexed electionId,
        bytes32 indexed rollRoot,
        uint32 eligibleCount,
        uint8 approvalCount
    );

    function setUp() public {
        vm.warp(1_764_370_000);
        ballotra = new Ballotra(relayer);
        reg1 = vm.addr(reg1Pk);
        reg2 = vm.addr(reg2Pk);
        reg3 = vm.addr(reg3Pk);
    }

    function _createDraftElection() internal returns (bytes32 id) {
        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](2);
        opts[0] = "Yes";
        opts[1] = "No";
        contests[0] = Contest({title: "Approve Motion", maxChoices: 1, options: opts});

        ElectionConfig memory cfg = ElectionConfig({
            title: "Coop Roll Test Election",
            openTime: uint64(block.timestamp + 1 hours),
            closeTime: uint64(block.timestamp + 25 hours),
            organiser: organiser,
            contests: contests
        });

        vm.prank(organiser);
        id = ballotra.createElection(cfg);
    }

    function _defaultRegistrars() internal view returns (Registrar[] memory regs) {
        regs = new Registrar[](3);
        regs[0] = Registrar({addr: reg1, pqcKeyHash: keccak256("reg1-mldsa87-pk")});
        regs[1] = Registrar({addr: reg2, pqcKeyHash: keccak256("reg2-mldsa87-pk")});
        regs[2] = Registrar({addr: reg3, pqcKeyHash: bytes32(0)});
    }

    function _eip712Digest(
        bytes32 electionId,
        bytes32 rollRoot,
        uint32 eligibleCount,
        uint32 proposalNonce
    ) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(ballotra.ROLL_APPROVAL_TYPEHASH(), electionId, rollRoot, eligibleCount, proposalNonce)
        );
        return keccak256(abi.encodePacked("\x19\x01", ballotra.domainSeparator(), structHash));
    }

    function test_SetRegistrarsAndGetters() public {
        bytes32 id = _createDraftElection();
        Registrar[] memory regs = _defaultRegistrars();

        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(ballotra));
        emit RegistrarsUpdated(id, 3, 2, relayer);
        ballotra.setRegistrars(id, regs, 2);

        RollStatus memory rs = ballotra.getRollStatus(id);
        assertEq(rs.registrarCount, 3);
        assertEq(rs.threshold, 2);
        assertEq(rs.proposalNonce, 1);
        assertFalse(rs.locked);

        Registrar[] memory stored = ballotra.getRegistrars(id);
        assertEq(stored.length, 3);
        assertEq(stored[0].addr, reg1);
        assertEq(stored[0].pqcKeyHash, keccak256("reg1-mldsa87-pk"));
        assertEq(stored[2].addr, reg3);
    }

    function test_SetRegistrarsValidationReverts() public {
        bytes32 id = _createDraftElection();
        Registrar[] memory regs = _defaultRegistrars();

        // Unauthorized caller
        vm.prank(stranger);
        vm.expectRevert(Unauthorized.selector);
        ballotra.setRegistrars(id, regs, 2);

        // Empty list
        Registrar[] memory emptyRegs = new Registrar[](0);
        vm.prank(organiser);
        vm.expectRevert(InvalidRegistrarCount.selector);
        ballotra.setRegistrars(id, emptyRegs, 1);

        // Exceeds MAX_REGISTRARS (16)
        Registrar[] memory tooMany = new Registrar[](17);
        for (uint256 i = 0; i < 17; i++) {
            tooMany[i] = Registrar({addr: vm.addr(1000 + i), pqcKeyHash: bytes32(0)});
        }
        vm.prank(organiser);
        vm.expectRevert(InvalidRegistrarCount.selector);
        ballotra.setRegistrars(id, tooMany, 2);

        // Threshold 0 or > count
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidRegistrarThreshold.selector, uint8(0), 3));
        ballotra.setRegistrars(id, regs, 0);

        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(InvalidRegistrarThreshold.selector, uint8(4), 3));
        ballotra.setRegistrars(id, regs, 4);

        // Zero registrar address
        regs[1].addr = address(0);
        vm.prank(organiser);
        vm.expectRevert(InvalidAddress.selector);
        ballotra.setRegistrars(id, regs, 2);

        // Organiser cannot be registrar
        regs[1].addr = organiser;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(OrganiserCannotBeRegistrar.selector, organiser));
        ballotra.setRegistrars(id, regs, 2);

        // Duplicate registrar
        regs[1].addr = reg1;
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(DuplicateRegistrar.selector, reg1));
        ballotra.setRegistrars(id, regs, 2);
    }

    function test_ProposeRollValidationAndNonceReset() public {
        bytes32 id = _createDraftElection();

        // Cannot propose before registrars are configured
        vm.prank(organiser);
        vm.expectRevert(abi.encodeWithSelector(RegistrarsNotConfigured.selector, id));
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        // Zero root or zero eligible count rejected
        vm.prank(organiser);
        vm.expectRevert(InvalidRollRoot.selector);
        ballotra.proposeRoll(id, bytes32(0), ELIGIBLE_COUNT);

        vm.prank(organiser);
        vm.expectRevert(InvalidEligibleCount.selector);
        ballotra.proposeRoll(id, ROLL_ROOT, 0);

        // Valid proposal + 1 approval
        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        vm.prank(reg1);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);
        assertTrue(ballotra.hasRegistrarApproved(id, reg1));
        assertEq(ballotra.getRollStatus(id).approvalCount, 1);

        // Re-proposing with updated root resets prior approval in O(1)
        bytes32 updatedRoot = keccak256("merkle-roll-v2");
        vm.prank(relayer);
        ballotra.proposeRoll(id, updatedRoot, 260);

        RollStatus memory rs = ballotra.getRollStatus(id);
        assertEq(rs.rollRoot, updatedRoot);
        assertEq(rs.eligibleCount, 260);
        assertEq(rs.approvalCount, 0);
        assertFalse(ballotra.hasRegistrarApproved(id, reg1));

        // Changing registrars clears any active unlocked proposal
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 3);
        rs = ballotra.getRollStatus(id);
        assertEq(rs.rollRoot, bytes32(0));
        assertEq(rs.eligibleCount, 0);
        assertEq(rs.approvalCount, 0);
    }

    function test_DirectApprovalsLockRollAtThreshold() public {
        bytes32 id = _createDraftElection();
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        // 1 of 2: stays Draft
        vm.prank(reg1);
        vm.expectEmit(true, true, true, true, address(ballotra));
        emit RollApproved(id, 2, reg1, 1, 2, reg1);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Draft));
        assertFalse(ballotra.getRollStatus(id).locked);

        // 2 of 2: atomically locks and transitions to RollLocked
        vm.prank(reg3);
        vm.expectEmit(true, true, false, true, address(ballotra));
        emit RollLocked(id, ROLL_ROOT, ELIGIBLE_COUNT, 2);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        RollStatus memory rs = ballotra.getRollStatus(id);
        assertTrue(rs.locked);
        assertEq(rs.approvalCount, 2);
        assertEq(rs.passesIssued, 0);
        assertEq(rs.ballotsCast, 0);
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.RollLocked));

        // Configure issuers + trustees and openElection succeeds
        vm.startPrank(organiser);
        ballotra.setIssuers(id, [keccak256("iss-0"), keccak256("iss-1"), keccak256("iss-2")]);
        ballotra.setTrustees(id, [
            Trustee({addr: makeAddr("t0"), kemPubkey: new bytes(1568)}),
            Trustee({addr: makeAddr("t1"), kemPubkey: abi.encodePacked(uint8(1), new bytes(1567))}),
            Trustee({addr: makeAddr("t2"), kemPubkey: abi.encodePacked(uint8(2), new bytes(1567))})
        ]);
        ballotra.openElection(id);
        vm.stopPrank();
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Open));
    }

    function test_ApprovalMismatchDuplicateAndNonRegistrarReverts() public {
        bytes32 id = _createDraftElection();
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        // Before proposal
        vm.prank(reg1);
        vm.expectRevert(abi.encodeWithSelector(RollNotProposed.selector, id));
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        // Wrong root or wrong eligible count
        vm.prank(reg1);
        vm.expectRevert(abi.encodeWithSelector(RollProposalMismatch.selector, ROLL_ROOT, ELIGIBLE_COUNT));
        ballotra.approveRoll(id, keccak256("other"), ELIGIBLE_COUNT);

        vm.prank(reg1);
        vm.expectRevert(abi.encodeWithSelector(RollProposalMismatch.selector, ROLL_ROOT, ELIGIBLE_COUNT));
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT + 1);

        // Non-registrar
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(NotRegistrar.selector, stranger));
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        // Duplicate approval by same registrar
        vm.prank(reg1);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        vm.prank(reg1);
        vm.expectRevert(abi.encodeWithSelector(AlreadyApprovedRoll.selector, id, reg1));
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);
    }

    function _signRollApproval(
        uint256 pk,
        bytes32 electionId,
        bytes32 rollRoot,
        uint32 eligibleCount,
        uint32 proposalNonce
    ) internal view returns (bytes memory) {
        bytes32 digest = _eip712Digest(electionId, rollRoot, eligibleCount, proposalNonce);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_RelayerSubmittedEip712SignatureApproval() public {
        bytes32 id = _createDraftElection();
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        uint32 nonce = ballotra.getRollStatus(id).proposalNonce;

        // reg1 signs off-chain; relayer submits
        bytes memory sig1 = _signRollApproval(reg1Pk, id, ROLL_ROOT, ELIGIBLE_COUNT, nonce);
        vm.prank(relayer);
        ballotra.approveRollWithSig(id, ROLL_ROOT, ELIGIBLE_COUNT, reg1, sig1);
        assertTrue(ballotra.hasRegistrarApproved(id, reg1));

        // Signature from reg2 submitted claiming reg3 must revert
        bytes memory sig2 = _signRollApproval(reg2Pk, id, ROLL_ROOT, ELIGIBLE_COUNT, nonce);
        vm.prank(relayer);
        vm.expectRevert(InvalidApprovalSignature.selector);
        ballotra.approveRollWithSig(id, ROLL_ROOT, ELIGIBLE_COUNT, reg3, sig2);

        // Signature for wrong nonce must revert
        bytes memory staleSig = _signRollApproval(reg2Pk, id, ROLL_ROOT, ELIGIBLE_COUNT, nonce - 1);
        vm.prank(relayer);
        vm.expectRevert(InvalidApprovalSignature.selector);
        ballotra.approveRollWithSig(id, ROLL_ROOT, ELIGIBLE_COUNT, reg2, staleSig);

        // Valid reg2 signature locks the roll
        vm.prank(relayer);
        ballotra.approveRollWithSig(id, ROLL_ROOT, ELIGIBLE_COUNT, reg2, sig2);
        assertTrue(ballotra.getRollStatus(id).locked);
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.RollLocked));
    }

    /// @dev Foundry's local EVM does not run QoreChain's Go precompile at 0x0A01, so `vm.mockCall`
    ///      simulates `pqcVerify` here; live `qorechain-diana` execution was verified in Phase 0 spike (b).
    function test_RelayerSubmittedPqcSignatureApproval() public {
        bytes32 id = _createDraftElection();
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        uint32 nonce = ballotra.getRollStatus(id).proposalNonce;
        bytes memory pubkey1 = bytes("reg1-mldsa87-pk");
        bytes memory fakeSig1 = hex"deadbeef";
        bytes memory expectedMsg = abi.encodePacked(
            "BALLOTRA_ROLL_V1",
            block.chainid,
            address(ballotra),
            id,
            ROLL_ROOT,
            ELIGIBLE_COUNT,
            nonce
        );

        // reg3 has no PQC key configured
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(PqcKeyNotConfigured.selector, reg3));
        ballotra.approveRollWithPqc(id, ROLL_ROOT, ELIGIBLE_COUNT, reg3, pubkey1, fakeSig1);

        // Wrong pubkey (hash mismatch) fails before even hitting precompile
        vm.prank(relayer);
        vm.expectRevert(InvalidApprovalSignature.selector);
        ballotra.approveRollWithPqc(id, ROLL_ROOT, ELIGIBLE_COUNT, reg1, bytes("wrong-pk"), fakeSig1);

        // Mocked precompile returning false rejects
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pubkey1, fakeSig1, expectedMsg),
            abi.encode(false)
        );
        vm.prank(relayer);
        vm.expectRevert(InvalidApprovalSignature.selector);
        ballotra.approveRollWithPqc(id, ROLL_ROOT, ELIGIBLE_COUNT, reg1, pubkey1, fakeSig1);

        // Mocked precompile returning true accepts
        vm.mockCall(
            ballotra.PQC_VERIFY_PRECOMPILE(),
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pubkey1, fakeSig1, expectedMsg),
            abi.encode(true)
        );
        vm.prank(relayer);
        ballotra.approveRollWithPqc(id, ROLL_ROOT, ELIGIBLE_COUNT, reg1, pubkey1, fakeSig1);
        assertTrue(ballotra.hasRegistrarApproved(id, reg1));
        assertEq(ballotra.getRollStatus(id).approvalCount, 1);
    }

    function test_ImmutabilityAfterRollLocked() public {
        bytes32 id = _createDraftElection();
        vm.prank(organiser);
        ballotra.setRegistrars(id, _defaultRegistrars(), 2);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        vm.prank(reg1);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);
        vm.prank(reg2);
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        // Once RollLocked, draft edits, registrar edits, re-proposals, and extra approvals all revert
        Contest[] memory contests = new Contest[](1);
        string[] memory opts = new string[](2);
        opts[0] = "A";
        opts[1] = "B";
        contests[0] = Contest({title: "Tampered", maxChoices: 1, options: opts});
        ElectionConfig memory cfg = ElectionConfig({
            title: "Tampered Title",
            openTime: uint64(block.timestamp + 1 hours),
            closeTime: uint64(block.timestamp + 2 hours),
            organiser: organiser,
            contests: contests
        });

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id,
                ElectionStatus.RollLocked,
                ElectionStatus.Draft
            )
        );
        ballotra.updateElectionDraft(id, cfg);

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id,
                ElectionStatus.RollLocked,
                ElectionStatus.Draft
            )
        );
        ballotra.setRegistrars(id, _defaultRegistrars(), 1);

        vm.prank(organiser);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id,
                ElectionStatus.RollLocked,
                ElectionStatus.Draft
            )
        );
        ballotra.proposeRoll(id, keccak256("other"), 999);

        vm.prank(reg3);
        vm.expectRevert(
            abi.encodeWithSelector(
                InvalidElectionStatus.selector,
                id,
                ElectionStatus.RollLocked,
                ElectionStatus.Draft
            )
        );
        ballotra.approveRoll(id, ROLL_ROOT, ELIGIBLE_COUNT);

        // Cancel is still permitted before Open
        vm.prank(organiser);
        ballotra.cancelElection(id, "Postponed");
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Cancelled));
    }

    function testFuzz_KOfNThreshold(uint8 rawN, uint8 rawK, uint32 eligible) public {
        uint8 n = uint8(bound(rawN, 1, 8));
        uint8 k = uint8(bound(rawK, 1, n));
        uint32 count = uint32(bound(eligible, 1, 1_000_000));

        bytes32 id = _createDraftElection();
        Registrar[] memory regs = new Registrar[](n);
        for (uint256 i = 0; i < n; i++) {
            regs[i] = Registrar({addr: vm.addr(0x10000 + i), pqcKeyHash: bytes32(0)});
        }

        vm.prank(organiser);
        ballotra.setRegistrars(id, regs, k);

        vm.prank(organiser);
        ballotra.proposeRoll(id, ROLL_ROOT, count);

        for (uint8 i = 0; i < k - 1; i++) {
            vm.prank(regs[i].addr);
            ballotra.approveRoll(id, ROLL_ROOT, count);
            assertFalse(ballotra.getRollStatus(id).locked);
            assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.Draft));
        }

        vm.prank(regs[k - 1].addr);
        ballotra.approveRoll(id, ROLL_ROOT, count);
        assertTrue(ballotra.getRollStatus(id).locked);
        assertEq(uint8(ballotra.getElection(id).status), uint8(ElectionStatus.RollLocked));
    }
}
