// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    Contest,
    Election,
    ElectionConfig,
    ElectionStatus,
    ElectionSummary,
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
    VotingWindowEnded
} from "./ElectionTypes.sol";

/// @title Ballotra
/// @notice Post-quantum, trust-minimized election registry and lifecycle contract on QoreChain EVM.
/// @dev Phase 1 foundation: election metadata, multi-contest ballot options, schedule, organiser,
///      relayer support, and lifecycle status transitions with public audit events.
contract Ballotra {
    uint256 public constant MAX_TITLE_BYTES = 160;
    uint256 public constant MAX_CONTESTS = 32;
    uint256 public constant MAX_OPTIONS_PER_CONTEST = 64;

    address public owner;
    uint256 public electionNonce;

    mapping(address => bool) public isRelayer;
    mapping(bytes32 => Election) private _elections;
    bytes32[] private _electionIds;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event RelayerUpdated(address indexed relayer, bool allowed);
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

    modifier onlyOwner() {
        _onlyOwner();
        _;
    }

    modifier onlyOrganiserOrRelayer(bytes32 electionId) {
        _onlyOrganiserOrRelayer(electionId);
        _;
    }

    function _onlyOwner() internal view {
        if (msg.sender != owner) revert Unauthorized();
    }

    function _onlyOrganiserOrRelayer(bytes32 electionId) internal view {
        Election storage e = _requireElection(electionId);
        if (msg.sender != e.organiser && !isRelayer[msg.sender]) revert Unauthorized();
    }

    /// @param initialRelayer Optional relayer address authorized at deploy time (address(0) to skip).
    constructor(address initialRelayer) {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
        if (initialRelayer != address(0)) {
            isRelayer[initialRelayer] = true;
            emit RelayerUpdated(initialRelayer, true);
        }
    }

    /// @notice Transfers contract ownership (used only for managing authorized relayers).
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert InvalidAddress();
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    /// @notice Grants or revokes transaction-submission permission for a gas relayer.
    function setRelayer(address relayer, bool allowed) external onlyOwner {
        if (relayer == address(0)) revert InvalidAddress();
        isRelayer[relayer] = allowed;
        emit RelayerUpdated(relayer, allowed);
    }

    /// @notice Creates a new election in `Draft` status.
    /// @dev Callable by the organiser directly or via an authorized relayer.
    function createElection(ElectionConfig calldata cfg) external returns (bytes32 electionId) {
        if (msg.sender != cfg.organiser && !isRelayer[msg.sender]) revert Unauthorized();
        _validateConfig(cfg);

        electionNonce += 1;
        electionId = keccak256(abi.encode(block.chainid, address(this), electionNonce, cfg.organiser));

        Election storage e = _elections[electionId];
        e.id = electionId;
        e.organiser = cfg.organiser;
        e.openTime = cfg.openTime;
        e.closeTime = cfg.closeTime;
        e.status = ElectionStatus.Draft;
        e.createdAt = uint64(block.timestamp);
        e.title = cfg.title;
        _setContests(e, cfg.contests);

        _electionIds.push(electionId);

        emit ElectionCreated(
            electionId,
            cfg.organiser,
            cfg.title,
            cfg.openTime,
            cfg.closeTime,
            cfg.contests.length,
            msg.sender
        );
    }

    /// @notice Replaces title, schedule, and ballot contests while the election is still `Draft`.
    /// @dev `cfg.organiser` must match the stored organiser so a draft update cannot silently reassign ownership.
    function updateElectionDraft(bytes32 electionId, ElectionConfig calldata cfg)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }
        if (cfg.organiser != e.organiser) revert Unauthorized();
        _validateConfig(cfg);

        e.title = cfg.title;
        e.openTime = cfg.openTime;
        e.closeTime = cfg.closeTime;
        _setContests(e, cfg.contests);

        emit ElectionDraftUpdated(
            electionId,
            cfg.title,
            cfg.openTime,
            cfg.closeTime,
            cfg.contests.length,
            msg.sender
        );
    }

    /// @notice Transitions an election to `Open` so voting can proceed during [openTime, closeTime).
    /// @dev Currently allows `Draft` or `RollLocked`; will require `RollLocked` once roll locking lands.
    function openElection(bytes32 electionId) external onlyOrganiserOrRelayer(electionId) {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft && e.status != ElectionStatus.RollLocked) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.RollLocked);
        }
        if (block.timestamp >= e.closeTime) {
            revert VotingWindowEnded(electionId, e.closeTime, uint64(block.timestamp));
        }

        ElectionStatus prev = e.status;
        e.status = ElectionStatus.Open;
        emit ElectionStatusChanged(electionId, prev, ElectionStatus.Open, msg.sender, "");
    }

    /// @notice Marks an expired `Open` election as `Closed` once `block.timestamp >= closeTime`.
    /// @dev Permissionless after `closeTime` so an unresponsive organiser cannot stall trustee unlock.
    function closeElection(bytes32 electionId) external {
        Election storage e = _requireElection(electionId);
        if (e.status != ElectionStatus.Open) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Open);
        }
        if (block.timestamp < e.closeTime) {
            revert VotingWindowStillOpen(electionId, e.closeTime, uint64(block.timestamp));
        }

        e.status = ElectionStatus.Closed;
        emit ElectionStatusChanged(electionId, ElectionStatus.Open, ElectionStatus.Closed, msg.sender, "");
    }

    /// @notice Cancels an election before voting opens (`Draft` or `RollLocked`).
    function cancelElection(bytes32 electionId, string calldata reason)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft && e.status != ElectionStatus.RollLocked) {
            revert CannotCancelAfterOpen(electionId, e.status);
        }

        ElectionStatus prev = e.status;
        e.status = ElectionStatus.Cancelled;
        emit ElectionStatusChanged(electionId, prev, ElectionStatus.Cancelled, msg.sender, reason);
    }

    /// @notice Returns lightweight election metadata plus time-aware `effectiveStatus`.
    function getElection(bytes32 electionId) external view returns (ElectionSummary memory summary) {
        Election storage e = _requireElection(electionId);
        summary = ElectionSummary({
            id: e.id,
            organiser: e.organiser,
            openTime: e.openTime,
            closeTime: e.closeTime,
            status: e.status,
            effectiveStatus: _effectiveStatus(e),
            createdAt: e.createdAt,
            contestCount: e.contests.length,
            title: e.title
        });
    }

    /// @notice Returns all ballot contests and options for an election.
    function getElectionContests(bytes32 electionId) external view returns (Contest[] memory contests) {
        Election storage e = _requireElection(electionId);
        uint256 len = e.contests.length;
        contests = new Contest[](len);
        for (uint256 i = 0; i < len; i++) {
            contests[i] = e.contests[i];
        }
    }

    /// @notice Returns true only when the election is `Open` and current time is in [openTime, closeTime).
    function isVotingLive(bytes32 electionId) external view returns (bool) {
        Election storage e = _requireElection(electionId);
        return e.status == ElectionStatus.Open
            && block.timestamp >= e.openTime
            && block.timestamp < e.closeTime;
    }

    /// @notice Total number of created elections.
    function electionCount() external view returns (uint256) {
        return _electionIds.length;
    }

    /// @notice Paginated slice of election IDs in creation order.
    function getElectionIds(uint256 offset, uint256 limit) external view returns (bytes32[] memory page) {
        uint256 total = _electionIds.length;
        if (offset >= total || limit == 0) return new bytes32[](0);

        uint256 remaining = total - offset;
        uint256 count = limit < remaining ? limit : remaining;
        page = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            page[i] = _electionIds[offset + i];
        }
    }

    function _requireElection(bytes32 electionId) internal view returns (Election storage e) {
        e = _elections[electionId];
        if (e.organiser == address(0)) revert ElectionNotFound(electionId);
    }

    function _effectiveStatus(Election storage e) internal view returns (ElectionStatus) {
        if (e.status == ElectionStatus.Open && block.timestamp >= e.closeTime) {
            return ElectionStatus.Closed;
        }
        return e.status;
    }

    function _validateConfig(ElectionConfig calldata cfg) internal view {
        if (cfg.organiser == address(0)) revert InvalidAddress();
        uint256 titleLen = bytes(cfg.title).length;
        if (titleLen == 0 || titleLen > MAX_TITLE_BYTES) revert InvalidTitle();
        if (cfg.closeTime <= cfg.openTime || cfg.closeTime <= block.timestamp) {
            revert InvalidSchedule(cfg.openTime, cfg.closeTime);
        }
        if (cfg.contests.length == 0 || cfg.contests.length > MAX_CONTESTS) {
            revert InvalidContestCount();
        }

        for (uint256 i = 0; i < cfg.contests.length; i++) {
            Contest calldata c = cfg.contests[i];
            if (bytes(c.title).length == 0) revert InvalidContestTitle(i);
            uint256 optLen = c.options.length;
            if (optLen < 2 || optLen > MAX_OPTIONS_PER_CONTEST) revert InvalidOptionCount(i);
            if (c.maxChoices == 0 || c.maxChoices > optLen) {
                revert InvalidMaxChoices(i, c.maxChoices, optLen);
            }
            for (uint256 j = 0; j < optLen; j++) {
                if (bytes(c.options[j]).length == 0) revert InvalidOptionText(i, j);
            }
        }
    }

    function _setContests(Election storage e, Contest[] calldata contests) internal {
        delete e.contests;
        for (uint256 i = 0; i < contests.length; i++) {
            Contest storage dst = e.contests.push();
            dst.title = contests[i].title;
            dst.maxChoices = contests[i].maxChoices;
            for (uint256 j = 0; j < contests[i].options.length; j++) {
                dst.options.push(contests[i].options[j]);
            }
        }
    }
}
