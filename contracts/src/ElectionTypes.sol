// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Lifecycle state of a Ballotra election.
enum ElectionStatus {
    Draft,       // 0: Created; title, contests, and schedule can still be edited
    RollLocked,  // 1: Voter roll Merkle root and trustees locked; waiting to open
    Open,        // 2: Voting active within [openTime, closeTime)
    Closed,      // 3: Voting window ended; awaiting trustee unlock
    Tallied,     // 4: Decrypted keys / final tally published for public recount
    Cancelled    // 5: Aborted before voting opened (forbidden once Open)
}

/// @notice One race, position, or resolution inside an election ballot.
struct Contest {
    string title;      // e.g. "President" or "Approve 2026 Dividend?"
    uint8 maxChoices;  // 1 for single-choice; >1 for multi-seat (<= options.length)
    string[] options;  // At least 2 non-empty choices
}

/// @notice Input payload when creating or updating a draft election.
struct ElectionConfig {
    string title;
    uint64 openTime;
    uint64 closeTime;
    address organiser;
    Contest[] contests;
}

/// @notice On-chain election record.
/// @dev Fixed-width fields are ordered for tight EVM slot packing.
struct Election {
    bytes32 id;
    address organiser;     // 20 B ─┐
    uint64 openTime;       //  8 B  │ slot 1 (28 B)
    uint64 closeTime;      //  8 B ─┼─ slot 2 (17 B)
    ElectionStatus status; //  1 B  │
    uint64 createdAt;      //  8 B ─┘
    string title;
    Contest[] contests;
}

/// @notice Lightweight metadata view for an election (omits nested Contest[] arrays).
struct ElectionSummary {
    bytes32 id;
    address organiser;
    uint64 openTime;
    uint64 closeTime;
    ElectionStatus status;
    ElectionStatus effectiveStatus;
    uint64 createdAt;
    uint256 contestCount;
    string title;
}

error Unauthorized();
error InvalidAddress();
error ElectionNotFound(bytes32 electionId);
error InvalidElectionStatus(bytes32 electionId, ElectionStatus current, ElectionStatus expected);
error CannotCancelAfterOpen(bytes32 electionId, ElectionStatus current);
error InvalidTitle();
error InvalidSchedule(uint64 openTime, uint64 closeTime);
error InvalidContestCount();
error InvalidContestTitle(uint256 contestIndex);
error InvalidOptionCount(uint256 contestIndex);
error InvalidOptionText(uint256 contestIndex, uint256 optionIndex);
error InvalidMaxChoices(uint256 contestIndex, uint8 maxChoices, uint256 optionCount);
error VotingWindowStillOpen(bytes32 electionId, uint64 closeTime, uint64 currentTime);
error VotingWindowEnded(bytes32 electionId, uint64 closeTime, uint64 currentTime);
