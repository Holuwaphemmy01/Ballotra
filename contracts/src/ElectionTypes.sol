// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Lifecycle state of a Ballotra election.
enum ElectionStatus {
    Draft,       // 0: Created; title, contests, schedule, and roll can still be edited
    RollLocked,  // 1: Voter roll Merkle root approved by k-of-n registrars; waiting to open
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

/// @notice Independent registrar authorized to attest to the voter roll root.
struct Registrar {
    address addr;        // EVM address for direct calls or EIP-712 signature recovery
    bytes32 pqcKeyHash;  // Optional keccak256(ML-DSA-87 pubkey) for PQ approvals
}

/// @notice Voter roll governance state and public election counters.
struct RollStatus {
    bytes32 rollRoot;
    uint32 eligibleCount;
    uint32 passesIssued;
    uint32 ballotsCast;
    uint32 proposalNonce;
    uint8 threshold;
    uint8 registrarCount;
    uint8 approvalCount;
    bool locked;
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

/// @notice Publicly auditable voter participation counters for an election.
struct PublicCounters {
    uint32 eligible;
    uint32 passesIssued;
    uint32 ballotsCast;
    uint32 unissuedEligible;
    uint32 uncastPasses;
}

/// @notice 2-of-3 ML-DSA-87 issuer signatures authorizing one anonymous `passId`.
struct PassProof {
    uint8[2] signerIndices;  // Two distinct issuer indices in {0, 1, 2}
    bytes[2] pubkeys;        // Corresponding 2592-byte ML-DSA-87 public keys
    bytes[2] signatures;     // Corresponding 4627-byte ML-DSA-87 signatures
}

/// @notice Encrypted ballot payload generated in the voter's browser.
struct BallotPayload {
    bytes iv;                 // 12-byte AES-256-GCM nonce
    bytes ciphertext;         // AES-256-GCM encrypted choices + 16-byte auth tag
    bytes[3] sealedShares;    // 2-of-3 Shamir shares sealed with ML-KEM-1024 (qoreseal)
}

/// @notice On-chain receipt commitment confirming a ballot was counted.
struct BallotReceipt {
    uint32 ballotIndex;       // 1-based sequence number in the election
    bytes32 payloadHash;      // keccak256(abi.encode(iv, ciphertext, sealedShares))
}

/// @notice Trustee authorized to hold 1-of-3 ML-KEM-1024 decryption shares.
struct Trustee {
    address addr;        // EVM address for direct unlock or EIP-712 relayer submission
    bytes kemPubkey;     // 1568 B (ML-KEM-1024) or 1600 B (ML-KEM-1024 + X25519 hybrid)
}

/// @notice On-chain status of the 3 trustees and post-close unlock progress.
struct TrusteeStatus {
    bool configured;
    uint8 unlockedCount;
    address[3] addrs;
    bytes32[3] pubkeyHashes;
    bool[3] unlocked;
}

/// @notice Finalized election tally posted after close and >= 2 trustee unlocks.
struct ElectionResult {
    bool posted;
    uint32 ballotsCast;
    uint32 invalidBallots;
    uint64 postedAt;
    address postedBy;
    bytes32 tallyDigest; // keccak256 over canonical off-chain recount bundle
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

error InvalidRegistrarCount();
error InvalidRegistrarThreshold(uint8 threshold, uint256 count);
error DuplicateRegistrar(address registrar);
error OrganiserCannotBeRegistrar(address organiser);
error RegistrarsNotConfigured(bytes32 electionId);
error RollNotProposed(bytes32 electionId);
error RollAlreadyLocked(bytes32 electionId);
error InvalidRollRoot();
error InvalidEligibleCount();
error RollProposalMismatch(bytes32 expectedRoot, uint32 expectedCount);
error NotRegistrar(address account);
error AlreadyApprovedRoll(bytes32 electionId, address registrar);
error InvalidApprovalSignature();
error PqcKeyNotConfigured(address registrar);

error InvalidPassDelta();
error PassesExceedEligible(bytes32 electionId, uint64 requestedTotal, uint32 eligibleCount);
error BallotsExceedPasses(bytes32 electionId, uint32 ballotsCast, uint32 passesIssued);
error VotingWindowNotStarted(bytes32 electionId, uint64 openTime, uint64 currentTime);

error IssuersNotConfigured(bytes32 electionId);
error InvalidIssuerKeyHash();
error DuplicateIssuerKey(bytes32 keyHash);
error InvalidIssuerIndex(uint8 index);
error DuplicateIssuerSigner(uint8 index);
error InvalidIssuerKeyLength(uint256 length);
error InvalidPassSignatureLength(uint256 length);
error InvalidPassId();
error PassAlreadyUsed(bytes32 electionId, bytes32 passId);
error InvalidPassSignature(uint8 signerIndex);

error InvalidBallotIvLength(uint256 length);
error InvalidCiphertextLength(uint256 length);
error InvalidSealedShareLength(uint8 trusteeIndex, uint256 length);
error ReceiptNotFound(bytes32 electionId, bytes32 receiptCode);

error TrusteesNotConfigured(bytes32 electionId);
error DuplicateTrustee(address trustee);
error DuplicateTrusteeKey(bytes32 keyHash);
error InvalidTrusteePubkeyLength(uint256 length);
error InvalidTrusteeIndex(uint8 index);
error InvalidDecryptionKeyLength(uint256 length);
error TrusteeAlreadyUnlocked(bytes32 electionId, uint8 trusteeIndex);
error TrusteesNotUnlocked(bytes32 electionId, uint8 unlockedCount);
error InvalidTallyContestCount(uint256 provided, uint256 expected);
error InvalidTallyOptionCount(uint256 contestIndex, uint256 provided, uint256 expected);
error TallyExceedsBallotsCast(uint256 contestIndex, uint256 totalVotes, uint256 maxAllowed);
error InvalidBallotsExceedCast(uint32 invalidBallots, uint32 ballotsCast);
error ResultAlreadyPosted(bytes32 electionId);
error ResultNotPosted(bytes32 electionId);
error ReentrancyGuard();
error PageLimitExceeded(uint256 requested, uint256 maxAllowed);
