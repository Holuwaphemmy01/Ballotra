// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// src/ElectionTypes.sol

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

// src/Ballotra.sol

/// @title Ballotra
/// @notice Post-quantum, trust-minimized election registry and lifecycle contract on QoreChain EVM.
/// @dev Phase 1: election metadata, multi-contest ballot options, schedule, relayer support,
///      k-of-n registrar voter-roll locking, 2-of-3 ML-DSA-87 pass checks, encrypted ballot events,
///      and post-close trustee decryption key publication.
///      Intentional non-ERC design: Ballotra is a governance/voting registry, not a fungible or
///      non-fungible token, and intentionally does not implement ERC-20, ERC-721, or ERC-1155.
contract Ballotra {
    uint256 public constant MAX_TITLE_BYTES = 160;
    uint256 public constant MAX_CONTESTS = 32;
    uint256 public constant MAX_OPTIONS_PER_CONTEST = 64;
    uint256 public constant MAX_REGISTRARS = 16;
    uint256 public constant MAX_PAGE_SIZE = 100;
    uint256 public constant ML_DSA_87_PUBKEY_BYTES = 2592;
    uint256 public constant ML_DSA_87_SIG_BYTES = 4627;
    uint256 public constant BALLOT_IV_BYTES = 12;
    uint256 public constant MIN_CIPHERTEXT_BYTES = 17;
    uint256 public constant MAX_CIPHERTEXT_BYTES = 4096;
    uint256 public constant MIN_SEALED_SHARE_BYTES = 1600;
    uint256 public constant MAX_SEALED_SHARE_BYTES = 2048;
    uint256 public constant ML_KEM_1024_PUBKEY_BYTES = 1568;
    uint256 public constant HYBRID_KEM_PUBKEY_BYTES = 1600;
    uint256 public constant QORESEAL_SEED_BYTES = 32;
    uint256 public constant ML_KEM_1024_SK_BYTES = 3168;
    uint256 public constant HYBRID_KEM_SK_BYTES = 3200;

    bytes16 public constant PASS_DOMAIN = "BALLOTRA_PASS_V1";
    bytes19 public constant RECEIPT_DOMAIN = "BALLOTRA_RECEIPT_V1";
    address public constant PQC_VERIFY_PRECOMPILE = 0x0000000000000000000000000000000000000a01;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("Ballotra");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 public constant ROLL_APPROVAL_TYPEHASH =
        keccak256("RollApproval(bytes32 electionId,bytes32 rollRoot,uint32 eligibleCount,uint32 proposalNonce)");
    bytes32 public constant TRUSTEE_UNLOCK_TYPEHASH =
        keccak256("TrusteeUnlock(bytes32 electionId,uint8 trusteeIndex,bytes32 keyHash)");

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public owner;
    uint256 public electionNonce;
    uint256 private _reentrancyLock = 1;

    mapping(address => bool) public isRelayer;
    mapping(bytes32 => Election) private _elections;
    bytes32[] private _electionIds;

    mapping(bytes32 => RollStatus) private _rolls;
    mapping(bytes32 => Registrar[]) private _registrars;
    mapping(bytes32 => mapping(address => bool)) private _isRegistrar;
    mapping(bytes32 => mapping(address => bytes32)) private _registrarPqcKeyHash;
    mapping(bytes32 => mapping(uint32 => mapping(address => bool))) private _hasApprovedRoll;

    mapping(bytes32 => bytes32[3]) private _issuerKeyHashes;
    mapping(bytes32 => bool) public issuersConfigured;
    mapping(bytes32 => mapping(bytes32 => bool)) private _usedPasses;
    mapping(bytes32 => mapping(bytes32 => BallotReceipt)) private _receipts;
    mapping(bytes32 => TrusteeStatus) private _trustees;
    mapping(bytes32 => ElectionResult) private _results;
    mapping(bytes32 => mapping(uint256 => uint32[])) private _contestTallies;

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
    event PassesIssuedRecorded(
        bytes32 indexed electionId,
        uint32 delta,
        uint32 passesIssued,
        uint32 eligibleCount,
        address indexed actor
    );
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

    modifier onlyOwner() {
        _onlyOwner();
        _;
    }

    modifier onlyRelayer() {
        _onlyRelayer();
        _;
    }

    modifier onlyOrganiserOrRelayer(bytes32 electionId) {
        _onlyOrganiserOrRelayer(electionId);
        _;
    }

    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    function _nonReentrantBefore() internal {
        if (_reentrancyLock != 1) revert ReentrancyGuard();
        _reentrancyLock = 2;
    }

    function _nonReentrantAfter() internal {
        _reentrancyLock = 1;
    }

    function _onlyOwner() internal view {
        if (msg.sender != owner) revert Unauthorized();
    }

    function _onlyRelayer() internal view {
        if (!isRelayer[msg.sender]) revert Unauthorized();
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

    /// @notice Configures the `n` independent registrars and `k` approval threshold while `Draft`.
    /// @dev Changing registrars resets any active un-locked roll proposal and invalidates prior approvals.
    function setRegistrars(bytes32 electionId, Registrar[] calldata registrars, uint8 threshold)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }
        RollStatus storage r = _rolls[electionId];
        if (r.locked) revert RollAlreadyLocked(electionId);
        if (registrars.length == 0 || registrars.length > MAX_REGISTRARS) revert InvalidRegistrarCount();
        if (threshold == 0 || threshold > registrars.length) {
            revert InvalidRegistrarThreshold(threshold, registrars.length);
        }

        Registrar[] storage existing = _registrars[electionId];
        for (uint256 i = 0; i < existing.length; i++) {
            address oldAddr = existing[i].addr;
            _isRegistrar[electionId][oldAddr] = false;
            _registrarPqcKeyHash[electionId][oldAddr] = bytes32(0);
        }
        delete _registrars[electionId];

        for (uint256 i = 0; i < registrars.length; i++) {
            address regAddr = registrars[i].addr;
            if (regAddr == address(0)) revert InvalidAddress();
            if (regAddr == e.organiser) revert OrganiserCannotBeRegistrar(e.organiser);
            if (_isRegistrar[electionId][regAddr]) revert DuplicateRegistrar(regAddr);

            _isRegistrar[electionId][regAddr] = true;
            _registrarPqcKeyHash[electionId][regAddr] = registrars[i].pqcKeyHash;
            _registrars[electionId].push(registrars[i]);
        }

        r.registrarCount = uint8(registrars.length);
        r.threshold = threshold;
        r.proposalNonce += 1;
        r.rollRoot = bytes32(0);
        r.eligibleCount = 0;
        r.approvalCount = 0;

        emit RegistrarsUpdated(electionId, registrars.length, threshold, msg.sender);
    }

    /// @notice Proposes a voter roll Merkle root and eligible headcount for registrar approval.
    /// @dev Re-proposing before lock increments `proposalNonce` and clears prior approvals.
    function proposeRoll(bytes32 electionId, bytes32 rollRoot, uint32 eligibleCount)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }
        RollStatus storage r = _rolls[electionId];
        if (r.locked) revert RollAlreadyLocked(electionId);
        if (r.registrarCount == 0) revert RegistrarsNotConfigured(electionId);
        if (rollRoot == bytes32(0)) revert InvalidRollRoot();
        if (eligibleCount == 0) revert InvalidEligibleCount();

        r.proposalNonce += 1;
        r.rollRoot = rollRoot;
        r.eligibleCount = eligibleCount;
        r.approvalCount = 0;

        emit RollProposed(electionId, r.proposalNonce, rollRoot, eligibleCount, msg.sender);
    }

    /// @notice Direct approval by a configured registrar (`msg.sender`).
    function approveRoll(bytes32 electionId, bytes32 rollRoot, uint32 eligibleCount) external {
        RollStatus storage r = _validateApprovalTarget(electionId, rollRoot, eligibleCount, msg.sender);
        _recordRollApproval(electionId, r, msg.sender);
    }

    /// @notice Relayer-submitted approval authenticated by a registrar's EIP-712 ECDSA signature.
    function approveRollWithSig(
        bytes32 electionId,
        bytes32 rollRoot,
        uint32 eligibleCount,
        address registrar,
        bytes calldata signature
    ) external {
        RollStatus storage r = _validateApprovalTarget(electionId, rollRoot, eligibleCount, registrar);

        bytes32 structHash = keccak256(
            abi.encode(ROLL_APPROVAL_TYPEHASH, electionId, rollRoot, eligibleCount, r.proposalNonce)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));

        if (_recoverSigner(digest, signature) != registrar) revert InvalidApprovalSignature();
        _recordRollApproval(electionId, r, registrar);
    }

    /// @notice Relayer-submitted approval authenticated by a registrar's ML-DSA-87 signature via `pqcVerify`.
    function approveRollWithPqc(
        bytes32 electionId,
        bytes32 rollRoot,
        uint32 eligibleCount,
        address registrar,
        bytes calldata pubkey,
        bytes calldata signature
    ) external nonReentrant {
        RollStatus storage r = _validateApprovalTarget(electionId, rollRoot, eligibleCount, registrar);
        bytes32 expectedHash = _registrarPqcKeyHash[electionId][registrar];
        if (expectedHash == bytes32(0)) revert PqcKeyNotConfigured(registrar);
        if (keccak256(pubkey) != expectedHash) revert InvalidApprovalSignature();

        bytes memory message = abi.encodePacked(
            "BALLOTRA_ROLL_V1",
            block.chainid,
            address(this),
            electionId,
            rollRoot,
            eligibleCount,
            r.proposalNonce
        );
        if (!_verifyPqc(pubkey, signature, message)) revert InvalidApprovalSignature();

        _recordRollApproval(electionId, r, registrar);
    }

    /// @notice Records `delta` newly issued voting passes on-chain without linking pass IDs to members.
    /// @dev Restricted to authorized relayers; requires locked roll, configured issuers & trustees,
    ///      `RollLocked` or `Open` status, and `block.timestamp < closeTime`.
    function recordPassesIssued(bytes32 electionId, uint32 delta) external onlyRelayer {
        if (delta == 0) revert InvalidPassDelta();

        Election storage e = _requireElection(electionId);
        if (e.status != ElectionStatus.RollLocked && e.status != ElectionStatus.Open) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Open);
        }
        RollStatus storage r = _rolls[electionId];
        if (!r.locked) revert RollNotProposed(electionId);
        if (!issuersConfigured[electionId]) revert IssuersNotConfigured(electionId);
        if (!_trustees[electionId].configured) revert TrusteesNotConfigured(electionId);
        if (block.timestamp >= e.closeTime) {
            revert VotingWindowEnded(electionId, e.closeTime, uint64(block.timestamp));
        }

        uint64 nextTotal = uint64(r.passesIssued) + uint64(delta);
        if (nextTotal > r.eligibleCount) {
            revert PassesExceedEligible(electionId, nextTotal, r.eligibleCount);
        }

        // Safe cast: nextTotal <= r.eligibleCount <= type(uint32).max
        // forge-lint: disable-next-line(unsafe-typecast)
        r.passesIssued = uint32(nextTotal);
        emit PassesIssuedRecorded(electionId, delta, r.passesIssued, r.eligibleCount, msg.sender);
    }

    /// @notice Configures the 3 distinct ML-DSA-87 pass-issuer key commitments before voting opens.
    /// @dev Frozen permanently once `Open` (and disallowed once `Cancelled` or later).
    function setIssuers(bytes32 electionId, bytes32[3] calldata keyHashes)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft && e.status != ElectionStatus.RollLocked) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }
        if (keyHashes[0] == bytes32(0) || keyHashes[1] == bytes32(0) || keyHashes[2] == bytes32(0)) {
            revert InvalidIssuerKeyHash();
        }
        if (keyHashes[0] == keyHashes[1]) revert DuplicateIssuerKey(keyHashes[0]);
        if (keyHashes[0] == keyHashes[2]) revert DuplicateIssuerKey(keyHashes[0]);
        if (keyHashes[1] == keyHashes[2]) revert DuplicateIssuerKey(keyHashes[1]);

        _issuerKeyHashes[electionId] = keyHashes;
        issuersConfigured[electionId] = true;
        emit IssuersConfigured(electionId, keyHashes, msg.sender);
    }

    /// @notice Configures the 3 distinct trustees and their per-election ML-KEM-1024 public keys.
    /// @dev Allowed while `Draft` or `RollLocked`; frozen once voting opens.
    function setTrustees(bytes32 electionId, Trustee[3] calldata trustees)
        external
        onlyOrganiserOrRelayer(electionId)
    {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.Draft && e.status != ElectionStatus.RollLocked) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }

        address[3] memory addrs;
        bytes32[3] memory keyHashes;
        bytes[3] memory pubkeys;

        for (uint256 i = 0; i < 3; i++) {
            address addr = trustees[i].addr;
            if (addr == address(0)) revert InvalidAddress();
            uint256 pkLen = trustees[i].kemPubkey.length;
            if (pkLen != ML_KEM_1024_PUBKEY_BYTES && pkLen != HYBRID_KEM_PUBKEY_BYTES) {
                revert InvalidTrusteePubkeyLength(pkLen);
            }
            bytes32 h = keccak256(trustees[i].kemPubkey);
            for (uint256 j = 0; j < i; j++) {
                if (addrs[j] == addr) revert DuplicateTrustee(addr);
                if (keyHashes[j] == h) revert DuplicateTrusteeKey(h);
            }
            addrs[i] = addr;
            keyHashes[i] = h;
            pubkeys[i] = trustees[i].kemPubkey;
        }

        TrusteeStatus storage ts = _trustees[electionId];
        ts.configured = true;
        ts.unlockedCount = 0;
        ts.addrs = addrs;
        ts.pubkeyHashes = keyHashes;
        ts.unlocked = [false, false, false];

        emit TrusteesConfigured(electionId, addrs, pubkeys, msg.sender);
    }

    /// @notice Opens an election whose roll, issuers, and trustees are locked (`RollLocked` -> `Open`).
    function openElection(bytes32 electionId) external onlyOrganiserOrRelayer(electionId) {
        Election storage e = _elections[electionId];
        if (e.status != ElectionStatus.RollLocked) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.RollLocked);
        }
        if (!issuersConfigured[electionId]) revert IssuersNotConfigured(electionId);
        if (!_trustees[electionId].configured) revert TrusteesNotConfigured(electionId);
        if (block.timestamp >= e.closeTime) {
            revert VotingWindowEnded(electionId, e.closeTime, uint64(block.timestamp));
        }

        e.status = ElectionStatus.Open;
        emit ElectionStatusChanged(electionId, ElectionStatus.RollLocked, ElectionStatus.Open, msg.sender, "");
    }

    /// @notice Casts an encrypted ballot using a single-use 2-of-3 ML-DSA-87 pass.
    /// @dev Verifies live voting window & pass cap, consumes `passId` once, stores a compact
    ///      `BallotReceipt` commitment, emits the full ciphertext + 3 sealed shares in `BallotCast`,
    ///      and returns `(receiptCode, ballotIndex)`.
    function castBallot(
        bytes32 electionId,
        bytes32 passId,
        PassProof calldata proof,
        BallotPayload calldata ballot
    ) external nonReentrant returns (bytes32 receiptCode, uint32 ballotIndex) {
        // Checks (all pure, view, and read-only ML-DSA staticcall checks before state writes)
        _validateBallotPayload(ballot);
        ballotIndex = _checkCanIncrementBallotsCast(electionId);
        _validatePassCore(electionId, passId, proof, true);

        bytes32 payloadHash = keccak256(
            abi.encode(
                ballot.iv,
                ballot.ciphertext,
                ballot.sealedShares[0],
                ballot.sealedShares[1],
                ballot.sealedShares[2]
            )
        );
        receiptCode = keccak256(
            abi.encodePacked(RECEIPT_DOMAIN, block.chainid, address(this), electionId, passId, payloadHash, ballotIndex)
        );

        // Effects
        _usedPasses[electionId][passId] = true;
        _rolls[electionId].ballotsCast = ballotIndex;
        _receipts[electionId][receiptCode] = BallotReceipt({
            ballotIndex: ballotIndex,
            payloadHash: payloadHash
        });

        emit PassConsumed(electionId, passId, proof.signerIndices);
        emit BallotCast(
            electionId,
            ballotIndex,
            receiptCode,
            passId,
            payloadHash,
            ballot.iv,
            ballot.ciphertext,
            ballot.sealedShares
        );
    }

    /// @notice Marks an expired `Open` election as `Closed` once `block.timestamp >= closeTime`.
    /// @dev Permissionless after `closeTime` so an unresponsive organiser cannot stall trustee unlock.
    function close(bytes32 electionId) external {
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

    /// @notice Publishes a trustee's per-election decryption key after `closeTime` (direct caller).
    /// @dev Auto-closes an expired `Open` election so trustees are never blocked if `close()` was not called yet.
    function publishTrusteeKey(
        bytes32 electionId,
        uint8 trusteeIndex,
        bytes calldata decryptionKey
    ) external {
        _ensureClosedAfterCloseTime(electionId);
        if (trusteeIndex >= 3) revert InvalidTrusteeIndex(trusteeIndex);
        TrusteeStatus storage ts = _trustees[electionId];
        if (!ts.configured) revert TrusteesNotConfigured(electionId);
        if (msg.sender != ts.addrs[trusteeIndex]) revert Unauthorized();

        _recordTrusteeUnlock(electionId, ts, trusteeIndex, decryptionKey);
    }

    /// @notice Relayer-submitted trustee key unlock authenticated by the trustee's EIP-712 signature.
    function publishTrusteeKeyWithSig(
        bytes32 electionId,
        uint8 trusteeIndex,
        bytes calldata decryptionKey,
        bytes calldata signature
    ) external {
        _ensureClosedAfterCloseTime(electionId);
        if (trusteeIndex >= 3) revert InvalidTrusteeIndex(trusteeIndex);
        TrusteeStatus storage ts = _trustees[electionId];
        if (!ts.configured) revert TrusteesNotConfigured(electionId);

        bytes32 structHash = keccak256(
            abi.encode(TRUSTEE_UNLOCK_TYPEHASH, electionId, trusteeIndex, keccak256(decryptionKey))
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != ts.addrs[trusteeIndex]) {
            revert InvalidApprovalSignature();
        }

        _recordTrusteeUnlock(electionId, ts, trusteeIndex, decryptionKey);
    }

    /// @notice Finalizes and publishes the official tally after `closeTime` and >= 2 trustee unlocks.
    /// @dev Transitions `Closed` -> `Tallied` permanently; anyone can independently recount from events.
    function postResult(
        bytes32 electionId,
        uint32[][] calldata optionVotes,
        uint32 invalidBallots,
        bytes32 tallyDigest
    ) external onlyOrganiserOrRelayer(electionId) {
        Election storage e = _ensureClosedAfterCloseTime(electionId);
        TrusteeStatus storage ts = _trustees[electionId];
        if (ts.unlockedCount < 2) revert TrusteesNotUnlocked(electionId, ts.unlockedCount);
        if (_results[electionId].posted) revert ResultAlreadyPosted(electionId);

        RollStatus storage r = _rolls[electionId];
        if (invalidBallots > r.ballotsCast) {
            revert InvalidBallotsExceedCast(invalidBallots, r.ballotsCast);
        }

        uint256 contestLen = e.contests.length;
        if (optionVotes.length != contestLen) {
            revert InvalidTallyContestCount(optionVotes.length, contestLen);
        }

        for (uint256 i = 0; i < contestLen; i++) {
            _storeContestTally(
                electionId,
                i,
                optionVotes[i],
                e.contests[i].options.length,
                r.ballotsCast,
                e.contests[i].maxChoices
            );
        }

        _results[electionId] = ElectionResult({
            posted: true,
            ballotsCast: r.ballotsCast,
            invalidBallots: invalidBallots,
            postedAt: uint64(block.timestamp),
            postedBy: msg.sender,
            tallyDigest: tallyDigest
        });
        e.status = ElectionStatus.Tallied;

        emit ResultPosted(electionId, r.ballotsCast, invalidBallots, tallyDigest, msg.sender);
        emit ElectionStatusChanged(
            electionId,
            ElectionStatus.Closed,
            ElectionStatus.Tallied,
            msg.sender,
            "Result posted"
        );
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

    /// @notice Returns the EIP-712 domain separator bound to the current chain ID and contract address.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this)));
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

    /// @notice Returns the voter roll status and public counters for an election.
    function getRollStatus(bytes32 electionId) external view returns (RollStatus memory) {
        _requireElection(electionId);
        return _rolls[electionId];
    }

    /// @notice Returns public participation counters (`ballotsCast <= passesIssued <= eligible`).
    function getPublicCounters(bytes32 electionId) external view returns (PublicCounters memory counters) {
        _requireElection(electionId);
        RollStatus storage r = _rolls[electionId];
        counters = PublicCounters({
            eligible: r.eligibleCount,
            passesIssued: r.passesIssued,
            ballotsCast: r.ballotsCast,
            unissuedEligible: r.eligibleCount - r.passesIssued,
            uncastPasses: r.passesIssued - r.ballotsCast
        });
    }

    /// @notice Returns all configured registrars for an election.
    function getRegistrars(bytes32 electionId) external view returns (Registrar[] memory list) {
        _requireElection(electionId);
        Registrar[] storage stored = _registrars[electionId];
        list = new Registrar[](stored.length);
        for (uint256 i = 0; i < stored.length; i++) {
            list[i] = stored[i];
        }
    }

    /// @notice Returns whether `registrar` has approved the active roll proposal.
    function hasRegistrarApproved(bytes32 electionId, address registrar) external view returns (bool) {
        _requireElection(electionId);
        uint32 nonce = _rolls[electionId].proposalNonce;
        if (nonce == 0) return false;
        return _hasApprovedRoll[electionId][nonce][registrar];
    }

    /// @notice Returns true only when the election is `Open` and current time is in [openTime, closeTime).
    function isVotingLive(bytes32 electionId) external view returns (bool) {
        Election storage e = _requireElection(electionId);
        return e.status == ElectionStatus.Open
            && block.timestamp >= e.openTime
            && block.timestamp < e.closeTime;
    }

    /// @notice Returns the canonical 132-byte pass message signed by the 2-of-3 ML-DSA-87 issuers.
    function passMessage(bytes32 electionId, bytes32 passId) public view returns (bytes memory) {
        return abi.encodePacked(PASS_DOMAIN, block.chainid, address(this), electionId, passId);
    }

    /// @notice Dry-run verification of a 2-of-3 ML-DSA-87 voting pass via `pqcVerify`.
    function verifyPass(
        bytes32 electionId,
        bytes32 passId,
        PassProof calldata proof
    ) external view returns (bool) {
        _requireElection(electionId);
        return _validatePassCore(electionId, passId, proof, false);
    }

    /// @notice Returns whether `passId` has already been spent on-chain for `electionId`.
    function isPassUsed(bytes32 electionId, bytes32 passId) external view returns (bool) {
        _requireElection(electionId);
        return _usedPasses[electionId][passId];
    }

    /// @notice Returns the 3 configured issuer ML-DSA-87 public key hashes for `electionId`.
    function getIssuers(bytes32 electionId) external view returns (bytes32[3] memory) {
        _requireElection(electionId);
        return _issuerKeyHashes[electionId];
    }

    /// @notice Returns the on-chain receipt commitment for `receiptCode`.
    function getBallotReceipt(bytes32 electionId, bytes32 receiptCode)
        external
        view
        returns (BallotReceipt memory receipt)
    {
        _requireElection(electionId);
        receipt = _receipts[electionId][receiptCode];
        if (receipt.ballotIndex == 0) revert ReceiptNotFound(electionId, receiptCode);
    }

    /// @notice Returns whether `receiptCode` corresponds to a counted ballot in `electionId`.
    function hasReceipt(bytes32 electionId, bytes32 receiptCode) external view returns (bool) {
        _requireElection(electionId);
        return _receipts[electionId][receiptCode].ballotIndex != 0;
    }

    /// @notice Returns the 3 configured trustees and their post-close unlock progress.
    function getTrusteeStatus(bytes32 electionId) external view returns (TrusteeStatus memory) {
        _requireElection(electionId);
        return _trustees[electionId];
    }

    /// @notice Returns the finalized election tally summary once posted.
    function getResult(bytes32 electionId) external view returns (ElectionResult memory res) {
        _requireElection(electionId);
        res = _results[electionId];
        if (!res.posted) revert ResultNotPosted(electionId);
    }

    /// @notice Returns per-option vote totals for `contestIndex` once the result is posted.
    function getContestTally(bytes32 electionId, uint256 contestIndex) external view returns (uint32[] memory) {
        Election storage e = _requireElection(electionId);
        if (!_results[electionId].posted) revert ResultNotPosted(electionId);
        if (contestIndex >= e.contests.length) {
            revert InvalidTallyContestCount(contestIndex, e.contests.length);
        }
        return _contestTallies[electionId][contestIndex];
    }

    /// @notice Total number of created elections.
    function electionCount() external view returns (uint256) {
        return _electionIds.length;
    }

    /// @notice Paginated slice of election IDs in creation order (capped at `MAX_PAGE_SIZE`).
    function getElectionIds(uint256 offset, uint256 limit) external view returns (bytes32[] memory page) {
        if (limit > MAX_PAGE_SIZE) {
            revert PageLimitExceeded(limit, MAX_PAGE_SIZE);
        }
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

    function _validateApprovalTarget(
        bytes32 electionId,
        bytes32 rollRoot,
        uint32 eligibleCount,
        address registrar
    ) internal view returns (RollStatus storage r) {
        Election storage e = _requireElection(electionId);
        if (e.status != ElectionStatus.Draft) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Draft);
        }
        r = _rolls[electionId];
        if (r.locked) revert RollAlreadyLocked(electionId);
        if (r.rollRoot == bytes32(0)) revert RollNotProposed(electionId);
        if (r.rollRoot != rollRoot || r.eligibleCount != eligibleCount) {
            revert RollProposalMismatch(r.rollRoot, r.eligibleCount);
        }
        if (!_isRegistrar[electionId][registrar]) revert NotRegistrar(registrar);
        if (_hasApprovedRoll[electionId][r.proposalNonce][registrar]) {
            revert AlreadyApprovedRoll(electionId, registrar);
        }
    }

    function _recordRollApproval(bytes32 electionId, RollStatus storage r, address registrar) internal {
        _hasApprovedRoll[electionId][r.proposalNonce][registrar] = true;
        r.approvalCount += 1;

        emit RollApproved(electionId, r.proposalNonce, registrar, r.approvalCount, r.threshold, msg.sender);

        if (r.approvalCount >= r.threshold) {
            r.locked = true;
            _elections[electionId].status = ElectionStatus.RollLocked;
            emit RollLocked(electionId, r.rollRoot, r.eligibleCount, r.approvalCount);
            emit ElectionStatusChanged(
                electionId,
                ElectionStatus.Draft,
                ElectionStatus.RollLocked,
                msg.sender,
                "Roll approved"
            );
        }
    }

    function _recoverSigner(bytes32 digest, bytes calldata signature) internal pure returns (address signer) {
        if (signature.length != 65) revert InvalidApprovalSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) {
            revert InvalidApprovalSignature();
        }
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidApprovalSignature();
    }

    function _verifyPqc(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes memory message
    ) internal view returns (bool) {
        (bool ok, bytes memory ret) = PQC_VERIFY_PRECOMPILE.staticcall(
            abi.encodeWithSignature("pqcVerify(bytes,bytes,bytes)", pubkey, signature, message)
        );
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (bool));
    }

    /// @dev Verifies live voting window and pass capacity, returning checked `ballotsCast + 1`.
    function _checkCanIncrementBallotsCast(bytes32 electionId) internal view returns (uint32 nextBallotsCast) {
        Election storage e = _requireElection(electionId);
        if (e.status != ElectionStatus.Open) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Open);
        }
        if (block.timestamp < e.openTime) {
            revert VotingWindowNotStarted(electionId, e.openTime, uint64(block.timestamp));
        }
        if (block.timestamp >= e.closeTime) {
            revert VotingWindowEnded(electionId, e.closeTime, uint64(block.timestamp));
        }

        RollStatus storage r = _rolls[electionId];
        if (r.ballotsCast >= r.passesIssued) {
            revert BallotsExceedPasses(electionId, r.ballotsCast, r.passesIssued);
        }

        nextBallotsCast = r.ballotsCast + 1;
    }

    /// @dev Enforces live voting window and `ballotsCast + 1 <= passesIssued <= eligibleCount`.
    function _incrementBallotsCast(bytes32 electionId) internal returns (uint32 newBallotsCast) {
        newBallotsCast = _checkCanIncrementBallotsCast(electionId);
        _rolls[electionId].ballotsCast = newBallotsCast;
    }

    /// @dev Verifies 2-of-3 distinct ML-DSA-87 issuer signatures and marks `passId` spent.
    function _consumePass(
        bytes32 electionId,
        bytes32 passId,
        PassProof calldata proof
    ) internal {
        _requireElection(electionId);
        _validatePassCore(electionId, passId, proof, true);
        _usedPasses[electionId][passId] = true;
        emit PassConsumed(electionId, passId, proof.signerIndices);
    }

    function _validatePassCore(
        bytes32 electionId,
        bytes32 passId,
        PassProof calldata proof,
        bool revertOnFailure
    ) internal view returns (bool) {
        if (passId == bytes32(0)) {
            if (revertOnFailure) revert InvalidPassId();
            return false;
        }
        if (!issuersConfigured[electionId]) {
            if (revertOnFailure) revert IssuersNotConfigured(electionId);
            return false;
        }
        if (_usedPasses[electionId][passId]) {
            if (revertOnFailure) revert PassAlreadyUsed(electionId, passId);
            return false;
        }

        uint8 idx0 = proof.signerIndices[0];
        uint8 idx1 = proof.signerIndices[1];
        if (idx0 >= 3) {
            if (revertOnFailure) revert InvalidIssuerIndex(idx0);
            return false;
        }
        if (idx1 >= 3) {
            if (revertOnFailure) revert InvalidIssuerIndex(idx1);
            return false;
        }
        if (idx0 == idx1) {
            if (revertOnFailure) revert DuplicateIssuerSigner(idx0);
            return false;
        }

        bytes memory message = passMessage(electionId, passId);
        bytes32[3] storage keyHashes = _issuerKeyHashes[electionId];

        for (uint256 i = 0; i < 2; i++) {
            uint8 idx = proof.signerIndices[i];
            bytes calldata pubkey = proof.pubkeys[i];
            bytes calldata signature = proof.signatures[i];

            if (pubkey.length != ML_DSA_87_PUBKEY_BYTES) {
                if (revertOnFailure) revert InvalidIssuerKeyLength(pubkey.length);
                return false;
            }
            if (signature.length != ML_DSA_87_SIG_BYTES) {
                if (revertOnFailure) revert InvalidPassSignatureLength(signature.length);
                return false;
            }
            if (keccak256(pubkey) != keyHashes[idx] || !_verifyPqc(pubkey, signature, message)) {
                if (revertOnFailure) revert InvalidPassSignature(idx);
                return false;
            }
        }
        return true;
    }

    function _validateBallotPayload(BallotPayload calldata ballot) internal pure {
        if (ballot.iv.length != BALLOT_IV_BYTES) {
            revert InvalidBallotIvLength(ballot.iv.length);
        }
        uint256 ctLen = ballot.ciphertext.length;
        if (ctLen < MIN_CIPHERTEXT_BYTES || ctLen > MAX_CIPHERTEXT_BYTES) {
            revert InvalidCiphertextLength(ctLen);
        }
        for (uint8 i = 0; i < 3; i++) {
            uint256 shareLen = ballot.sealedShares[i].length;
            if (shareLen < MIN_SEALED_SHARE_BYTES || shareLen > MAX_SEALED_SHARE_BYTES) {
                revert InvalidSealedShareLength(i, shareLen);
            }
        }
    }

    function _ensureClosedAfterCloseTime(bytes32 electionId) internal returns (Election storage e) {
        e = _requireElection(electionId);
        if (e.status == ElectionStatus.Open) {
            if (block.timestamp < e.closeTime) {
                revert VotingWindowStillOpen(electionId, e.closeTime, uint64(block.timestamp));
            }
            e.status = ElectionStatus.Closed;
            emit ElectionStatusChanged(electionId, ElectionStatus.Open, ElectionStatus.Closed, msg.sender, "");
        } else if (e.status != ElectionStatus.Closed) {
            revert InvalidElectionStatus(electionId, e.status, ElectionStatus.Closed);
        }
    }

    function _recordTrusteeUnlock(
        bytes32 electionId,
        TrusteeStatus storage ts,
        uint8 trusteeIndex,
        bytes calldata decryptionKey
    ) internal {
        if (ts.unlocked[trusteeIndex]) {
            revert TrusteeAlreadyUnlocked(electionId, trusteeIndex);
        }
        uint256 len = decryptionKey.length;
        if (len != QORESEAL_SEED_BYTES && len != ML_KEM_1024_SK_BYTES && len != HYBRID_KEM_SK_BYTES) {
            revert InvalidDecryptionKeyLength(len);
        }

        ts.unlocked[trusteeIndex] = true;
        ts.unlockedCount += 1;

        emit TrusteeKeyPublished(
            electionId,
            trusteeIndex,
            ts.addrs[trusteeIndex],
            decryptionKey,
            ts.unlockedCount
        );
    }

    function _storeContestTally(
        bytes32 electionId,
        uint256 contestIndex,
        uint32[] calldata votes,
        uint256 expectedOptions,
        uint32 ballotsCast,
        uint8 maxChoices
    ) internal {
        if (votes.length != expectedOptions) {
            revert InvalidTallyOptionCount(contestIndex, votes.length, expectedOptions);
        }
        uint256 sumVotes;
        uint32[] storage dst = _contestTallies[electionId][contestIndex];
        for (uint256 j = 0; j < expectedOptions; j++) {
            uint32 v = votes[j];
            sumVotes += v;
            dst.push(v);
        }
        uint256 maxAllowed = uint256(ballotsCast) * uint256(maxChoices);
        if (sumVotes > maxAllowed) {
            revert TallyExceedsBallotsCast(contestIndex, sumVotes, maxAllowed);
        }
    }
}
