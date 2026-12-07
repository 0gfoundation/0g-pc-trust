// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

/// @title 0G Private Computer registry
/// @notice The on-chain list of deployments approved to serve 0G Private Computer
/// requests: gateway and provider compose hashes, and guest-OS measurements.
///
/// The contract only records approvals and their lifecycle. It interprets none of
/// a record's key: `kind` is a number, `platform` and `digest` are 32 opaque bytes,
/// and `scope` is opaque bytes. What each kind means, how its digest is computed
/// and how its scope is encoded are defined by the specification the verifiers
/// implement, so a new kind or a new rule needs a release, not a new contract.
/// Every rule about how a certificate is judged against these records lives
/// there too, and can be fixed by a release. This
/// contract cannot be: it is not upgradeable, so that nobody, including its
/// deployer, can rewrite the history it holds. A defect is handled by deploying a
/// new contract; verifiers read each deployment for the block range it covers.
///
/// Invariants (see contracts/README.md):
/// - Records are append-only. A record is never deleted, and its key fields never
///   change.
/// - The contract writes the lifecycle blocks `eff`, `ret` and `rev` from
///   `block.number`. No function accepts a caller-supplied value for them, and each
///   is written at most once.
/// - A record ends at most once: retired or revoked. A retired record can still be
///   revoked later.
/// - `compromisedFrom` is the one caller-supplied block. It is written at most once,
///   within the record's trust period (from `eff` to revocation, or to now), and
///   never changes a block already written. A compromised record is always revoked.
contract PCRegistry {
    // ---------------------------------------------------------------- types

    /// @notice A record's state. A block value of 0 means "not set": `eff` is
    /// always at least the publishing block, which is never 0, and
    /// `compromisedFrom` is at least `eff`.
    struct Record {
        uint8 kind;
        bytes32 platform;
        bytes32 digest;
        bytes32 scopeHash;
        uint64 eff;
        uint64 ret;
        uint64 rev;
        uint64 compromisedFrom;
    }

    /// @notice What a record shows people: emitted in `Published`, never stored,
    /// never read by verifiers.
    struct Info {
        // A human-readable version.
        string version;
        // Where the original (the manifest, the image) is published.
        string contentURI;
        // Where the review report for this approval is published.
        string reviewURI;
    }

    struct PendingTimelock {
        uint64 value;
        uint64 activateAt;
    }

    // ---------------------------------------------------------------- constants

    /// @notice Upper bound on a timelock, in blocks. Without one, a publisher key
    /// could set a timelock so long that no record could ever take effect again,
    /// and lowering it would wait just as long.
    uint64 public constant MAX_TIMELOCK = 2_592_000;

    // ---------------------------------------------------------------- state

    address public publisher;
    address public guardian;
    address public pendingPublisher;
    address public pendingGuardian;

    /// @notice The block this contract was deployed at. Verifiers read a
    /// deployment from this block on.
    uint64 public immutable deployedAt;

    mapping(bytes32 id => Record) private _records;
    bytes32[] private _ids;

    mapping(uint8 kind => uint64) private _timelock;
    mapping(uint8 kind => PendingTimelock) private _pendingTimelock;

    // ---------------------------------------------------------------- events

    event Published(
        bytes32 indexed id,
        uint8 indexed kind,
        bytes32 indexed digest,
        bytes32 platform,
        bytes scope,
        uint64 eff,
        Info info
    );
    event Retired(bytes32 indexed id, uint64 ret);
    event Revoked(bytes32 indexed id, uint64 rev, string reason);
    event CompromiseMarked(bytes32 indexed id, uint64 compromisedFrom, string reason);
    event TimelockChanged(uint8 indexed kind, uint64 oldValue, uint64 newValue, uint64 activateAt);
    event PublisherTransferStarted(address indexed current, address indexed proposed);
    event PublisherChanged(address indexed previous, address indexed current);
    event GuardianTransferStarted(address indexed current, address indexed proposed);
    event GuardianChanged(address indexed previous, address indexed current);

    // ---------------------------------------------------------------- errors

    error NotPublisher();
    error NotPublisherOrGuardian();
    error NotGuardian();
    error NotPendingPublisher();
    error NotPendingGuardian();
    error ZeroAddress();
    error EmptyField();
    error AlreadyPublished(bytes32 id);
    error UnknownRecord(bytes32 id);
    error NotYetEffective(bytes32 id, uint64 eff);
    error AlreadyEnded(bytes32 id);
    error AlreadyRevoked(bytes32 id);
    error AlreadyMarkedCompromised(bytes32 id);
    error CompromiseOutOfRange(bytes32 id, uint64 fromBlock, uint64 earliest, uint64 latest);
    error TimelockTooLong(uint64 value);

    // ---------------------------------------------------------------- setup

    constructor(address publisher_, address guardian_) {
        if (publisher_ == address(0) || guardian_ == address(0)) revert ZeroAddress();
        publisher = publisher_;
        guardian = guardian_;
        deployedAt = uint64(block.number);
        emit PublisherChanged(address(0), publisher_);
        emit GuardianChanged(address(0), guardian_);
    }

    modifier onlyPublisher() {
        if (msg.sender != publisher) revert NotPublisher();
        _;
    }

    modifier onlyPublisherOrGuardian() {
        if (msg.sender != publisher && msg.sender != guardian) revert NotPublisherOrGuardian();
        _;
    }

    // ---------------------------------------------------------------- lifecycle

    /// @notice Approve a deployment from `block.number + timelock(kind)` on.
    /// @param kind What the record approves, as numbered by the specification
    /// (0 gateway, 1 guest OS image, 2 provider compose, so far). Not checked here:
    /// a number the verifiers do not know is a record they ignore.
    /// @param platform Which platform's rule computes `digest` (for example
    /// "dstack"), as a left-aligned, zero-padded string.
    /// @param digest The measurement, computed as the specification defines it for
    /// `kind` and `platform`.
    /// @param scope Where the record applies, encoded as the specification defines
    /// it for `kind`. It must have one encoding per meaning (for example, sorted
    /// lists), because the id is computed from its bytes.
    /// @param info What the record shows people (version, original, review report).
    function publish(uint8 kind, bytes32 platform, bytes32 digest, bytes calldata scope, Info calldata info)
        external
        onlyPublisher
        returns (bytes32 id)
    {
        if (platform == bytes32(0) || digest == bytes32(0)) revert EmptyField();
        bytes32 sh = keccak256(scope);
        id = _recordId(kind, platform, digest, sh);
        // A key can be published once. A retired version must not be deployed
        // again, and a revoked one must stay revoked, so there is nothing to
        // re-publish: a changed manifest is a new digest and a new record.
        if (_records[id].eff != 0) revert AlreadyPublished(id);

        uint64 eff = uint64(block.number) + timelock(kind);
        _records[id] = Record({
            kind: kind, platform: platform, digest: digest, scopeHash: sh, eff: eff, ret: 0, rev: 0, compromisedFrom: 0
        });
        _ids.push(id);
        emit Published(id, kind, digest, platform, scope, eff, info);
    }

    /// @notice End an effective record's approval for operational reasons: it was
    /// superseded. Certificates issued before this block stay trusted.
    function retire(bytes32 id) external onlyPublisher {
        Record storage r = _existing(id);
        if (r.eff > block.number) revert NotYetEffective(id, r.eff);
        if (r.ret != 0 || r.rev != 0) revert AlreadyEnded(id);
        r.ret = uint64(block.number);
        emit Retired(id, r.ret);
    }

    /// @notice Stop trusting a record from this block on, for every certificate.
    /// Allowed on a retired record (it ends the trust that remains for
    /// certificates issued before retirement), and on a record not yet effective
    /// (it cancels the publication).
    function revoke(bytes32 id, string calldata reason) external onlyPublisherOrGuardian {
        Record storage r = _existing(id);
        if (r.rev != 0) revert AlreadyRevoked(id);
        r.rev = uint64(block.number);
        emit Revoked(id, r.rev, reason);
    }

    /// @notice Record that this deployment was compromised from `fromBlock` on.
    /// `fromBlock` must lie within the trust period: at or after `eff`, and at or
    /// before the revocation block if there is one, else the current block.
    ///
    /// The bound is revocation, not retirement, on purpose: a retired record stays
    /// trusted for the certificates issued before it was retired, for up to their
    /// lifetime, so a compromise after retirement (a key stolen from a
    /// decommissioned machine) must be expressible too.
    ///
    /// A record not yet revoked is also revoked at this block.
    function markCompromised(bytes32 id, uint64 fromBlock, string calldata reason) external onlyPublisherOrGuardian {
        Record storage r = _existing(id);
        if (r.compromisedFrom != 0) revert AlreadyMarkedCompromised(id);

        uint64 latest = r.rev != 0 ? r.rev : uint64(block.number);
        if (fromBlock < r.eff || fromBlock > latest) {
            revert CompromiseOutOfRange(id, fromBlock, r.eff, latest);
        }

        r.compromisedFrom = fromBlock;
        emit CompromiseMarked(id, fromBlock, reason);
        if (r.rev == 0) {
            r.rev = uint64(block.number);
            emit Revoked(id, r.rev, reason);
        }
    }

    // ---------------------------------------------------------------- timelock

    /// @notice The timelock in force for `kind` at the current block.
    function timelock(uint8 kind) public view returns (uint64) {
        PendingTimelock memory p = _pendingTimelock[kind];
        if (p.activateAt != 0 && block.number >= p.activateAt) return p.value;
        return _timelock[kind];
    }

    /// @notice Change the timelock for `kind`. The change takes effect after the
    /// longer of the current and the new value, so that lowering it cannot be used
    /// to rush a publication through.
    function setTimelock(uint8 kind, uint64 value) external onlyPublisher {
        if (value > MAX_TIMELOCK) revert TimelockTooLong(value);
        uint64 current = timelock(kind);
        _timelock[kind] = current;
        uint64 wait = current > value ? current : value;
        uint64 activateAt = uint64(block.number) + wait;
        _pendingTimelock[kind] = PendingTimelock({value: value, activateAt: activateAt});
        emit TimelockChanged(kind, current, value, activateAt);
    }

    /// @notice A timelock change not yet in force, if any.
    function pendingTimelock(uint8 kind) external view returns (uint64 value, uint64 activateAt) {
        PendingTimelock memory p = _pendingTimelock[kind];
        if (p.activateAt == 0 || block.number >= p.activateAt) return (0, 0);
        return (p.value, p.activateAt);
    }

    // ---------------------------------------------------------------- roles

    /// @notice Propose a new publisher; it takes over once it calls
    /// `acceptPublisher`. Proposing again replaces the proposal.
    function transferPublisher(address proposed) external onlyPublisher {
        if (proposed == address(0)) revert ZeroAddress();
        pendingPublisher = proposed;
        emit PublisherTransferStarted(publisher, proposed);
    }

    function acceptPublisher() external {
        if (msg.sender != pendingPublisher) revert NotPendingPublisher();
        emit PublisherChanged(publisher, msg.sender);
        publisher = msg.sender;
        pendingPublisher = address(0);
    }

    /// @notice Propose a new guardian. Only the guardian can move its own role: a
    /// stolen publisher key must not be able to remove the party that can revoke
    /// what it publishes.
    function transferGuardian(address proposed) external {
        if (msg.sender != guardian) revert NotGuardian();
        if (proposed == address(0)) revert ZeroAddress();
        pendingGuardian = proposed;
        emit GuardianTransferStarted(guardian, proposed);
    }

    function acceptGuardian() external {
        if (msg.sender != pendingGuardian) revert NotPendingGuardian();
        emit GuardianChanged(guardian, msg.sender);
        guardian = msg.sender;
        pendingGuardian = address(0);
    }

    // ---------------------------------------------------------------- views

    function getRecord(bytes32 id) external view returns (Record memory) {
        return _existing(id);
    }

    function recordCount() external view returns (uint256) {
        return _ids.length;
    }

    /// @notice The id of the `index`-th record published, in publication order.
    function recordIdAt(uint256 index) external view returns (bytes32) {
        return _ids[index];
    }

    /// @notice A record's id: `keccak256(abi.encode(kind, platform, digest,
    /// keccak256(scope)))`.
    function recordId(uint8 kind, bytes32 platform, bytes32 digest, bytes calldata scope)
        external
        pure
        returns (bytes32)
    {
        return _recordId(kind, platform, digest, keccak256(scope));
    }

    function _recordId(uint8 kind, bytes32 platform, bytes32 digest, bytes32 scopeHash) private pure returns (bytes32) {
        return keccak256(abi.encode(kind, platform, digest, scopeHash));
    }

    function _existing(bytes32 id) private view returns (Record storage r) {
        r = _records[id];
        if (r.eff == 0) revert UnknownRecord(id);
    }
}
