// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title UpdateLedgerV4
/// @notice On-chain version of the v4 admission protocol (bflmec_pq/admission.py), used to measure gas.
/// Gateways verify ML-DSA / SLH-DSA signatures off-chain and submit only updates that passed; the
/// contract enforces the same uniqueness rule as the durable stores (one admitted update per
/// job, client and model version), and records which updates each model version includes.
contract UpdateLedgerV4 {
    event Admitted(
        bytes32 indexed job,
        bytes32 indexed client,
        uint64 indexed version,
        bytes32 updateId,
        bytes32 baseHash,
        bytes32 digest,
        bytes sig
    );
    event Aggregated(bytes32 indexed job, uint64 indexed version, bytes32 globalHash, bytes32[] updateIds);

    error AlreadyRegistered();
    error Duplicate();
    error VersionAlreadyRecorded();

    mapping(bytes32 => bytes) public pubKeys;                          // client -> PQ public key
    mapping(bytes32 => bytes32) public admitted;                       // keccak(job, client, version) -> updateId
    mapping(bytes32 => mapping(uint64 => bytes32)) public globalHashOf; // job -> version -> model hash

    function register(bytes32 client, bytes calldata pk) external {
        if (pubKeys[client].length != 0) revert AlreadyRegistered();
        pubKeys[client] = pk;
    }

    // V4b: compact enrolment. Store only keccak256(pk) (one slot) and put the full key in the event log,
    // so verifiers fetch the key from the log and check it against the stored hash.
    event KeyRegistered(bytes32 indexed client, bytes pk);
    mapping(bytes32 => bytes32) public pubKeyHash;                     // client -> keccak256(PQ public key)

    function registerCompact(bytes32 client, bytes calldata pk) external {
        if (pubKeyHash[client] != bytes32(0)) revert AlreadyRegistered();
        pubKeyHash[client] = keccak256(pk);
        emit KeyRegistered(client, pk);
    }

    /// One admission per (job, client, version); the signature is kept in the event log.
    /// Pass an empty `sig` to anchor only the digest (signature stored off-chain).
    function admit(
        bytes32 job,
        bytes32 client,
        uint64 version,
        bytes32 baseHash,
        bytes32 digest,
        bytes calldata sig
    ) external returns (bytes32 updateId) {
        bytes32 key = keccak256(abi.encode(job, client, version));
        if (admitted[key] != bytes32(0)) revert Duplicate();
        updateId = keccak256(abi.encode(job, client, version, baseHash, digest));
        admitted[key] = updateId;
        emit Admitted(job, client, version, updateId, baseHash, digest, sig);
    }

    /// Records the new global model version and exactly the update IDs it includes.
    function recordAggregation(bytes32 job, uint64 version, bytes32 globalHash, bytes32[] calldata updateIds)
        external
    {
        if (globalHashOf[job][version] != bytes32(0)) revert VersionAlreadyRecorded();
        globalHashOf[job][version] = globalHash;
        emit Aggregated(job, version, globalHash, updateIds);
    }
}
