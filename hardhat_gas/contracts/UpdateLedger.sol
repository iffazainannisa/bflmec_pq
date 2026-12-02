// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title UpdateLedger
/// @notice Solidity port of bflmec_pq/contracts/UpdateLedger.vy, used only to measure gas.
/// Signatures are verified off-chain by edge nodes (as in BFL-MEC); the chain records
/// public keys, (client, round) -> update digest, and the signature.
contract UpdateLedger {
    event UpdateAnchored(
        bytes32 indexed client,
        uint64 indexed rnd,
        bytes32 baseHash,
        bytes32 digest,
        bytes sig
    );

    error AlreadyRegistered();
    error Replay();

    mapping(bytes32 => bytes) public pubKeys;
    mapping(bytes32 => mapping(uint64 => bytes32)) public anchored;
    mapping(bytes32 => mapping(uint64 => bytes)) private storedSigs;

    function register(bytes32 client, bytes calldata pk) external {
        if (pubKeys[client].length != 0) revert AlreadyRegistered();
        pubKeys[client] = pk;
    }

    /// Signature kept in the transaction log (cheap); digest kept in storage.
    function anchorEvent(bytes32 client, uint64 rnd, bytes32 baseHash, bytes32 digest, bytes calldata sig)
        external
    {
        if (anchored[client][rnd] != bytes32(0)) revert Replay();
        anchored[client][rnd] = digest;
        emit UpdateAnchored(client, rnd, baseHash, digest, sig);
    }

    /// Signature kept in contract storage (readable by other contracts, expensive).
    function anchorStorage(bytes32 client, uint64 rnd, bytes32 baseHash, bytes32 digest, bytes calldata sig)
        external
    {
        if (anchored[client][rnd] != bytes32(0)) revert Replay();
        anchored[client][rnd] = digest;
        storedSigs[client][rnd] = sig;
    }
}
