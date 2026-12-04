// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPQVerifier} from "./IPQVerifier.sol";

/// @notice EXPERIMENTAL, UNAUDITED. One post-quantum key as a Safe owner. Do
/// not use with funds you care about.
///
/// @dev Deploy one of these per key and add its address to a Safe as an owner.
/// The Safe then treats the key like any other owner: its threshold, its owner
/// list, its nonce and its transaction hash all apply unchanged, and
/// post-quantum owners can sit beside ECDSA owners. This is the pattern Safe
/// uses for passkeys.
///
/// The key signs the 32-byte hash the Safe asks about, nothing more. A Safe
/// transaction hash names the Safe and the chain, so one signer can own
/// several Safes.
///
/// The verifier's code hash is pinned at deployment and re-checked on every
/// use, and EIP-7702 delegated accounts are refused, so a verifier whose code
/// changes stops validating instead of changing what it accepts.
contract PQSafeSigner {
    error InvalidSigner();

    /// @dev `bytes4(keccak256("isValidSignature(bytes32,bytes)"))`
    bytes4 private constant MAGIC = 0x1626ba7e;
    /// @dev `bytes4(keccak256("isValidSignature(bytes,bytes)"))`
    bytes4 private constant LEGACY_MAGIC = 0x20c13b0b;
    bytes4 private constant FAILED = 0xffffffff;

    /// @dev The ML-DSA-65 verifier takes 64 bytes (two store addresses) and
    /// the SLH-DSA verifier 32.
    uint256 public constant MAX_PUBLIC_KEY_BYTES = 256;

    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_CODEHASH;

    /// @notice The key, in the encoding `VERIFIER` documents.
    bytes public publicKey;

    constructor(address verifier, bytes memory key) {
        // A 23-byte account is an EIP-7702 delegation (0xef0100 ‖ address).
        uint256 size = verifier.code.length;
        if (key.length == 0 || key.length > MAX_PUBLIC_KEY_BYTES || size == 0 || size == 23) revert InvalidSigner();
        VERIFIER = verifier;
        VERIFIER_CODEHASH = verifier.codehash;
        publicKey = key;
    }

    /// @notice ERC-1271, as Safe 1.5.0 and later call it.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (VERIFIER.codehash != VERIFIER_CODEHASH) return FAILED;
        if (!IPQVerifier(VERIFIER).verify(publicKey, hash, signature)) return FAILED;
        return MAGIC;
    }

    /// @notice The older form Safe 1.3.0 and 1.4.1 call, with the signed data
    /// in place of its hash.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        if (VERIFIER.codehash != VERIFIER_CODEHASH) return FAILED;
        if (!IPQVerifier(VERIFIER).verify(publicKey, keccak256(data), signature)) return FAILED;
        return LEGACY_MAGIC;
    }
}
