// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A post-quantum signature verifier that PQSafeModule delegates to.
/// @dev Each key names its verifier, so a scheme can be added or replaced
/// without changing the module. Verifiers hold no state and are called with
/// STATICCALL.
///
/// Rules every verifier follows:
/// - `digest` is the module's 32-byte EIP-712 digest. How a scheme maps it to
///   its own message encoding is documented in the verifier.
/// - Only stateless schemes are supported: a signature never consumes state,
///   so the same key can sign any number of digests.
/// - Malformed input returns false and does not revert. Running out of gas is
///   the only way to revert.
interface IPQVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature) external view returns (bool);
}
