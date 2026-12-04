// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPQVerifier} from "./IPQVerifier.sol";

/// @dev The part of a Safe this module uses (Safe 1.3.0 and later).
interface ISafe {
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool success);
}

/// @notice EXPERIMENTAL, UNAUDITED Safe module that authorises transactions
/// with post-quantum signatures. Do not use with funds you care about.
///
/// @dev Each Safe configures two keys, each naming an IPQVerifier and that
/// verifier's public key bytes, so the two roles can use different schemes:
///
///   DAILY key (intended: ML-DSA-65, held in a phone or laptop secure element).
///     `execute` runs a plain CALL from the Safe. It cannot target the Safe or
///     this module and cannot DELEGATECALL, so it can move assets but cannot
///     change owners, modules, guards or these keys. It CAN call any other
///     contract as the Safe, including contracts that treat the Safe as their
///     admin (other modules, role or allowance managers): keep those out of
///     its reach or accept that the daily key controls them.
///
///   RECOVERY key (intended: SLH-DSA, hash-based, kept offline).
///     `rotateKey` replaces either key. `executeRecovery` runs any call from
///     the Safe, including calls to the Safe itself and DELEGATECALLs.
///
/// WHAT THIS DOES NOT DO. Enabling the module adds a second way to authorise;
/// it removes none. The Safe's ECDSA owners keep full control, so the Safe is
/// only quantum-safe once those owners can no longer sign (for example, the
/// owner set replaced by an address with no key, at threshold 1). Nothing here
/// does that for you, and doing it makes the recovery key the only way to
/// administer the Safe.
///
/// REPLAY PROTECTION. Every digest is EIP-712, bound to this module, the chain,
/// the Safe and the Safe's nonce in this module. One nonce sequence covers all
/// actions, so any successful action invalidates every other signature made
/// for the same nonce. Signatures also carry a deadline.
///
/// VERIFIERS. A verifier has full authority over the keys that name it. The
/// module pins the verifier's code hash when a key is set and re-checks it on
/// every use, and refuses EIP-7702 delegated accounts, so a verifier whose
/// code changes stops verifying instead of changing what it accepts. Use
/// immutable, non-proxy verifiers.
///
/// Singleton: one deployment serves every Safe, keyed by the Safe's address.
contract PQSafeModule {
    enum Role {
        Daily,
        Recovery
    }

    /// @dev A key as stored: the verifier and its code hash when the key was
    /// set. The public key bytes, in the encoding that verifier documents, are
    /// kept beside it in `_publicKeys`.
    struct Key {
        address verifier;
        bytes32 codehash;
    }

    /// @dev A key as passed in.
    struct KeyInput {
        address verifier;
        bytes publicKey;
    }

    event Configured(address indexed safe, address dailyVerifier, address recoveryVerifier);
    event Deconfigured(address indexed safe);
    event KeyRotated(address indexed safe, Role indexed role, address verifier);
    event Executed(address indexed safe, Role indexed role, bytes32 indexed digest, uint256 nonce);

    error NotConfigured();
    error InvalidKey();
    error InvalidSignature();
    error VerifierChanged();
    error Expired();
    error ForbiddenTarget();
    error ExecutionFailed();

    /// @dev Bounds per-key storage. The ML-DSA-65 verifier takes 64 bytes
    /// (two store addresses) and the SLH-DSA verifier 32.
    uint256 public constant MAX_PUBLIC_KEY_BYTES = 256;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EXECUTE_TYPEHASH =
        keccak256("Execute(address safe,address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)");
    bytes32 public constant RECOVERY_EXECUTE_TYPEHASH = keccak256(
        "RecoveryExecute(address safe,address to,uint256 value,bytes data,uint8 operation,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant ROTATE_KEY_TYPEHASH =
        keccak256("RotateKey(address safe,uint8 role,address verifier,bytes publicKey,uint256 nonce,uint256 deadline)");

    mapping(address safe => mapping(Role role => Key)) private _keys;
    mapping(address safe => mapping(Role role => bytes)) private _publicKeys;
    mapping(address safe => uint256) public nonces;

    // ───────── Configuration (called by the Safe itself) ─────────

    /// @notice Sets both keys for the calling Safe, replacing any previous ones.
    /// @dev Reached through an owner-signed Safe transaction, or through
    /// `executeRecovery`. The nonce is kept, so signatures made for nonces
    /// already used stay dead across reconfiguration.
    function configure(KeyInput calldata daily, KeyInput calldata recovery) external {
        _setKey(msg.sender, Role.Daily, daily);
        _setKey(msg.sender, Role.Recovery, recovery);
        emit Configured(msg.sender, daily.verifier, recovery.verifier);
    }

    /// @notice Removes both keys of the calling Safe. For use before the Safe
    /// disables the module.
    function deconfigure() external {
        delete _keys[msg.sender][Role.Daily];
        delete _keys[msg.sender][Role.Recovery];
        delete _publicKeys[msg.sender][Role.Daily];
        delete _publicKeys[msg.sender][Role.Recovery];
        emit Deconfigured(msg.sender);
    }

    // ───────── Daily key ─────────

    /// @notice Runs `to.call{value: value}(data)` from `safe`, authorised by
    /// the daily key. Anyone may submit the transaction.
    function execute(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        bytes calldata signature
    ) external {
        // The daily key spends; it does not administer.
        if (to == safe || to == address(this)) revert ForbiddenTarget();
        uint256 nonce = nonces[safe];
        bytes32 digest = getExecuteHash(safe, to, value, data, nonce, deadline);
        _authorize(safe, Role.Daily, digest, deadline, signature);
        emit Executed(safe, Role.Daily, digest, nonce);
        if (!ISafe(safe).execTransactionFromModule(to, value, data, 0)) revert ExecutionFailed();
    }

    // ───────── Recovery key ─────────

    /// @notice Replaces the daily or the recovery key of `safe`, authorised by
    /// the current recovery key.
    function rotateKey(address safe, Role role, KeyInput calldata newKey, uint256 deadline, bytes calldata signature)
        external
    {
        bytes32 digest = getRotateKeyHash(safe, role, newKey, nonces[safe], deadline);
        _authorize(safe, Role.Recovery, digest, deadline, signature);
        _setKey(safe, role, newKey);
        emit KeyRotated(safe, role, newKey.verifier);
    }

    /// @notice Runs any call from `safe`, authorised by the recovery key.
    /// @param operation 0 for CALL, 1 for DELEGATECALL.
    function executeRecovery(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 deadline,
        bytes calldata signature
    ) external {
        uint256 nonce = nonces[safe];
        bytes32 digest = getRecoveryExecuteHash(safe, to, value, data, operation, nonce, deadline);
        _authorize(safe, Role.Recovery, digest, deadline, signature);
        emit Executed(safe, Role.Recovery, digest, nonce);
        if (!ISafe(safe).execTransactionFromModule(to, value, data, operation)) revert ExecutionFailed();
    }

    // ───────── Views ─────────

    function getKey(address safe, Role role)
        external
        view
        returns (address verifier, bytes32 codehash, bytes memory publicKey)
    {
        Key storage key = _keys[safe][role];
        return (key.verifier, key.codehash, _publicKeys[safe][role]);
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return
            keccak256(
                abi.encode(DOMAIN_TYPEHASH, keccak256("PQSafeModule"), keccak256("1"), block.chainid, address(this))
            );
    }

    function getExecuteHash(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(EXECUTE_TYPEHASH, safe, to, value, keccak256(data), nonce, deadline)));
    }

    function getRecoveryExecuteHash(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(RECOVERY_EXECUTE_TYPEHASH, safe, to, value, keccak256(data), operation, nonce, deadline)
            )
        );
    }

    function getRotateKeyHash(address safe, Role role, KeyInput calldata newKey, uint256 nonce, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(
                abi.encode(
                    ROTATE_KEY_TYPEHASH,
                    safe,
                    uint8(role),
                    newKey.verifier,
                    keccak256(newKey.publicKey),
                    nonce,
                    deadline
                )
            )
        );
    }

    // ───────── Internals ─────────

    function _typed(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", DOMAIN_SEPARATOR(), structHash));
    }

    /// @dev Checks the deadline and the signature of `role`'s key over
    /// `digest`, then consumes the nonce the digest was built from.
    function _authorize(address safe, Role role, bytes32 digest, uint256 deadline, bytes calldata signature) private {
        // A deadline only needs the block time to within its usual tolerance.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert Expired();
        Key storage key = _keys[safe][role];
        address verifier = key.verifier;
        if (verifier == address(0)) revert NotConfigured();
        if (verifier.codehash != key.codehash) revert VerifierChanged();
        if (!IPQVerifier(verifier).verify(_publicKeys[safe][role], digest, signature)) revert InvalidSignature();
        unchecked {
            ++nonces[safe];
        }
    }

    function _setKey(address safe, Role role, KeyInput calldata input) private {
        uint256 length = input.publicKey.length;
        if (length == 0 || length > MAX_PUBLIC_KEY_BYTES || !_isPlainContract(input.verifier)) revert InvalidKey();
        Key storage key = _keys[safe][role];
        key.verifier = input.verifier;
        key.codehash = input.verifier.codehash;
        _publicKeys[safe][role] = input.publicKey;
    }

    /// @dev True for an account with code that is not an EIP-7702 delegation
    /// (0xef0100 ‖ address), whose behaviour could change under a fixed code hash.
    /// A delegation is the only code of 23 bytes an account is likely to hold,
    /// so the length alone decides; a verifier is thousands of bytes.
    function _isPlainContract(address account) private view returns (bool) {
        uint256 size = account.code.length;
        return size != 0 && size != 23;
    }
}
