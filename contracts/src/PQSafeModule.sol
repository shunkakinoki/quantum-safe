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
/// @dev A k-of-n multisig. Each Safe configures a list of signers and a
/// threshold. A signer is an IPQVerifier and that verifier's public key bytes,
/// so signers of different schemes (ML-DSA-65, SLH-DSA, ...) sit in one list
/// and count the same. `execute` runs any call from the Safe once at least
/// `threshold` signers have signed it.
///
/// WHAT THIS DOES NOT DO. Enabling the module adds a second way to authorise;
/// it removes none. The Safe's ECDSA owners keep full control, so the Safe is
/// only quantum-safe once those owners can no longer sign (for example, the
/// owner set replaced by an address with no key, at threshold 1). Nothing here
/// does that for you, and doing it makes these signers the only way to
/// administer the Safe.
///
/// DISTINCT SIGNERS. The module counts list entries, not keys. It cannot tell
/// whether two entries hold the same key under another verifier or encoding,
/// so whoever configures a Safe must make the entries distinct.
///
/// REPLAY PROTECTION. Every digest is EIP-712, bound to this module, the chain,
/// the Safe and the Safe's nonce in this module, and carries a deadline. A
/// successful `execute` consumes the nonce.
///
/// VERIFIERS. A verifier has full authority over the signers that name it. The
/// module pins the verifier's code hash when a signer is set and re-checks it
/// on every use, and refuses EIP-7702 delegated accounts, so a verifier whose
/// code changes stops verifying instead of changing what it accepts. Use
/// immutable, non-proxy verifiers.
///
/// Singleton: one deployment serves every Safe, keyed by the Safe's address.
contract PQSafeModule {
    /// @dev A signer as stored: the verifier and its code hash when the signer
    /// was set. The public key bytes, in the encoding that verifier documents,
    /// are kept beside it in `_publicKeys`.
    struct Signer {
        address verifier;
        bytes32 codehash;
    }

    /// @dev A signer as passed in.
    struct SignerInput {
        address verifier;
        bytes publicKey;
    }

    event Configured(address indexed safe, uint256 signers, uint256 threshold);
    event Deconfigured(address indexed safe);
    event Executed(address indexed safe, bytes32 indexed digest, uint256 nonce);

    error NotConfigured();
    error InvalidSigner();
    error InvalidThreshold();
    error InvalidSignature();
    error WrongSignatureCount();
    error BelowThreshold();
    error VerifierChanged();
    error Expired();
    error ExecutionFailed();

    /// @dev Bounds the work of one `execute`.
    uint256 public constant MAX_SIGNERS = 16;

    /// @dev Bounds per-signer storage. The ML-DSA-65 verifier takes 64 bytes
    /// (two store addresses) and the SLH-DSA verifier 32.
    uint256 public constant MAX_PUBLIC_KEY_BYTES = 256;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address safe,address to,uint256 value,bytes data,uint8 operation,uint256 nonce,uint256 deadline)"
    );

    mapping(address safe => uint256) public signerCount;
    mapping(address safe => uint256) public threshold;
    mapping(address safe => uint256) public nonces;
    mapping(address safe => mapping(uint256 index => Signer)) private _signers;
    mapping(address safe => mapping(uint256 index => bytes)) private _publicKeys;

    // ───────── Configuration (called by the Safe itself) ─────────

    /// @notice Sets the signers and the threshold of the calling Safe,
    /// replacing any previous ones.
    /// @dev Reached through an owner-signed Safe transaction, or through
    /// `execute` with the Safe calling this module. The nonce is kept, so
    /// signatures made for nonces already used stay dead across
    /// reconfiguration.
    function configure(SignerInput[] calldata signers, uint256 newThreshold) external {
        uint256 count = signers.length;
        if (count == 0 || count > MAX_SIGNERS) revert InvalidSigner();
        if (newThreshold == 0 || newThreshold > count) revert InvalidThreshold();
        for (uint256 i = 0; i < count; ++i) {
            _setSigner(msg.sender, i, signers[i]);
        }
        signerCount[msg.sender] = count;
        threshold[msg.sender] = newThreshold;
        emit Configured(msg.sender, count, newThreshold);
    }

    /// @notice Removes the signers of the calling Safe. For use before the
    /// Safe disables the module.
    /// @dev Only the count and the threshold are cleared. The old entries stay
    /// in storage, where nothing reads them.
    function deconfigure() external {
        signerCount[msg.sender] = 0;
        threshold[msg.sender] = 0;
        emit Deconfigured(msg.sender);
    }

    // ───────── Execution ─────────

    /// @notice Runs a call from `safe`, authorised by at least `threshold`
    /// of its signers. Anyone may submit the transaction.
    /// @param operation 0 for CALL, 1 for DELEGATECALL.
    /// @param signatures One entry per signer, in the order they were
    /// configured. An empty entry means that signer did not sign.
    function execute(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 deadline,
        bytes[] calldata signatures
    ) external {
        // A deadline only needs the block time to within its usual tolerance.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert Expired();
        // `configure` never stores a zero threshold, so zero means unconfigured.
        if (threshold[safe] == 0) revert NotConfigured();
        uint256 count = signerCount[safe];
        if (signatures.length != count) revert WrongSignatureCount();

        uint256 nonce = nonces[safe];
        bytes32 digest = getExecuteHash(safe, to, value, data, operation, nonce, deadline);

        // Every non-empty entry must verify; an invalid one is never skipped.
        uint256 approvals = 0;
        for (uint256 i = 0; i < count; ++i) {
            if (signatures[i].length != 0) {
                _checkSignature(safe, i, digest, signatures[i]);
                ++approvals;
            }
        }
        if (approvals < threshold[safe]) revert BelowThreshold();

        nonces[safe] = nonce + 1;
        emit Executed(safe, digest, nonce);
        if (!ISafe(safe).execTransactionFromModule(to, value, data, operation)) revert ExecutionFailed();
    }

    // ───────── Views ─────────

    function getSigner(address safe, uint256 index)
        external
        view
        returns (address verifier, bytes32 codehash, bytes memory publicKey)
    {
        // Entries past the count are left over from an earlier, longer list.
        if (index >= signerCount[safe]) revert InvalidSigner();
        Signer storage signer = _signers[safe][index];
        return (signer.verifier, signer.codehash, _publicKeys[safe][index]);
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
        uint8 operation,
        uint256 nonce,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(EXECUTE_TYPEHASH, safe, to, value, keccak256(data), operation, nonce, deadline)
        );
        return keccak256(abi.encodePacked(hex"1901", DOMAIN_SEPARATOR(), structHash));
    }

    // ───────── Internals ─────────

    /// @dev Reverts unless signer `index` of `safe` signed `digest`.
    function _checkSignature(address safe, uint256 index, bytes32 digest, bytes calldata signature) private view {
        Signer storage signer = _signers[safe][index];
        address verifier = signer.verifier;
        if (verifier.codehash != signer.codehash) revert VerifierChanged();
        if (!IPQVerifier(verifier).verify(_publicKeys[safe][index], digest, signature)) revert InvalidSignature();
    }

    function _setSigner(address safe, uint256 index, SignerInput calldata input) private {
        uint256 length = input.publicKey.length;
        if (length == 0 || length > MAX_PUBLIC_KEY_BYTES || !_isPlainContract(input.verifier)) revert InvalidSigner();
        Signer storage signer = _signers[safe][index];
        signer.verifier = input.verifier;
        signer.codehash = input.verifier.codehash;
        _publicKeys[safe][index] = input.publicKey;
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
