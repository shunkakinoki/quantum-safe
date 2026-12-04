// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {CodeStore} from "../../src/lib/CodeStore.sol";

/// @dev Shared helpers: key storage, test vectors, and the `pqsafe` CLI.
abstract contract PQTest is Test {
    /// @dev EIP-7825: the most gas one transaction may use.
    uint256 internal constant TX_GAS_CAP = 1 << 24;

    string private constant PQSAFE = "../cli/target/release/pqsafe";

    CodeStore internal codeStore = new CodeStore();

    function _vectors(string memory name) internal view returns (string memory) {
        return vm.readFile(string.concat("test/vectors/", name, ".json"));
    }

    /// @dev Stores the two blobs of an expanded ML-DSA-65 key and returns the
    /// public key in the form MLDSA65Verifier takes.
    function _storeMlDsaKey(bytes memory a, bytes memory t) internal returns (bytes memory) {
        return abi.encode(codeStore.write(a), codeStore.write(t));
    }

    function _flip(bytes memory data, uint256 index, uint8 mask) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = bytes1(uint8(out[index]) ^ mask);
    }

    // ───────── pqsafe CLI, through vm.ffi ─────────

    function _pqsafe(string[] memory args) private returns (bytes memory) {
        string[] memory cmd = new string[](args.length + 1);
        cmd[0] = PQSAFE;
        for (uint256 i = 0; i < args.length; ++i) {
            cmd[i + 1] = args[i];
        }
        try vm.ffi(cmd) returns (bytes memory out) {
            return out;
        } catch {
            revert("pqsafe CLI failed: build it with `cargo build --release` in ../cli");
        }
    }

    /// @dev Derives a software key from `seed` (32 bytes for mldsa65, 48 for
    /// slhdsa128s). `a` and `t` are empty for SLH-DSA.
    function _cliKey(string memory scheme, bytes memory seed)
        internal
        returns (bytes memory publicKey, bytes memory a, bytes memory t)
    {
        string[] memory args = new string[](6);
        args[0] = "dev";
        args[1] = "key";
        args[2] = "--scheme";
        args[3] = scheme;
        args[4] = "--seed";
        args[5] = vm.toString(seed);
        return abi.decode(_pqsafe(args), (bytes, bytes, bytes));
    }

    function _cliSign(string memory scheme, bytes memory seed, bytes32 digest) internal returns (bytes memory) {
        string[] memory args = new string[](8);
        args[0] = "dev";
        args[1] = "sign";
        args[2] = "--scheme";
        args[3] = scheme;
        args[4] = "--seed";
        args[5] = vm.toString(seed);
        args[6] = "--digest";
        args[7] = vm.toString(digest);
        return _pqsafe(args);
    }

    /// @dev `pqsafe safe-signatures` with one ECDSA owner and one contract owner.
    function _cliPack(address ecdsaOwner, bytes memory ecdsaSignature, address contractOwner, bytes memory signature)
        internal
        returns (bytes memory)
    {
        string[] memory args = new string[](5);
        args[0] = "safe-signatures";
        args[1] = "--ecdsa";
        args[2] = string.concat(vm.toString(ecdsaOwner), ":", vm.toString(ecdsaSignature));
        args[3] = "--contract";
        args[4] = string.concat(vm.toString(contractOwner), ":", vm.toString(signature));
        return _pqsafe(args);
    }

    /// @dev The expanded public key of a Secure Enclave key, given its handle file.
    function _cliEnclaveKey(string memory handle) internal returns (bytes memory a, bytes memory t) {
        string[] memory args = new string[](4);
        args[0] = "enclave";
        args[1] = "pubkey";
        args[2] = "--key";
        args[3] = handle;
        bytes memory publicKey = _pqsafe(args);

        args = new string[](3);
        args[0] = "expand";
        args[1] = "--pubkey";
        args[2] = vm.toString(publicKey);
        string memory json = string(_pqsafe(args));
        return (vm.parseJsonBytes(json, ".a"), vm.parseJsonBytes(json, ".t"));
    }

    function _cliEnclaveSign(string memory handle, bytes32 digest) internal returns (bytes memory) {
        string[] memory args = new string[](6);
        args[0] = "enclave";
        args[1] = "sign";
        args[2] = "--key";
        args[3] = handle;
        args[4] = "--digest";
        args[5] = vm.toString(digest);
        return _pqsafe(args);
    }

    /// @dev A 48-byte SLH-DSA seed from 32 bytes of fuzz input.
    function _slhSeed(bytes32 seed) internal pure returns (bytes memory) {
        return abi.encodePacked(seed, bytes16(keccak256(abi.encode(seed))));
    }
}
