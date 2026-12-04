// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";
import {PQSafeSigner} from "../src/PQSafeSigner.sol";
import {MLDSA65Verifier} from "../src/verifiers/MLDSA65Verifier.sol";
import {PQTest} from "./utils/PQTest.sol";

/// @dev Signatures made inside a Mac's Secure Enclave, checked by the
/// contracts. Skipped unless PQSAFE_ENCLAVE_KEY names a key handle made by
/// `pqsafe enclave create`; `tools/enclave-check.sh` sets it.
contract EnclaveTest is PQTest {
    string private handle;
    MLDSA65Verifier private verifier;
    bytes private publicKey;

    function setUp() public {
        handle = vm.envOr("PQSAFE_ENCLAVE_KEY", string(""));
        if (bytes(handle).length == 0) return;
        verifier = new MLDSA65Verifier();
        (bytes memory a, bytes memory t) = _cliEnclaveKey(handle);
        publicKey = _storeMlDsaKey(a, t);
    }

    modifier needsEnclave() {
        vm.skip(bytes(handle).length == 0);
        _;
    }

    function test_TheVerifierAcceptsAnEnclaveSignature() public needsEnclave {
        bytes32 digest = keccak256("signed inside the Secure Enclave");
        bytes memory signature = _cliEnclaveSign(handle, digest);

        assertEq(signature.length, 3309);
        assertTrue(verifier.verify(publicKey, digest, signature));
        assertFalse(verifier.verify(publicKey, keccak256("another message"), signature));
        assertFalse(verifier.verify(publicKey, digest, _flip(signature, 100, 0x01)));
    }

    function test_AnEnclaveKeyRunsASafe() public needsEnclave {
        PQSafeSigner owner = new PQSafeSigner(address(verifier), publicKey);
        address[] memory owners = new address[](1);
        owners[0] = address(owner);
        bytes memory init =
            abi.encodeCall(Safe.setup, (owners, 1, address(0), "", address(0), address(0), 0, payable(address(0))));
        Safe safe = Safe(payable(address(new SafeProxyFactory().createProxyWithNonce(address(new Safe()), init, 0))));
        vm.deal(address(safe), 1 ether);

        address to = address(0xBEEF);
        bytes32 hash = safe.getTransactionHash(
            to, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
        bytes memory signature = _cliEnclaveSign(handle, hash);
        // Safe's format for one contract owner: its address, the offset of its
        // signature, a zero byte, then the signature with its length.
        bytes memory signatures =
            abi.encodePacked(uint256(uint160(address(owner))), uint256(65), uint8(0), signature.length, signature);

        safe.execTransaction(to, 1 ether, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
        assertEq(to.balance, 1 ether);
    }
}
