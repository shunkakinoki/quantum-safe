// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/vendor/SlhDsaSha2_128sVerifier.sol";
import {PQTest} from "./utils/PQTest.sol";

contract SlhDsaSha2_128sVerifierTest is PQTest {
    SlhDsaSha2_128sVerifier private verifier = new SlhDsaSha2_128sVerifier();

    // One RustCrypto key with two signatures (test/vectors/slhdsa128s.json).
    bytes private key;
    bytes32[2] private digests;
    bytes[2] private signatures;

    function setUp() public {
        string memory json = _vectors("slhdsa128s");
        key = vm.parseJsonBytes(json, ".keys[0].publicKey");
        for (uint256 m = 0; m < 2; ++m) {
            string memory sig = string.concat(".keys[0].signatures[", vm.toString(m), "]");
            digests[m] = vm.parseJsonBytes32(json, string.concat(sig, ".digest"));
            signatures[m] = vm.parseJsonBytes(json, string.concat(sig, ".signature"));
        }
    }

    function test_AcceptsRustCryptoSignatures() public view {
        for (uint256 m = 0; m < 2; ++m) {
            // Copy out of storage first, so only the call is measured.
            (bytes memory publicKey, bytes32 digest, bytes memory sig) = (key, digests[m], signatures[m]);
            uint256 g = gasleft();
            bool ok = verifier.verify(publicKey, digest, sig);
            uint256 used = g - gasleft();
            assertTrue(ok);
            assertLt(used, TX_GAS_CAP);
            if (m == 0) console.log("SLH-DSA-SHA2-128s verify gas:", used);
        }
    }

    function test_AcceptsNobleSignatures() public view {
        string memory json = _vectors("noble");
        bytes memory nobleKey = vm.parseJsonBytes(json, ".slhdsa128s.publicKey");
        bytes32[] memory d = vm.parseJsonBytes32Array(json, ".slhdsa128s.digests");
        bytes[] memory s = vm.parseJsonBytesArray(json, ".slhdsa128s.signatures");
        assertEq(d.length, 1);
        assertTrue(verifier.verify(nobleKey, d[0], s[0]));
    }

    function test_RejectsWrongDigestAndWrongKey() public view {
        assertFalse(verifier.verify(key, digests[1], signatures[0]));
        assertFalse(verifier.verify(_flip(key, 3, 0x01), digests[0], signatures[0]), "PK.seed changed");
        assertFalse(verifier.verify(_flip(key, 20, 0x01), digests[0], signatures[0]), "PK.root changed");
    }

    function test_RejectsBadLengths() public view {
        bytes memory sig = signatures[0];
        assertFalse(verifier.verify(key, digests[0], ""));
        assertFalse(verifier.verify(key, digests[0], bytes.concat(sig, hex"00")));
        assertFalse(verifier.verify(bytes.concat(key, hex"00"), digests[0], sig));
        assertFalse(verifier.verify("", digests[0], sig));
    }

    /// forge-config: default.fuzz.runs = 128
    function testFuzz_RejectsAnyByteChange(uint256 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory sig = signatures[1];
        index = bound(index, 0, sig.length - 1);
        assertFalse(verifier.verify(key, digests[1], _flip(sig, index, mask)));
    }

    /// forge-config: default.fuzz.runs = 4
    function testFuzz_AcceptsFreshCliSignatures(bytes32 seed, bytes32 digest) public {
        bytes memory rawSeed = _slhSeed(seed);
        (bytes memory publicKey,,) = _cliKey("slhdsa128s", rawSeed);
        bytes memory sig = _cliSign("slhdsa128s", rawSeed, digest);
        assertTrue(verifier.verify(publicKey, digest, sig));
        assertFalse(verifier.verify(publicKey, ~digest, sig));
    }
}
