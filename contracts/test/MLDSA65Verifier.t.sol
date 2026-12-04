// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {MLDSA65Verifier} from "../src/verifiers/MLDSA65Verifier.sol";
import {PQTest} from "./utils/PQTest.sol";

contract MLDSA65VerifierTest is PQTest {
    uint256 private constant HINT = 3248;
    uint256 private constant OMEGA = 55;

    MLDSA65Verifier private verifier = new MLDSA65Verifier();

    // Two RustCrypto keys, with three signatures each (test/vectors/mldsa65.json).
    bytes[2] private keys;
    bytes32[3][2] private digests;
    bytes[3][2] private signatures;

    function setUp() public {
        string memory json = _vectors("mldsa65");
        for (uint256 k = 0; k < 2; ++k) {
            string memory key = string.concat(".keys[", vm.toString(k), "]");
            keys[k] = _storeMlDsaKey(
                vm.parseJsonBytes(json, string.concat(key, ".a")), vm.parseJsonBytes(json, string.concat(key, ".t"))
            );
            for (uint256 m = 0; m < 3; ++m) {
                string memory sig = string.concat(key, ".signatures[", vm.toString(m), "]");
                digests[k][m] = vm.parseJsonBytes32(json, string.concat(sig, ".digest"));
                signatures[k][m] = vm.parseJsonBytes(json, string.concat(sig, ".signature"));
            }
        }
    }

    /// The one-time cost of publishing an expanded key: two CodeStore writes.
    function test_StoringAKeyFitsInOneTransactionEach() public {
        string memory json = _vectors("mldsa65");
        bytes memory a = vm.parseJsonBytes(json, ".keys[0].a");
        bytes memory t = vm.parseJsonBytes(json, ".keys[0].t");
        uint256 g = gasleft();
        codeStore.write(a);
        uint256 gasA = g - gasleft();
        g = gasleft();
        codeStore.write(t);
        uint256 gasT = g - gasleft();
        assertLt(gasA, TX_GAS_CAP);
        console.log("BENCH mldsa65_store_key", gasA + gasT);
    }

    function test_AcceptsRustCryptoSignatures() public view {
        for (uint256 k = 0; k < 2; ++k) {
            for (uint256 m = 0; m < 3; ++m) {
                // Copy out of storage first, so only the call is measured.
                (bytes memory key, bytes32 digest, bytes memory sig) = (keys[k], digests[k][m], signatures[k][m]);
                uint256 g = gasleft();
                bool ok = verifier.verify(key, digest, sig);
                uint256 used = g - gasleft();
                assertTrue(ok);
                assertLt(used, TX_GAS_CAP);
                if (k == 0 && m == 0) console.log("BENCH mldsa65_verify", used);
            }
        }
    }

    /// Deterministic and hedged signatures from a second implementation.
    function test_AcceptsNobleSignatures() public {
        string memory json = _vectors("noble");
        bytes memory key = _storeMlDsaKey(vm.parseJsonBytes(json, ".mldsa65.a"), vm.parseJsonBytes(json, ".mldsa65.t"));
        bytes32[] memory d = vm.parseJsonBytes32Array(json, ".mldsa65.digests");
        bytes[] memory s = vm.parseJsonBytesArray(json, ".mldsa65.signatures");
        assertEq(d.length, 2);
        for (uint256 i = 0; i < d.length; ++i) {
            assertTrue(verifier.verify(key, d[i], s[i]));
        }
    }

    function test_RejectsWrongDigestAndWrongKey() public view {
        assertFalse(verifier.verify(keys[0], digests[0][1], signatures[0][0]));
        assertFalse(verifier.verify(keys[1], digests[0][0], signatures[0][0]));
    }

    /// One flipped bit anywhere must invalidate the signature.
    function test_RejectsBitFlipsAcrossTheSignature() public view {
        bytes memory sig = signatures[0][0];
        for (uint256 i = 0; i < sig.length; i += 41) {
            assertFalse(verifier.verify(keys[0], digests[0][0], _flip(sig, i, 0x01)));
        }
        // The last bytes of c-tilde and z, and the ends of the hint section.
        uint16[5] memory edges = [47, 48, 3247, 3248, 3308];
        for (uint256 i = 0; i < edges.length; ++i) {
            assertFalse(verifier.verify(keys[0], digests[0][0], _flip(sig, edges[i], 0x02)));
        }
    }

    /// forge-config: default.fuzz.runs = 128
    function testFuzz_RejectsAnyByteChange(uint256 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory sig = signatures[1][2];
        index = bound(index, 0, sig.length - 1);
        assertFalse(verifier.verify(keys[1], digests[1][2], _flip(sig, index, mask)));
    }

    function test_MalformedInputReturnsFalseWithoutReverting() public {
        bytes memory key = keys[0];
        bytes32 digest = digests[0][0];
        bytes memory sig = signatures[0][0];

        // Signature and key lengths.
        assertFalse(verifier.verify(key, digest, ""));
        assertFalse(verifier.verify(key, digest, bytes.concat(sig, hex"00")));
        bytes memory short = new bytes(sig.length - 1);
        for (uint256 i = 0; i < short.length; ++i) {
            short[i] = sig[i];
        }
        assertFalse(verifier.verify(key, digest, short));
        assertFalse(verifier.verify("", digest, sig));
        assertFalse(verifier.verify(bytes.concat(key, hex"00"), digest, sig));

        // Key stores: no code, dirty address bits, the two stores swapped.
        assertFalse(verifier.verify(abi.encode(address(0x1234), address(0x5678)), digest, sig));
        bytes memory dirty = bytes.concat(key);
        dirty[0] = 0xff;
        assertFalse(verifier.verify(dirty, digest, sig));
        (address aStore, address tStore) = abi.decode(key, (address, address));
        assertFalse(verifier.verify(abi.encode(tStore, aStore), digest, sig));
        // A store of the right kind but the wrong size.
        assertFalse(verifier.verify(abi.encode(aStore, codeStore.write(new bytes(100))), digest, sig));

        // z out of range: raw value 0 in the first coefficient.
        bytes memory zLow = bytes.concat(sig);
        zLow[48] = 0;
        zLow[49] = 0;
        zLow[50] &= 0xf0;
        assertFalse(verifier.verify(key, digest, zLow));

        // Hint counts: above omega, and decreasing between rows.
        bytes memory tooMany = bytes.concat(sig);
        tooMany[HINT + OMEGA + 5] = 0x38; // omega + 1
        assertFalse(verifier.verify(key, digest, tooMany));
        bytes memory decreasing = bytes.concat(sig);
        decreasing[HINT + OMEGA + 1] = 0;
        assertFalse(verifier.verify(key, digest, decreasing));
    }

    /// The hint section has exactly one valid encoding per hint set. Without
    /// these checks, each case below would be a second valid signature.
    function test_OnlyTheCanonicalHintEncodingIsAccepted() public view {
        // Find a vector whose first row has two hints and whose section has padding.
        (uint256 k, uint256 m, bool found) = (0, 0, false);
        for (k = 0; k < 2 && !found; ++k) {
            for (m = 0; m < 3 && !found; ++m) {
                bytes memory s = signatures[k][m];
                found = uint8(s[HINT + OMEGA]) >= 2 && uint8(s[HINT + OMEGA + 5]) < OMEGA;
                if (found) break;
            }
            if (found) break;
        }
        assertTrue(found, "no suitable vector");
        bytes memory sig = signatures[k][m];

        bytes memory swapped = bytes.concat(sig);
        (swapped[HINT], swapped[HINT + 1]) = (swapped[HINT + 1], swapped[HINT]);
        assertFalse(verifier.verify(keys[k], digests[k][m], swapped), "out-of-order hint positions");

        bytes memory padded = bytes.concat(sig);
        padded[HINT + OMEGA - 1] = 0x01;
        assertFalse(verifier.verify(keys[k], digests[k][m], padded), "nonzero hint padding");

        assertTrue(verifier.verify(keys[k], digests[k][m], sig), "the untouched signature");
    }

    /// Fresh keys and signatures from the CLI, for seeds the vectors do not cover.
    /// forge-config: default.fuzz.runs = 8
    function testFuzz_AcceptsFreshCliSignatures(bytes32 seed, bytes32 digest) public {
        bytes memory rawSeed = abi.encodePacked(seed);
        (, bytes memory a, bytes memory t) = _cliKey("mldsa65", rawSeed);
        bytes memory key = _storeMlDsaKey(a, t);
        bytes memory sig = _cliSign("mldsa65", rawSeed, digest);
        assertTrue(verifier.verify(key, digest, sig));
        assertFalse(verifier.verify(key, ~digest, sig));
    }
}
