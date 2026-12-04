// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {Keccak1600} from "../src/lib/Keccak1600.sol";
import {PQTest} from "./utils/PQTest.sol";

contract Keccak1600Test is PQTest {
    function _keccakViaSponge(bytes memory data) private pure returns (bytes32) {
        return bytes32(Keccak1600.sponge(data, 32, 0x01));
    }

    /// The generated permutation, run as Keccak-256, must agree with the opcode.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_Keccak256MatchesOpcode(bytes memory data) public pure {
        assertEq(_keccakViaSponge(data), keccak256(data));
    }

    /// Lengths around the 136-byte rate, where padding bugs hide.
    function test_Keccak256MatchesOpcodeAtBlockBoundaries() public pure {
        uint16[14] memory lengths = [0, 1, 31, 32, 98, 134, 135, 136, 137, 271, 272, 273, 832, 1952];
        for (uint256 i = 0; i < lengths.length; ++i) {
            bytes memory data = new bytes(lengths[i]);
            for (uint256 j = 0; j < data.length; ++j) {
                // Truncation is the point: any byte pattern will do.
                // forge-lint: disable-next-line(unsafe-typecast)
                data[j] = bytes1(uint8(j * 31 + i));
            }
            assertEq(_keccakViaSponge(data), keccak256(data), "length mismatch case");
        }
    }

    function test_Shake256MatchesReferenceAnswers() public view {
        string memory json = _vectors("shake256");
        bytes[] memory inputs = vm.parseJsonBytesArray(json, ".inputs");
        bytes[] memory outputs = vm.parseJsonBytesArray(json, ".outputs");
        assertEq(inputs.length, outputs.length);
        assertGt(inputs.length, 80);
        for (uint256 i = 0; i < inputs.length; ++i) {
            assertEq(Keccak1600.shake256(inputs[i], outputs[i].length), outputs[i]);
        }
    }

    /// FIPS 202 known answer: SHAKE256 of the empty string.
    function test_Shake256OfEmptyString() public pure {
        assertEq(Keccak1600.shake256("", 32), hex"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    }

    function test_Shake256WithZeroOutput() public pure {
        assertEq(Keccak1600.shake256("abc", 0).length, 0);
    }

    function test_GasPerPermutation() public view {
        bytes memory one = new bytes(0);
        bytes memory two = new bytes(136);
        uint256 g = gasleft();
        Keccak1600.shake256(one, 32);
        uint256 gasOne = g - gasleft();
        g = gasleft();
        Keccak1600.shake256(two, 32);
        uint256 gasTwo = g - gasleft();
        console.log("Keccak-f[1600] gas per permutation (approx):", gasTwo - gasOne);
        assertLt(gasTwo - gasOne, 120_000);
    }
}
