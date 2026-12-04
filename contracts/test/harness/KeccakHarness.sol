// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Keccak1600} from "../../src/lib/Keccak1600.sol";

/// @dev Test-only: exposes the sponge so it can be checked against reference values.
contract KeccakHarness {
    function shake256(bytes calldata data, uint256 outLen) external pure returns (bytes memory) {
        return Keccak1600.shake256(data, outLen);
    }

    /// Keccak-256 through the generated permutation, for comparison with the opcode.
    function keccak256ViaSponge(bytes calldata data) external pure returns (bytes32 viaSponge, bytes32 viaOpcode) {
        bytes memory out = Keccak1600.sponge(data, 32, 0x01);
        viaSponge = bytes32(out);
        viaOpcode = keccak256(data);
    }
}
