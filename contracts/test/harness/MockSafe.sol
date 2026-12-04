// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Test-only stand-in for a Safe: one owner, a module list, and the
/// module execution entry point with the Safe's semantics (CALL or
/// DELEGATECALL, returning success instead of reverting).
contract MockSafe {
    address public immutable owner;
    mapping(address => bool) public isModuleEnabled;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    /// Stands in for an owner-signed `execTransaction`.
    function execAsOwner(address to, uint256 value, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        require(ok, "owner call failed");
        return ret;
    }

    /// Like the Safe's own: only callable by the Safe itself.
    function enableModule(address module) external {
        require(msg.sender == address(this), "GS031");
        isModuleEnabled[module] = true;
    }

    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool success)
    {
        require(isModuleEnabled[msg.sender], "GS104");
        if (operation == 1) {
            (success,) = to.delegatecall(data);
        } else {
            (success,) = to.call{value: value}(data);
        }
    }
}

/// @dev Test-only call target.
contract Target {
    uint256 public value;
    address public lastCaller;

    function set(uint256 newValue) external payable {
        value = newValue;
        lastCaller = msg.sender;
    }

    function fail() external pure {
        revert("nope");
    }
}
