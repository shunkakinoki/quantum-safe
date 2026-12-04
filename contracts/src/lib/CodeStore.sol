// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Stores a byte string as the code of a new contract (the SSTORE2
/// pattern), so it can be read back cheaply with EXTCODECOPY.
/// @dev Used to publish the two blobs of an expanded ML-DSA-65 public key.
/// The stored code is 0x00 ‖ data: the leading STOP byte makes the store
/// uncallable.
contract CodeStore {
    event Stored(address indexed store, uint256 length);

    error TooLarge();
    error DeploymentFailed();

    /// @notice Deploys `data` as contract code and returns the new address.
    function write(bytes calldata data) external returns (address store) {
        // EIP-170: 24,576 bytes of code, one of which is the STOP byte.
        if (data.length > 24575) revert TooLarge();
        // Init code: copy everything after these 10 bytes and return it.
        //   PUSH2 size, DUP1, PUSH1 0x0a, PUSH0, CODECOPY, PUSH0, RETURN
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a5f395ff3", hex"00", data);
        assembly ("memory-safe") {
            store := create(0, add(init, 32), mload(init))
        }
        if (store == address(0)) revert DeploymentFailed();
        emit Stored(store, data.length);
    }
}
