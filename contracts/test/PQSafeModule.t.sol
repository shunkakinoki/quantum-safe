// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";
import {PQSafeModule} from "../src/PQSafeModule.sol";
import {MLDSA65Verifier} from "../src/verifiers/MLDSA65Verifier.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/vendor/SlhDsaSha2_128sVerifier.sol";
import {PQTest} from "./utils/PQTest.sol";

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

/// @dev End to end against a real Safe 1.5.0: keys and signatures come from
/// the pqsafe CLI, verification runs through the module and the real verifiers.
contract PQSafeModuleTest is PQTest {
    uint256 private constant OWNER_KEY = 0xA11CE;
    address private constant SENTINEL = address(1);

    // Software test keys, derived from fixed seeds.
    bytes private constant DAILY_SEED = hex"d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
    bytes private constant NEW_DAILY_SEED = hex"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";
    bytes private constant RECOVERY_SEED =
        hex"e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";

    Safe private safe;
    PQSafeModule private module;
    MLDSA65Verifier private mldsa;
    SlhDsaSha2_128sVerifier private slhdsa;
    Target private target;
    address private owner;

    PQSafeModule.KeyInput private dailyKey;
    PQSafeModule.KeyInput private recoveryKey;

    function setUp() public {
        vm.warp(1_800_000_000);
        owner = vm.addr(OWNER_KEY);

        // A 1-of-1 Safe behind a proxy, as deployed in production.
        address[] memory owners = new address[](1);
        owners[0] = owner;
        bytes memory init =
            abi.encodeCall(Safe.setup, (owners, 1, address(0), "", address(0), address(0), 0, payable(address(0))));
        safe = Safe(payable(address(new SafeProxyFactory().createProxyWithNonce(address(new Safe()), init, 0))));
        vm.deal(address(safe), 5 ether);

        module = new PQSafeModule();
        mldsa = new MLDSA65Verifier();
        slhdsa = new SlhDsaSha2_128sVerifier();
        target = new Target();

        dailyKey = _mldsaKeyInput(DAILY_SEED);
        (bytes memory recoveryPublicKey,,) = _cliKey("slhdsa128s", RECOVERY_SEED);
        recoveryKey = PQSafeModule.KeyInput(address(slhdsa), recoveryPublicKey);

        // The ECDSA owner enables the module and sets both keys.
        _execAsOwner(address(safe), abi.encodeCall(safe.enableModule, (address(module))));
        _execAsOwner(address(module), abi.encodeCall(module.configure, (dailyKey, recoveryKey)));
    }

    // ───────── Helpers ─────────

    function _mldsaKeyInput(bytes memory seed) private returns (PQSafeModule.KeyInput memory) {
        (, bytes memory a, bytes memory t) = _cliKey("mldsa65", seed);
        return PQSafeModule.KeyInput(address(mldsa), _storeMlDsaKey(a, t));
    }

    /// @dev An ordinary owner-signed Safe transaction.
    function _execAsOwner(address to, bytes memory data) private returns (bool) {
        bytes32 txHash = safe.getTransactionHash(
            to, 0, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, txHash);
        return safe.execTransaction(
            to, 0, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), abi.encodePacked(r, s, v)
        );
    }

    function _deadline() private view returns (uint256) {
        return block.timestamp + 1 hours;
    }

    function _assertKey(PQSafeModule.Role role, PQSafeModule.KeyInput memory expected) internal view {
        (address verifier, bytes32 codehash, bytes memory publicKey) = module.getKey(address(safe), role);
        assertEq(verifier, expected.verifier);
        assertEq(codehash, expected.verifier.codehash);
        assertEq(publicKey, expected.publicKey);
    }

    function _nonce() private view returns (uint256) {
        return module.nonces(address(safe));
    }

    function _signExecute(bytes memory seed, address to, uint256 value, bytes memory data, uint256 deadline)
        private
        returns (bytes memory)
    {
        bytes32 digest = module.getExecuteHash(address(safe), to, value, data, _nonce(), deadline);
        return _cliSign("mldsa65", seed, digest);
    }

    function _signRecovery(bytes32 digest) private returns (bytes memory) {
        return _cliSign("slhdsa128s", RECOVERY_SEED, digest);
    }

    // ───────── Hashing ─────────

    /// The module's digest, checked against Foundry's independent EIP-712 encoder.
    function test_ExecuteHashIsStandardEip712() public view {
        bytes memory data = abi.encodeCall(Target.set, (1));
        string memory typed = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Execute":[{"name":"safe","type":"address"},{"name":"to","type":"address"},',
            '{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},',
            '{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},',
            '"primaryType":"Execute",',
            '"domain":{"name":"PQSafeModule","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(module)),
            '"},"message":{"safe":"',
            vm.toString(address(safe)),
            '","to":"',
            vm.toString(address(target)),
            '","value":3,"data":"',
            vm.toString(data),
            '","nonce":9,"deadline":12345}}'
        );
        assertEq(
            module.getExecuteHash(address(safe), address(target), 3, data, 9, 12345), vm.eip712HashTypedData(typed)
        );
    }

    // ───────── Daily key ─────────

    function test_DailyKeyExecutesACallWithValueOnce() public {
        bytes memory data = abi.encodeCall(Target.set, (42));
        uint256 deadline = _deadline();
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 1 ether, data, deadline);

        uint256 g = gasleft();
        module.execute(address(safe), address(target), 1 ether, data, deadline, sig);
        console.log("BENCH module_execute_mldsa65", g - gasleft());

        assertEq(target.value(), 42);
        assertEq(target.lastCaller(), address(safe));
        assertEq(address(target).balance, 1 ether);
        assertEq(_nonce(), 1);

        // The nonce the signature covers is spent, so it cannot be replayed.
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 1 ether, data, deadline, sig);
    }

    function test_AnyoneCanSubmitASignedExecute() public {
        bytes memory data = abi.encodeCall(Target.set, (5));
        uint256 deadline = _deadline();
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, data, deadline);
        vm.prank(address(0xBEEF));
        module.execute(address(safe), address(target), 0, data, deadline, sig);
        assertEq(target.value(), 5);
    }

    function test_DailyKeyCannotTargetTheSafeOrTheModule() public {
        uint256 deadline = _deadline();
        bytes memory toSafe = abi.encodeCall(safe.enableModule, (address(target)));
        bytes memory sig = _signExecute(DAILY_SEED, address(safe), 0, toSafe, deadline);
        vm.expectRevert(PQSafeModule.ForbiddenTarget.selector);
        module.execute(address(safe), address(safe), 0, toSafe, deadline, sig);

        bytes memory toModule = abi.encodeCall(module.deconfigure, ());
        sig = _signExecute(DAILY_SEED, address(module), 0, toModule, deadline);
        vm.expectRevert(PQSafeModule.ForbiddenTarget.selector);
        module.execute(address(safe), address(module), 0, toModule, deadline, sig);

        assertFalse(safe.isModuleEnabled(address(target)));
        assertEq(_nonce(), 0);
    }

    function test_ExecuteRespectsTheDeadline() public {
        bytes memory data = abi.encodeCall(Target.set, (3));
        uint256 deadline = block.timestamp + 10;
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, data, deadline);
        vm.warp(deadline + 1);
        vm.expectRevert(PQSafeModule.Expired.selector);
        module.execute(address(safe), address(target), 0, data, deadline, sig);

        // At the deadline itself the signature is still good.
        vm.warp(deadline);
        module.execute(address(safe), address(target), 0, data, deadline, sig);
        assertEq(target.value(), 3);
        assertEq(_nonce(), 1);
    }

    function test_AFailedCallRevertsAndKeepsTheNonce() public {
        bytes memory data = abi.encodeCall(Target.fail, ());
        uint256 deadline = _deadline();
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, data, deadline);
        vm.expectRevert(PQSafeModule.ExecutionFailed.selector);
        module.execute(address(safe), address(target), 0, data, deadline, sig);
        assertEq(_nonce(), 0);
    }

    function test_ExecuteRejectsTheRecoveryKeyAndAlteredParameters() public {
        bytes memory data = abi.encodeCall(Target.set, (9));
        uint256 deadline = _deadline();
        bytes32 digest = module.getExecuteHash(address(safe), address(target), 0, data, 0, deadline);

        // Signed by the recovery key instead of the daily key.
        bytes memory wrongRole = _signRecovery(digest);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 0, data, deadline, wrongRole);

        // A valid daily signature, submitted with a different value, data or deadline.
        bytes memory sig = _cliSign("mldsa65", DAILY_SEED, digest);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 1, data, deadline, sig);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 0, abi.encodeCall(Target.set, (10)), deadline, sig);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 0, data, deadline + 1, sig);
        assertEq(target.value(), 0);
    }

    // ───────── Recovery key ─────────

    function test_RecoveryKeyRotatesTheDailyKeyAndTheDailyKeyCannot() public {
        PQSafeModule.KeyInput memory newKey = _mldsaKeyInput(NEW_DAILY_SEED);
        uint256 deadline = _deadline();
        bytes32 digest = module.getRotateKeyHash(address(safe), PQSafeModule.Role.Daily, newKey, _nonce(), deadline);

        bytes memory byDaily = _cliSign("mldsa65", DAILY_SEED, digest);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.rotateKey(address(safe), PQSafeModule.Role.Daily, newKey, deadline, byDaily);

        bytes memory byRecovery = _signRecovery(digest);
        uint256 g = gasleft();
        module.rotateKey(address(safe), PQSafeModule.Role.Daily, newKey, deadline, byRecovery);
        console.log("BENCH module_rotate_key_slhdsa128s", g - gasleft());
        _assertKey(PQSafeModule.Role.Daily, newKey);

        // The old daily key is dead; the new one works.
        bytes memory data = abi.encodeCall(Target.set, (7));
        bytes memory stale = _signExecute(DAILY_SEED, address(target), 0, data, deadline);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 0, data, deadline, stale);

        bytes memory fresh = _signExecute(NEW_DAILY_SEED, address(target), 0, data, deadline);
        module.execute(address(safe), address(target), 0, data, deadline, fresh);
        assertEq(target.value(), 7);
    }

    function test_RecoveryKeyRotatesItself() public {
        bytes memory newSeed = _slhSeed(keccak256("new recovery"));
        (bytes memory newPublicKey,,) = _cliKey("slhdsa128s", newSeed);
        PQSafeModule.KeyInput memory newKey = PQSafeModule.KeyInput(address(slhdsa), newPublicKey);
        uint256 deadline = _deadline();
        bytes32 digest = module.getRotateKeyHash(address(safe), PQSafeModule.Role.Recovery, newKey, _nonce(), deadline);
        module.rotateKey(address(safe), PQSafeModule.Role.Recovery, newKey, deadline, _signRecovery(digest));

        // The old recovery key can no longer rotate anything.
        digest = module.getRotateKeyHash(address(safe), PQSafeModule.Role.Recovery, recoveryKey, _nonce(), deadline);
        bytes memory byOld = _signRecovery(digest);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.rotateKey(address(safe), PQSafeModule.Role.Recovery, recoveryKey, deadline, byOld);
    }

    /// The lockdown the module's documentation describes: the recovery key
    /// replaces the ECDSA owner with an address nobody holds a key for. After
    /// that, only the post-quantum keys can move the Safe.
    function test_RecoveryKeyCanRemoveTheEcdsaOwner() public {
        address nobody = address(0xdead);
        bytes memory swap = abi.encodeCall(safe.swapOwner, (SENTINEL, owner, nobody));
        uint256 deadline = _deadline();
        bytes32 digest = module.getRecoveryExecuteHash(address(safe), address(safe), 0, swap, 0, _nonce(), deadline);
        module.executeRecovery(address(safe), address(safe), 0, swap, 0, deadline, _signRecovery(digest));

        assertFalse(safe.isOwner(owner));
        assertTrue(safe.isOwner(nobody));

        // The former owner's signature no longer authorises anything (GS026: not an owner)...
        bytes memory data = abi.encodeCall(safe.enableModule, (address(target)));
        bytes32 txHash = safe.getTransactionHash(
            address(safe), 0, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, txHash);
        vm.expectRevert(bytes("GS026"));
        safe.execTransaction(
            address(safe),
            0,
            data,
            Enum.Operation.Call,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            abi.encodePacked(r, s, v)
        );

        // ...while the daily key still spends.
        bytes memory set = abi.encodeCall(Target.set, (11));
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, set, deadline);
        module.execute(address(safe), address(target), 0, set, deadline, sig);
        assertEq(target.value(), 11);
    }

    // ───────── Configuration and verifiers ─────────

    function test_ConfigureRejectsBadKeys() public {
        // Called directly, this test contract plays the Safe.
        PQSafeModule.KeyInput memory noCode = PQSafeModule.KeyInput(address(0xABCD), hex"01");
        vm.expectRevert(PQSafeModule.InvalidKey.selector);
        module.configure(noCode, recoveryKey);

        PQSafeModule.KeyInput memory empty = PQSafeModule.KeyInput(address(mldsa), "");
        vm.expectRevert(PQSafeModule.InvalidKey.selector);
        module.configure(dailyKey, empty);

        PQSafeModule.KeyInput memory tooLong = PQSafeModule.KeyInput(address(mldsa), new bytes(257));
        vm.expectRevert(PQSafeModule.InvalidKey.selector);
        module.configure(tooLong, recoveryKey);

        // An EIP-7702 delegated account: its behaviour can change under a fixed code hash.
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(mldsa)));
        vm.expectRevert(PQSafeModule.InvalidKey.selector);
        module.configure(PQSafeModule.KeyInput(delegated, hex"01"), recoveryKey);
    }

    function test_AnUnconfiguredSafeHasNoPostQuantumAuthority() public {
        address other = address(0x5AFE);
        uint256 deadline = _deadline();
        bytes32 digest = module.getExecuteHash(other, address(target), 0, "", 0, deadline);
        bytes memory sig = _cliSign("mldsa65", DAILY_SEED, digest);
        vm.expectRevert(PQSafeModule.NotConfigured.selector);
        module.execute(other, address(target), 0, "", deadline, sig);
    }

    function test_DeconfigureRemovesBothKeys() public {
        _execAsOwner(address(module), abi.encodeCall(module.deconfigure, ()));
        uint256 deadline = _deadline();
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, "", deadline);
        vm.expectRevert(PQSafeModule.NotConfigured.selector);
        module.execute(address(safe), address(target), 0, "", deadline, sig);

        bytes32 digest = module.getRecoveryExecuteHash(address(safe), address(target), 0, "", 0, _nonce(), deadline);
        bytes memory recoverySig = _signRecovery(digest);
        vm.expectRevert(PQSafeModule.NotConfigured.selector);
        module.executeRecovery(address(safe), address(target), 0, "", 0, deadline, recoverySig);
    }

    /// A verifier whose code changes stops verifying, rather than changing what it accepts.
    function test_AChangedVerifierIsRefused() public {
        uint256 deadline = _deadline();
        bytes memory sig = _signExecute(DAILY_SEED, address(target), 0, "", deadline);
        vm.etch(address(mldsa), address(slhdsa).code);
        vm.expectRevert(PQSafeModule.VerifierChanged.selector);
        module.execute(address(safe), address(target), 0, "", deadline, sig);
    }

    function test_AModuleThatIsNotEnabledCannotExecute() public {
        // A second module instance, configured by the Safe but never enabled on it.
        PQSafeModule second = new PQSafeModule();
        _execAsOwner(address(second), abi.encodeCall(second.configure, (dailyKey, recoveryKey)));
        bytes memory data = abi.encodeCall(Target.set, (1));
        uint256 deadline = _deadline();
        bytes32 digest = second.getExecuteHash(address(safe), address(target), 0, data, 0, deadline);
        bytes memory sig = _cliSign("mldsa65", DAILY_SEED, digest);
        // The signature is valid, but the Safe refuses the caller (GS104: not an enabled module).
        vm.expectRevert(bytes("GS104"));
        second.execute(address(safe), address(target), 0, data, deadline, sig);
        assertEq(target.value(), 0);
    }
}
