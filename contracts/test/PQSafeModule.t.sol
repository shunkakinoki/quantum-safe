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

/// @dev Run by DELEGATECALL, this writes into the caller's storage.
contract Probe {
    bytes32 internal constant SLOT = keccak256("pqsafe.test.probe");

    function mark() external {
        bytes32 slot = SLOT;
        assembly {
            sstore(slot, 1)
        }
    }
}

/// @dev End to end against a real Safe 1.5.0: keys and signatures come from
/// the pqsafe CLI, verification runs through the module and the real verifiers.
contract PQSafeModuleTest is PQTest {
    uint256 private constant OWNER_KEY = 0xA11CE;
    address private constant SENTINEL = address(1);

    // Software test keys, derived from fixed seeds.
    bytes private constant MLDSA_SEED = hex"d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
    bytes private constant MLDSA_SEED_2 = hex"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";
    bytes private constant SLHDSA_SEED =
        hex"e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";

    Safe private safe;
    PQSafeModule private module;
    MLDSA65Verifier private mldsa;
    SlhDsaSha2_128sVerifier private slhdsa;
    Target private target;
    address private owner;

    // Signer 0 is ML-DSA-65 and signer 1 is SLH-DSA; setUp configures them 1-of-2.
    PQSafeModule.SignerInput private mldsaSigner;
    PQSafeModule.SignerInput private slhdsaSigner;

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

        mldsaSigner = _mldsaSigner(MLDSA_SEED);
        (bytes memory slhdsaPublicKey,,) = _cliKey("slhdsa128s", SLHDSA_SEED);
        slhdsaSigner = PQSafeModule.SignerInput(address(slhdsa), slhdsaPublicKey);

        // The ECDSA owner enables the module and sets the signers.
        _execAsOwner(address(safe), abi.encodeCall(safe.enableModule, (address(module))));
        _configure(1);
    }

    // ───────── Helpers ─────────

    function _mldsaSigner(bytes memory seed) private returns (PQSafeModule.SignerInput memory) {
        (, bytes memory a, bytes memory t) = _cliKey("mldsa65", seed);
        return PQSafeModule.SignerInput(address(mldsa), _storeMlDsaKey(a, t));
    }

    function _pair() private view returns (PQSafeModule.SignerInput[] memory signers) {
        signers = new PQSafeModule.SignerInput[](2);
        signers[0] = mldsaSigner;
        signers[1] = slhdsaSigner;
    }

    /// @dev The owner sets signers 0 (ML-DSA) and 1 (SLH-DSA) with `threshold`.
    function _configure(uint256 threshold) private {
        _execAsOwner(address(module), abi.encodeCall(module.configure, (_pair(), threshold)));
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

    /// @dev An owner-signed Safe transaction that the Safe must refuse.
    function _expectOwnerRefused(bytes memory data) private {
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
    }

    function _deadline() private view returns (uint256) {
        return block.timestamp + 1 hours;
    }

    function _nonce() private view returns (uint256) {
        return module.nonces(address(safe));
    }

    /// @dev The digest of a plain call at the current nonce.
    function _digest(address to, uint256 value, bytes memory data, uint256 deadline) private view returns (bytes32) {
        return module.getExecuteHash(address(safe), to, value, data, 0, _nonce(), deadline);
    }

    function _signMldsa(bytes32 digest) private returns (bytes memory) {
        return _cliSign("mldsa65", MLDSA_SEED, digest);
    }

    function _signSlhdsa(bytes32 digest) private returns (bytes memory) {
        return _cliSign("slhdsa128s", SLHDSA_SEED, digest);
    }

    /// @dev One entry per signer; an empty entry is a signer who did not sign.
    function _sigs(bytes memory first, bytes memory second) private pure returns (bytes[] memory signatures) {
        signatures = new bytes[](2);
        signatures[0] = first;
        signatures[1] = second;
    }

    /// @dev Submits a plain call.
    function _execute(address to, uint256 value, bytes memory data, uint256 deadline, bytes[] memory signatures)
        private
    {
        module.execute(address(safe), to, value, data, 0, deadline, signatures);
    }

    // ───────── Hashing ─────────

    /// The module's digest, checked against Foundry's independent EIP-712 encoder.
    function test_ExecuteHashIsStandardEip712() public view {
        bytes memory data = abi.encodeCall(Target.set, (1));
        string memory typed = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Execute":[{"name":"safe","type":"address"},{"name":"to","type":"address"},',
            '{"name":"value","type":"uint256"},{"name":"data","type":"bytes"},{"name":"operation","type":"uint8"},',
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
            '","operation":1,"nonce":9,"deadline":12345}}'
        );
        assertEq(
            module.getExecuteHash(address(safe), address(target), 3, data, 1, 9, 12345), vm.eip712HashTypedData(typed)
        );
    }

    // ───────── Either scheme, one signer ─────────

    function test_AnMldsaSignerExecutesACallWithValueOnce() public {
        bytes memory data = abi.encodeCall(Target.set, (42));
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs(_signMldsa(_digest(address(target), 1 ether, data, deadline)), "");

        uint256 g = gasleft();
        _execute(address(target), 1 ether, data, deadline, signatures);
        console.log("BENCH module_execute_mldsa65", g - gasleft());

        assertEq(target.value(), 42);
        assertEq(target.lastCaller(), address(safe));
        assertEq(address(target).balance, 1 ether);
        assertEq(_nonce(), 1);

        // The nonce the signature covers is spent, so it cannot be replayed.
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 1 ether, data, deadline, signatures);
    }

    function test_AnSlhdsaSignerExecutesTheSameWay() public {
        bytes memory data = abi.encodeCall(Target.set, (43));
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs("", _signSlhdsa(_digest(address(target), 0, data, deadline)));

        uint256 g = gasleft();
        _execute(address(target), 0, data, deadline, signatures);
        console.log("BENCH module_execute_slhdsa128s", g - gasleft());

        assertEq(target.value(), 43);
        assertEq(_nonce(), 1);
    }

    function test_AnyoneCanSubmitASignedExecute() public {
        bytes memory data = abi.encodeCall(Target.set, (5));
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs("", _signSlhdsa(_digest(address(target), 0, data, deadline)));
        vm.prank(address(0xBEEF));
        _execute(address(target), 0, data, deadline, signatures);
        assertEq(target.value(), 5);
    }

    function test_ExecuteRespectsTheDeadline() public {
        bytes memory data = abi.encodeCall(Target.set, (3));
        uint256 deadline = block.timestamp + 10;
        bytes[] memory signatures = _sigs("", _signSlhdsa(_digest(address(target), 0, data, deadline)));
        vm.warp(deadline + 1);
        vm.expectRevert(PQSafeModule.Expired.selector);
        _execute(address(target), 0, data, deadline, signatures);

        // At the deadline itself the signature is still good.
        vm.warp(deadline);
        _execute(address(target), 0, data, deadline, signatures);
        assertEq(target.value(), 3);
        assertEq(_nonce(), 1);
    }

    function test_AFailedCallRevertsAndKeepsTheNonce() public {
        bytes memory data = abi.encodeCall(Target.fail, ());
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs("", _signSlhdsa(_digest(address(target), 0, data, deadline)));
        vm.expectRevert(PQSafeModule.ExecutionFailed.selector);
        _execute(address(target), 0, data, deadline, signatures);
        assertEq(_nonce(), 0);
    }

    function test_ExecuteRejectsAlteredParametersAndMisplacedSignatures() public {
        bytes memory data = abi.encodeCall(Target.set, (9));
        uint256 deadline = _deadline();
        bytes32 digest = _digest(address(target), 0, data, deadline);
        bytes memory signature = _signSlhdsa(digest);

        // A valid signature, submitted with a different value, data, operation or deadline.
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 1, data, deadline, _sigs("", signature));
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 0, abi.encodeCall(Target.set, (10)), deadline, _sigs("", signature));
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        module.execute(address(safe), address(target), 0, data, 1, deadline, _sigs("", signature));
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 0, data, deadline + 1, _sigs("", signature));

        // A valid signature in another signer's entry.
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 0, data, deadline, _sigs(signature, ""));

        // One valid signature does not excuse an invalid one beside it.
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 0, data, deadline, _sigs(hex"00", signature));
        assertEq(target.value(), 0);
    }

    function test_ExecuteNeedsOneEntryPerSigner() public {
        uint256 deadline = _deadline();
        bytes[] memory one = new bytes[](1);
        one[0] = _signMldsa(_digest(address(target), 0, "", deadline));
        vm.expectRevert(PQSafeModule.WrongSignatureCount.selector);
        _execute(address(target), 0, "", deadline, one);

        vm.expectRevert(PQSafeModule.WrongSignatureCount.selector);
        _execute(address(target), 0, "", deadline, new bytes[](3));

        // Nobody signed.
        vm.expectRevert(PQSafeModule.BelowThreshold.selector);
        _execute(address(target), 0, "", deadline, _sigs("", ""));
    }

    // ───────── Thresholds ─────────

    function test_TwoOfTwoNeedsBothSchemes() public {
        _configure(2);
        bytes memory data = abi.encodeCall(Target.set, (7));
        uint256 deadline = _deadline();
        bytes32 digest = _digest(address(target), 0, data, deadline);
        bytes memory byMldsa = _signMldsa(digest);
        bytes memory bySlhdsa = _signSlhdsa(digest);

        vm.expectRevert(PQSafeModule.BelowThreshold.selector);
        _execute(address(target), 0, data, deadline, _sigs(byMldsa, ""));
        vm.expectRevert(PQSafeModule.BelowThreshold.selector);
        _execute(address(target), 0, data, deadline, _sigs("", bySlhdsa));

        bytes[] memory both = _sigs(byMldsa, bySlhdsa);
        uint256 g = gasleft();
        _execute(address(target), 0, data, deadline, both);
        console.log("BENCH module_execute_2of2", g - gasleft());
        assertEq(target.value(), 7);
        assertEq(_nonce(), 1);
    }

    function test_TwoOfThreeAcceptsAnyTwo() public {
        PQSafeModule.SignerInput[] memory signers = new PQSafeModule.SignerInput[](3);
        signers[0] = mldsaSigner;
        signers[1] = slhdsaSigner;
        signers[2] = _mldsaSigner(MLDSA_SEED_2);
        _execAsOwner(address(module), abi.encodeCall(module.configure, (signers, 2)));
        assertEq(module.signerCount(address(safe)), 3);
        assertEq(module.threshold(address(safe)), 2);

        bytes memory data = abi.encodeCall(Target.set, (8));
        uint256 deadline = _deadline();
        bytes32 digest = _digest(address(target), 0, data, deadline);
        bytes[] memory signatures = new bytes[](3);
        signatures[1] = _signSlhdsa(digest);
        vm.expectRevert(PQSafeModule.BelowThreshold.selector);
        _execute(address(target), 0, data, deadline, signatures);

        signatures[2] = _cliSign("mldsa65", MLDSA_SEED_2, digest);
        _execute(address(target), 0, data, deadline, signatures);
        assertEq(target.value(), 8);
    }

    /// Three ML-DSA-65 signatures are the most one transaction can carry.
    function test_ThreeMldsaSignaturesFitInOneTransaction() public {
        bytes memory seed3 = hex"d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";
        PQSafeModule.SignerInput[] memory signers = new PQSafeModule.SignerInput[](3);
        signers[0] = mldsaSigner;
        signers[1] = _mldsaSigner(MLDSA_SEED_2);
        signers[2] = _mldsaSigner(seed3);
        _execAsOwner(address(module), abi.encodeCall(module.configure, (signers, 3)));

        bytes memory data = abi.encodeCall(Target.set, (6));
        uint256 deadline = _deadline();
        bytes32 digest = _digest(address(target), 0, data, deadline);
        bytes[] memory signatures = new bytes[](3);
        signatures[0] = _signMldsa(digest);
        signatures[1] = _cliSign("mldsa65", MLDSA_SEED_2, digest);
        signatures[2] = _cliSign("mldsa65", seed3, digest);

        uint256 g = gasleft();
        _execute(address(target), 0, data, deadline, signatures);
        uint256 used = g - gasleft();
        console.log("BENCH module_execute_3of3_mldsa65", used);
        assertEq(target.value(), 6);
        // Execution alone; calldata and the base cost add about 0.2M.
        assertLt(used, TX_GAS_CAP - 300_000);
    }

    // ───────── The signers administer the Safe ─────────

    /// The signers replace themselves by having the Safe call `configure`.
    function test_SignersCanReplaceTheSignerSet() public {
        PQSafeModule.SignerInput[] memory next = new PQSafeModule.SignerInput[](1);
        next[0] = _mldsaSigner(MLDSA_SEED_2);
        bytes memory data = abi.encodeCall(module.configure, (next, 1));
        uint256 deadline = _deadline();
        _execute(
            address(module), 0, data, deadline, _sigs("", _signSlhdsa(_digest(address(module), 0, data, deadline)))
        );

        assertEq(module.signerCount(address(safe)), 1);
        (address verifier, bytes32 codehash, bytes memory publicKey) = module.getSigner(address(safe), 0);
        assertEq(verifier, address(mldsa));
        assertEq(codehash, address(mldsa).codehash);
        assertEq(publicKey, next[0].publicKey);

        // The old signers are gone: their list no longer has the right length...
        bytes memory set = abi.encodeCall(Target.set, (1));
        bytes32 digest = _digest(address(target), 0, set, deadline);
        bytes memory byOld = _signSlhdsa(digest);
        vm.expectRevert(PQSafeModule.WrongSignatureCount.selector);
        _execute(address(target), 0, set, deadline, _sigs("", byOld));

        // ...and the old ML-DSA key does not pass as the new one.
        bytes[] memory one = new bytes[](1);
        one[0] = _signMldsa(digest);
        vm.expectRevert(PQSafeModule.InvalidSignature.selector);
        _execute(address(target), 0, set, deadline, one);

        one[0] = _cliSign("mldsa65", MLDSA_SEED_2, digest);
        _execute(address(target), 0, set, deadline, one);
        assertEq(target.value(), 1);
    }

    /// The lockdown the module's documentation describes: the signers replace
    /// the ECDSA owner with an address nobody holds a key for. After that,
    /// only the post-quantum signers can move the Safe.
    function test_SignersCanRemoveTheEcdsaOwner() public {
        address nobody = address(0xdead);
        bytes memory swap = abi.encodeCall(safe.swapOwner, (SENTINEL, owner, nobody));
        uint256 deadline = _deadline();
        _execute(address(safe), 0, swap, deadline, _sigs("", _signSlhdsa(_digest(address(safe), 0, swap, deadline))));

        assertFalse(safe.isOwner(owner));
        assertTrue(safe.isOwner(nobody));

        // The former owner's signature no longer authorises anything (GS026: not an owner)...
        _expectOwnerRefused(abi.encodeCall(safe.enableModule, (address(target))));

        // ...while the signers still spend.
        bytes memory set = abi.encodeCall(Target.set, (11));
        _execute(address(target), 0, set, deadline, _sigs("", _signSlhdsa(_digest(address(target), 0, set, deadline))));
        assertEq(target.value(), 11);
    }

    function test_SignersCanDelegatecall() public {
        Probe probe = new Probe();
        bytes memory data = abi.encodeCall(Probe.mark, ());
        uint256 deadline = _deadline();
        bytes32 digest = module.getExecuteHash(address(safe), address(probe), 0, data, 1, _nonce(), deadline);
        module.execute(address(safe), address(probe), 0, data, 1, deadline, _sigs("", _signSlhdsa(digest)));
        assertEq(vm.load(address(safe), keccak256("pqsafe.test.probe")), bytes32(uint256(1)));
        assertEq(vm.load(address(probe), keccak256("pqsafe.test.probe")), bytes32(0));
    }

    // ───────── Configuration and verifiers ─────────

    function test_ConfigureRejectsBadSignerSets() public {
        // Called directly, this test contract plays the Safe.
        PQSafeModule.SignerInput[] memory signers = _pair();
        vm.expectRevert(PQSafeModule.InvalidThreshold.selector);
        module.configure(signers, 0);
        vm.expectRevert(PQSafeModule.InvalidThreshold.selector);
        module.configure(signers, 3);
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(new PQSafeModule.SignerInput[](0), 1);

        PQSafeModule.SignerInput[] memory tooMany = new PQSafeModule.SignerInput[](17);
        for (uint256 i = 0; i < tooMany.length; ++i) {
            tooMany[i] = slhdsaSigner;
        }
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(tooMany, 1);

        signers[1] = PQSafeModule.SignerInput(address(0xABCD), hex"01");
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(signers, 1);

        signers[1] = PQSafeModule.SignerInput(address(mldsa), "");
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(signers, 1);

        signers[1] = PQSafeModule.SignerInput(address(mldsa), new bytes(257));
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(signers, 1);

        // An EIP-7702 delegated account: its behaviour can change under a fixed code hash.
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(mldsa)));
        signers[1] = PQSafeModule.SignerInput(delegated, hex"01");
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.configure(signers, 1);

        // Nothing was stored for this caller.
        assertEq(module.signerCount(address(this)), 0);
    }

    function test_AnUnconfiguredSafeHasNoPostQuantumAuthority() public {
        address other = address(0x5AFE);
        uint256 deadline = _deadline();
        bytes32 digest = module.getExecuteHash(other, address(target), 0, "", 0, 0, deadline);
        bytes[] memory signatures = _sigs("", _signSlhdsa(digest));
        vm.expectRevert(PQSafeModule.NotConfigured.selector);
        module.execute(other, address(target), 0, "", 0, deadline, signatures);
    }

    function test_DeconfigureRemovesTheSigners() public {
        _execAsOwner(address(module), abi.encodeCall(module.deconfigure, ()));
        assertEq(module.signerCount(address(safe)), 0);
        assertEq(module.threshold(address(safe)), 0);
        vm.expectRevert(PQSafeModule.InvalidSigner.selector);
        module.getSigner(address(safe), 0);
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs("", _signSlhdsa(_digest(address(target), 0, "", deadline)));
        vm.expectRevert(PQSafeModule.NotConfigured.selector);
        _execute(address(target), 0, "", deadline, signatures);
    }

    /// A verifier whose code changes stops verifying, rather than changing what it accepts.
    function test_AChangedVerifierIsRefused() public {
        uint256 deadline = _deadline();
        bytes[] memory signatures = _sigs(_signMldsa(_digest(address(target), 0, "", deadline)), "");
        vm.etch(address(mldsa), address(slhdsa).code);
        vm.expectRevert(PQSafeModule.VerifierChanged.selector);
        _execute(address(target), 0, "", deadline, signatures);
    }

    function test_AModuleThatIsNotEnabledCannotExecute() public {
        // A second module instance, configured by the Safe but never enabled on it.
        PQSafeModule second = new PQSafeModule();
        _execAsOwner(address(second), abi.encodeCall(second.configure, (_pair(), 1)));
        bytes memory data = abi.encodeCall(Target.set, (1));
        uint256 deadline = _deadline();
        bytes32 digest = second.getExecuteHash(address(safe), address(target), 0, data, 0, 0, deadline);
        bytes[] memory signatures = _sigs("", _signSlhdsa(digest));
        // The signatures are valid, but the Safe refuses the caller (GS104: not an enabled module).
        vm.expectRevert(bytes("GS104"));
        second.execute(address(safe), address(target), 0, data, 0, deadline, signatures);
        assertEq(target.value(), 0);
    }
}
