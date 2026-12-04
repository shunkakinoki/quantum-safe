// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {Safe} from "safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Enum} from "safe-smart-account/contracts/libraries/Enum.sol";
import {PQSafeSigner} from "../src/PQSafeSigner.sol";
import {MLDSA65Verifier} from "../src/verifiers/MLDSA65Verifier.sol";
import {SlhDsaSha2_128sVerifier} from "../src/verifiers/vendor/SlhDsaSha2_128sVerifier.sol";
import {PQTest} from "./utils/PQTest.sol";

contract Counter {
    uint256 public value;

    function set(uint256 newValue) external payable {
        value = newValue;
    }
}

/// @dev Post-quantum keys as owners of a real Safe 1.5.0. Nothing here is a
/// module: the Safe's own `execTransaction` checks every signature.
contract PQSafeSignerTest is PQTest {
    uint256 private constant OWNER_KEY = 0xA11CE;
    uint256 private constant SECOND_KEY = 0xB0B;
    uint256 private constant THIRD_KEY = 0xCA11;
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes4 private constant LEGACY_MAGIC = 0x20c13b0b;
    bytes4 private constant FAILED = 0xffffffff;

    bytes private constant MLDSA_SEED = hex"d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
    bytes private constant SLHDSA_SEED =
        hex"e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";

    /// @dev One owner's part of a Safe signature blob.
    struct Part {
        address owner;
        bool isContract;
        bytes signature;
    }

    Safe private singleton;
    SafeProxyFactory private factory;
    MLDSA65Verifier private mldsa;
    SlhDsaSha2_128sVerifier private slhdsa;
    PQSafeSigner private mldsaOwner;
    PQSafeSigner private slhdsaOwner;
    Counter private counter;
    address private ecdsaOwner;

    function setUp() public {
        vm.warp(1_800_000_000);
        ecdsaOwner = vm.addr(OWNER_KEY);
        singleton = new Safe();
        factory = new SafeProxyFactory();
        mldsa = new MLDSA65Verifier();
        slhdsa = new SlhDsaSha2_128sVerifier();
        counter = new Counter();

        (, bytes memory a, bytes memory t) = _cliKey("mldsa65", MLDSA_SEED);
        mldsaOwner = new PQSafeSigner(address(mldsa), _storeMlDsaKey(a, t));
        (bytes memory slhdsaPublicKey,,) = _cliKey("slhdsa128s", SLHDSA_SEED);
        slhdsaOwner = new PQSafeSigner(address(slhdsa), slhdsaPublicKey);
    }

    // ───────── Helpers ─────────

    /// @dev A Safe behind a proxy, as deployed in production.
    function _newSafe(address[] memory owners, uint256 threshold) private returns (Safe safe) {
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, threshold, address(0), "", address(0), address(0), 0, payable(address(0)))
        );
        safe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, 0))));
        vm.deal(address(safe), 5 ether);
    }

    function _owners(address first, address second) private pure returns (address[] memory owners) {
        owners = new address[](2);
        owners[0] = first;
        owners[1] = second;
    }

    function _one(address owner) private pure returns (address[] memory owners) {
        owners = new address[](1);
        owners[0] = owner;
    }

    function _hash(Safe safe, address to, uint256 value, bytes memory data) private view returns (bytes32) {
        return safe.getTransactionHash(
            to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), safe.nonce()
        );
    }

    function _exec(Safe safe, address to, uint256 value, bytes memory data, bytes memory signatures) private {
        safe.execTransaction(to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
    }

    function _ecdsa(bytes32 hash) private pure returns (Part memory) {
        return _ecdsaBy(OWNER_KEY, hash);
    }

    function _ecdsaBy(uint256 key, bytes32 hash) private pure returns (Part memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return Part(vm.addr(key), false, abi.encodePacked(r, s, v));
    }

    /// @dev The owner before `owner` in the Safe's list, which `removeOwner` asks for.
    function _previous(Safe safe, address owner) private view returns (address previous) {
        previous = address(1);
        address[] memory owners = safe.getOwners();
        for (uint256 i = 0; owners[i] != owner; ++i) {
            previous = owners[i];
        }
    }

    /// @dev An owner change signed by the first two ECDSA owners of the migration test.
    function _changeByEcdsa(Safe safe, bytes memory data) private {
        bytes32 hash = _hash(safe, address(safe), 0, data);
        _exec(safe, address(safe), 0, data, _pack(_ecdsaBy(OWNER_KEY, hash), _ecdsaBy(SECOND_KEY, hash)));
    }

    function _mldsa(bytes32 hash) private returns (Part memory) {
        return Part(address(mldsaOwner), true, _cliSign("mldsa65", MLDSA_SEED, hash));
    }

    function _slhdsa(bytes32 hash) private returns (Part memory) {
        return Part(address(slhdsaOwner), true, _cliSign("slhdsa128s", SLHDSA_SEED, hash));
    }

    /// @dev Safe's signature format: 65 bytes per owner, sorted by owner
    /// address. For a contract owner those bytes are its address, the offset
    /// of its signature, and a zero; the signatures themselves follow.
    function _pack(Part[] memory parts) private pure returns (bytes memory) {
        for (uint256 i = 1; i < parts.length; ++i) {
            for (uint256 j = i; j > 0 && parts[j - 1].owner > parts[j].owner; --j) {
                (parts[j - 1], parts[j]) = (parts[j], parts[j - 1]);
            }
        }
        bytes memory head;
        bytes memory tail;
        for (uint256 i = 0; i < parts.length; ++i) {
            if (parts[i].isContract) {
                uint256 offset = parts.length * 65 + tail.length;
                head = bytes.concat(head, bytes32(uint256(uint160(parts[i].owner))), bytes32(offset), bytes1(0));
                tail = bytes.concat(tail, bytes32(parts[i].signature.length), parts[i].signature);
            } else {
                head = bytes.concat(head, parts[i].signature);
            }
        }
        return bytes.concat(head, tail);
    }

    function _pack(Part memory only) private pure returns (bytes memory) {
        Part[] memory parts = new Part[](1);
        parts[0] = only;
        return _pack(parts);
    }

    function _pack(Part memory first, Part memory second) private pure returns (bytes memory) {
        Part[] memory parts = new Part[](2);
        parts[0] = first;
        parts[1] = second;
        return _pack(parts);
    }

    function _execByBoth(Safe safe, address to, bytes memory data) private {
        bytes32 hash = _hash(safe, to, 0, data);
        _exec(safe, to, 0, data, _pack(_mldsa(hash), _slhdsa(hash)));
    }

    function _execBySlhdsa(Safe safe, address to, bytes memory data) private {
        _exec(safe, to, 0, data, _pack(_slhdsa(_hash(safe, to, 0, data))));
    }

    // ───────── ERC-1271 ─────────

    function test_ValidatesItsOwnKeyAndNothingElse() public {
        bytes32 hash = keccak256("a Safe transaction hash");
        bytes memory signature = _cliSign("mldsa65", MLDSA_SEED, hash);

        uint256 g = gasleft();
        bytes4 answer = mldsaOwner.isValidSignature(hash, signature);
        console.log("BENCH signer_is_valid_signature_mldsa65", g - gasleft());
        assertEq(answer, MAGIC);

        assertEq(mldsaOwner.isValidSignature(keccak256("another hash"), signature), FAILED);
        assertEq(mldsaOwner.isValidSignature(hash, _flip(signature, 100, 0x01)), FAILED);
        assertEq(mldsaOwner.isValidSignature(hash, ""), FAILED);
        // The other key's signature over the same hash.
        assertEq(mldsaOwner.isValidSignature(hash, _cliSign("slhdsa128s", SLHDSA_SEED, hash)), FAILED);
        assertEq(slhdsaOwner.isValidSignature(hash, _cliSign("slhdsa128s", SLHDSA_SEED, hash)), MAGIC);
    }

    /// Safe 1.3.0 and 1.4.1 pass the signed data instead of its hash.
    function test_ValidatesTheLegacyForm() public {
        bytes memory data = abi.encodePacked(bytes1(0x19), bytes1(0x01), keccak256("domain"), keccak256("tx"));
        bytes memory signature = _cliSign("slhdsa128s", SLHDSA_SEED, keccak256(data));
        assertEq(slhdsaOwner.isValidSignature(data, signature), LEGACY_MAGIC);
        assertEq(slhdsaOwner.isValidSignature(bytes.concat(data, hex"00"), signature), FAILED);
    }

    /// A verifier whose code changes stops validating, rather than changing what it accepts.
    function test_AChangedVerifierStopsValidating() public {
        bytes32 hash = keccak256("hash");
        bytes memory signature = _cliSign("slhdsa128s", SLHDSA_SEED, hash);
        assertEq(slhdsaOwner.isValidSignature(hash, signature), MAGIC);
        vm.etch(address(slhdsa), address(mldsa).code);
        assertEq(slhdsaOwner.isValidSignature(hash, signature), FAILED);
        assertEq(slhdsaOwner.isValidSignature(abi.encodePacked(hash), signature), FAILED);
    }

    function test_DeploymentRejectsBadInput() public {
        vm.expectRevert(PQSafeSigner.InvalidSigner.selector);
        new PQSafeSigner(address(0xABCD), hex"01");
        vm.expectRevert(PQSafeSigner.InvalidSigner.selector);
        new PQSafeSigner(address(mldsa), "");
        vm.expectRevert(PQSafeSigner.InvalidSigner.selector);
        new PQSafeSigner(address(mldsa), new bytes(257));

        // An EIP-7702 delegated account: its behaviour can change under a fixed code hash.
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(mldsa)));
        vm.expectRevert(PQSafeSigner.InvalidSigner.selector);
        new PQSafeSigner(delegated, hex"01");

        uint256 g = gasleft();
        new PQSafeSigner(address(slhdsa), slhdsaOwner.publicKey());
        console.log("BENCH signer_deploy", g - gasleft());

        assertEq(mldsaOwner.VERIFIER(), address(mldsa));
        assertEq(mldsaOwner.VERIFIER_CODEHASH(), address(mldsa).codehash);
        assertEq(slhdsaOwner.publicKey().length, 32);
    }

    // ───────── As Safe owners ─────────

    function test_OneMldsaOwnerRunsTheSafe() public {
        Safe safe = _newSafe(_one(address(mldsaOwner)), 1);
        bytes memory data = abi.encodeCall(Counter.set, (42));
        bytes memory signatures = _pack(_mldsa(_hash(safe, address(counter), 1 ether, data)));

        uint256 g = gasleft();
        _exec(safe, address(counter), 1 ether, data, signatures);
        console.log("BENCH safe_exec_mldsa65_owner", g - gasleft());
        assertEq(counter.value(), 42);
        assertEq(address(counter).balance, 1 ether);

        // The Safe's nonce moved on, so the same signature is for another hash now.
        vm.expectRevert(bytes("GS024"));
        _exec(safe, address(counter), 1 ether, data, signatures);
    }

    function test_OneSlhdsaOwnerRunsTheSafe() public {
        Safe safe = _newSafe(_one(address(slhdsaOwner)), 1);
        bytes memory data = abi.encodeCall(Counter.set, (43));
        bytes memory signatures = _pack(_slhdsa(_hash(safe, address(counter), 0, data)));

        uint256 g = gasleft();
        _exec(safe, address(counter), 0, data, signatures);
        console.log("BENCH safe_exec_slhdsa128s_owner", g - gasleft());
        assertEq(counter.value(), 43);
    }

    /// An existing ECDSA Safe adds a post-quantum owner and raises its
    /// threshold: from then on both must sign.
    function test_APostQuantumOwnerSignsBesideAnEcdsaOwner() public {
        Safe safe = _newSafe(_one(ecdsaOwner), 1);
        bytes memory add = abi.encodeCall(safe.addOwnerWithThreshold, (address(slhdsaOwner), 2));
        _exec(safe, address(safe), 0, add, _pack(_ecdsa(_hash(safe, address(safe), 0, add))));
        assertTrue(safe.isOwner(address(slhdsaOwner)));
        assertEq(safe.getThreshold(), 2);

        bytes memory data = abi.encodeCall(Counter.set, (7));
        bytes32 hash = _hash(safe, address(counter), 0, data);

        // The ECDSA owner alone is no longer enough (GS020: signatures too short).
        bytes memory alone = _pack(_ecdsa(hash));
        vm.expectRevert(bytes("GS020"));
        _exec(safe, address(counter), 0, data, alone);

        // Nor is a post-quantum signature over something else (GS024: contract signature refused).
        bytes memory wrong = _pack(_ecdsa(hash), _slhdsa(keccak256("something else")));
        vm.expectRevert(bytes("GS024"));
        _exec(safe, address(counter), 0, data, wrong);

        _exec(safe, address(counter), 0, data, _pack(_ecdsa(hash), _slhdsa(hash)));
        assertEq(counter.value(), 7);
    }

    /// A Safe with no ECDSA owner at all: both schemes, 2-of-2, managing itself.
    function test_ASafeOwnedOnlyByPostQuantumKeys() public {
        Safe safe = _newSafe(_owners(address(mldsaOwner), address(slhdsaOwner)), 2);
        bytes memory data = abi.encodeCall(Counter.set, (9));
        bytes32 hash = _hash(safe, address(counter), 0, data);

        // One signature where two are needed (GS021: its data would sit where the second belongs).
        bytes memory alone = _pack(_mldsa(hash));
        vm.expectRevert(bytes("GS021"));
        _exec(safe, address(counter), 0, data, alone);

        bytes memory both = _pack(_mldsa(hash), _slhdsa(hash));
        uint256 g = gasleft();
        _exec(safe, address(counter), 0, data, both);
        console.log("BENCH safe_exec_2of2_owners", g - gasleft());
        assertEq(counter.value(), 9);

        // The owners change the Safe's own threshold, as any owners would.
        _execByBoth(safe, address(safe), abi.encodeCall(safe.changeThreshold, (1)));
        assertEq(safe.getThreshold(), 1);

        _execBySlhdsa(safe, address(counter), abi.encodeCall(Counter.set, (10)));
        assertEq(counter.value(), 10);
    }

    // ───────── Migration ─────────

    /// The whole path of docs/migration.md: a 2-of-3 ECDSA Safe ends up owned
    /// by two post-quantum keys, at the same address, without moving anything.
    function test_AnExistingSafeMigratesToPostQuantumOwners() public {
        address[] memory owners = new address[](3);
        owners[0] = ecdsaOwner;
        owners[1] = vm.addr(SECOND_KEY);
        owners[2] = vm.addr(THIRD_KEY);
        Safe safe = _newSafe(owners, 2);

        // The ECDSA owners add both signers, then leave one ECDSA owner behind.
        _changeByEcdsa(safe, abi.encodeCall(safe.addOwnerWithThreshold, (address(mldsaOwner), 2)));
        _changeByEcdsa(safe, abi.encodeCall(safe.addOwnerWithThreshold, (address(slhdsaOwner), 2)));
        _changeByEcdsa(safe, abi.encodeCall(safe.removeOwner, (_previous(safe, owners[2]), owners[2], 2)));
        _changeByEcdsa(safe, abi.encodeCall(safe.removeOwner, (_previous(safe, owners[1]), owners[1], 2)));
        assertEq(safe.getOwners().length, 3);
        assertEq(safe.getThreshold(), 2);

        // Hybrid: one ECDSA owner is fewer than the threshold, so every
        // transaction now carries a post-quantum signature.
        bytes memory data = abi.encodeCall(Counter.set, (1));
        bytes32 hash = _hash(safe, address(counter), 0, data);
        bytes memory removed = _pack(_ecdsaBy(OWNER_KEY, hash), _ecdsaBy(SECOND_KEY, hash));
        vm.expectRevert(bytes("GS026"));
        _exec(safe, address(counter), 0, data, removed);
        _exec(safe, address(counter), 0, data, _pack(_ecdsa(hash), _mldsa(hash)));
        assertEq(counter.value(), 1);

        // The post-quantum owners remove the last ECDSA owner.
        _execByBoth(safe, address(safe), abi.encodeCall(safe.removeOwner, (_previous(safe, ecdsaOwner), ecdsaOwner, 2)));
        assertEq(safe.getOwners().length, 2);
        assertFalse(safe.isOwner(ecdsaOwner));

        _execByBoth(safe, address(counter), abi.encodeCall(Counter.set, (2)));
        assertEq(counter.value(), 2);
    }

    /// `pqsafe safe-signatures` builds the same bytes as the packing these tests execute.
    function test_TheCliPacksSignaturesAsTheSafeReadsThem() public {
        bytes32 hash = keccak256("a Safe transaction hash");
        Part memory ecdsa = _ecdsa(hash);
        Part memory pq = _slhdsa(hash);
        assertEq(_cliPack(ecdsa.owner, ecdsa.signature, pq.owner, pq.signature), _pack(ecdsa, pq));
    }
}
