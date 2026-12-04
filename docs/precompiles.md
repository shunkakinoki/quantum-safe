# Precompiles: what is proposed, and how this repo would adopt one

_As of 2026-12-05. Every proposal below is a draft; none is scheduled for a fork._

Verifying one ML-DSA-65 signature in Solidity costs about 4.3M gas here. A precompile would bring that to a few thousand. This note lists the proposals, says which could serve this repo, and sets out how a verifier that prefers a precompile and falls back to Solidity would work, in the manner of [daimo's P256Verifier](https://github.com/daimo-eth/p256-verifier).

**Nothing in this note is implemented.** The addresses and input formats are not settled, so there is nothing safe to build against yet.

## The proposals

### ML-DSA

| | [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355) | [EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) |
| --- | --- | --- |
| Parameter sets | ML-DSA-44, **65**, 87 | ML-DSA-44 only, plus a non-standard Keccak variant |
| Addresses claimed | `0x12`, `0x13`, `0x14` | `0x12`, `0x13` |
| Public key input | Standard FIPS 204 key (1,952 bytes for ML-DSA-65) | Expanded key (20,512 bytes for ML-DSA-44) |
| Message input | Any length, after the signature; empty context | Fixed 32 bytes, first |
| Output | 32 bytes: `1` valid, `0` anything else; never reverts | 32 bytes: `1` valid, `0` otherwise |
| Gas | 9,000 for ML-DSA-65, plus 6 per message word | 4,500 |
| Depends on | Nothing | EIP-7932 |

The two overlap on purpose: EIP-8355's author presents it as a list of disagreements with EIP-8051 and would rather see them merged than both shipped. They also claim the same addresses for different things: `0x13` is ML-DSA-65 in one and the Keccak variant of ML-DSA-44 in the other.

**Only EIP-8355 covers the keys this repo uses.** ML-DSA-65 was chosen because Apple's Secure Enclave can hold it. Whether the enclave also offers ML-DSA-44 has not been checked for this note; if it does not, a precompile limited to ML-DSA-44 could not serve enclave keys at all.

### Building blocks instead of a verifier

- [EIP-7885](https://eips.ethereum.org/EIPS/eip-7885) adds number-theoretic transform and vector operations, to be composed into Falcon, ML-DSA or STARK verifiers in contract code. The Ethereum Foundation's [post-quantum page](https://pq.ethereum.org/) describes its execution-layer plan in these terms, as a vector math precompile. A verifier built on it would still pay for its hashing in the EVM: one implementer [reports](https://ethereum-magicians.org/t/frame-transactions-vs-schemedtransactions-for-post-quantum-ethereum/28056?page=2) not getting a post-quantum verification under 1M gas with the transform precompile alone.
- No proposal was found for a SHAKE or Keccak-f precompile. That hashing is about a fifth of this repo's ML-DSA cost, by the estimate in [benchmarks.md](benchmarks.md).

### Other schemes

- **Falcon**: [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) (Falcon-512, split into hash-to-point and core) and the older [EIP-7619](https://eips.ethereum.org/EIPS/eip-7619). Not used here.
- **SLH-DSA**: no precompile proposal found. Standard SLH-DSA-SHA2 already runs on the EVM's SHA-256 precompile, which is why it costs 0.9M here and not several million.
- **Hash-based, non-standard**: work is going toward schemes cheap enough to need no precompile, such as [SPHINCS-](https://ethresear.ch/t/sphincs-minus-efficient-stateless-post-quantum-signature-verification-on-the-evm/25165) (about 150k gas in Solidity, Keccak-based, a limited number of signatures per key). The Ethereum Foundation has recommended Keccak-256 as the hash for its own hash-based cryptography, which points the same way. A verifier for such a scheme would be a third `IPQVerifier` here, not a replacement for the SLH-DSA one.

## What already lines up with EIP-8355

Read against the draft, not tested against an implementation:

- **Signatures.** `pqsafe` signs pure ML-DSA-65 with an empty context over the 32-byte hash, and `MLDSA65Verifier` checks exactly that. EIP-8355's `VERIFY_MLDSA65` verifies pure ML-DSA with an empty context over the bytes after the signature. So the call `key ‖ signature ‖ hash` (5,293 bytes) should accept the signatures `pqsafe` already makes.
- **Keys.** A `pqsafe` key is a standard FIPS 204 key. The expanded form stored on-chain today is derived from it and can be dropped.
- **Plumbing.** `PQSafeSigner` and `PQSafeModule` call any verifier through `IPQVerifier.verify(publicKey, digest, signature)`. A precompile-backed verifier is one more contract behind that interface.

If EIP-8051 were adopted as written, none of this would carry over: different parameter set, so different keys.

## How daimo's fallback works, and why it does not copy over directly

`P256Verifier` is a Solidity contract with exactly the precompile's raw interface: no function selector, 160 bytes in, 32 bytes out, `1` or `0`, never reverting. Because it is interchangeable with the precompile, a caller can try the precompile's address and use the contract when nothing answers.

A Solidity contract with EIP-8355's interface is not practical. The precompile takes the standard 1,952-byte key and expands it into the matrix on every call. In Solidity that expansion is about 165 Keccak permutations at about 95k gas each, roughly 15.6M gas before verification starts, which with the 4.3M of verification is over the 16.7M transaction cap. `MLDSA65Verifier` exists in its current form to avoid exactly that: the key is expanded once, off-chain, and stored.

So the fallback has to sit one level up, at `IPQVerifier`, where the key format is ours to choose.

## Two ways to adopt a precompile

### A. Swap verifiers when the precompile is live

1. Deploy a thin `IPQVerifier` that forwards to the precompile. Its public key is the standard key.
2. Deploy a new `PQSafeSigner` per key, naming that verifier.
3. Each Safe swaps its owner for the new signer with one `swapOwner` transaction, signed by its current owners. For the module, the Safe calls `configure` again.

Nothing needs to exist before the precompile does. The cost is one transaction per key, per Safe, per chain. **Signers deployed today will need this swap in any case**, because a signer's verifier is fixed at deployment and no verifier written today can know the final address.

### B. A dual-path verifier (the daimo pattern, at our level)

One verifier that uses the precompile when the chain has it and the Solidity code otherwise, so a signer keeps one address before and after activation and across chains:

```solidity
// Sketch only. Not in the build.
function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature) external view returns (bool) {
    (address keyStore, address aStore, address tStore) = abi.decode(publicKey, (address, address, address));
    // keyStore holds the standard key as code (less the leading byte CodeStore adds).
    (bool ok, bytes memory out) = PRECOMPILE.staticcall(bytes.concat(keyStore.code, signature, digest));
    if (ok && out.length == 32) return uint256(bytes32(out)) == 1; // the precompile answered
    return SOLIDITY_VERIFIER.verify(abi.encode(aStore, tStore), digest, signature); // nothing there
}
```

An address with no precompile returns no data, so `out.length == 32` tells the two cases apart. That only holds once the address is reserved for this precompile and nothing else.

What this costs:

- **It cannot be written before the address and input format are final.** If another precompile ended up at the guessed address, a `1` from it would be accepted as a valid signature. The two ML-DSA drafts already disagree about what lives at `0x13`.
- **The key is stored twice**, in standard form for the precompile and expanded for the fallback, and nothing on-chain ties the two together. If they are not the same key, the signer answers to one key before activation and another after. Checking the tie on-chain means doing the 15.6M-gas expansion once at registration; otherwise whoever sets the key must check it off-chain, as they must today.
- **Its useful window is narrow**: after the proposal is final, before every chain you use has activated it.

### Which to plan for

A is the default: it needs nothing now and works whatever is adopted. B is worth building only once a proposal is final and you want signer addresses that survive activation; it is about thirty lines plus tests against a stand-in precompile.

## What would trigger work here

| Event | Work |
| --- | --- |
| EIP-8355, or a merge that keeps ML-DSA-65 and the standard key, is scheduled | Write the thin verifier (A). Test it on a devnet that has the precompile. Optionally write B. |
| A merge keeps ML-DSA-65 but changes the input layout or adds a context | Same, plus check `pqsafe`'s signatures still verify; a required context would change what the CLI signs. |
| EIP-8051 is adopted as written | No path for ML-DSA-65 keys. Stay on the Solidity verifier, or move to ML-DSA-44 keys and lose the Secure Enclave. |
| Only a vector precompile (EIP-7885) ships | Rewrite `MLDSA65Verifier`'s transforms to call it. The key format and the signers stay as they are. |
| A hash-based account scheme is standardized | Add an `IPQVerifier` for it beside the two here. |
