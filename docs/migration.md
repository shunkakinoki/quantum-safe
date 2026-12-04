# Migrating an existing Safe to post-quantum owners

An existing Safe can replace its ECDSA owners with post-quantum keys in place. The address stays the same, nothing is moved, and the Safe contract itself is not upgraded. Each new key is a [`PQSafeSigner`](../contracts/src/PQSafeSigner.sol) contract that the Safe adds as an owner.

`tools/migrate-local.sh` runs every step below on a throwaway local chain, with the same commands. `test_AnExistingSafeMigratesToPostQuantumOwners` runs the same path in the Foundry suite against Safe 1.5.0.

**This is experimental and unaudited.** The path has not been run on a live network, through the Safe Transaction Service or the Safe web app, or on a Safe 1.3.0 or 1.4.1. The CLI's software keys keep their seed in plain text and are for testing only.

## The one rule

A Safe's threshold means "any `k` owners". It cannot say "at least one of them post-quantum". So:

> **The Safe is protected only once it has fewer ECDSA owners than its threshold.**

| Owners | Threshold | Protected? |
| --- | --- | --- |
| 2 ECDSA + 1 post-quantum | 2 | No. The two ECDSA owners can still act alone. |
| 1 ECDSA + 2 post-quantum | 2 | Yes. Any two owners include a post-quantum key. |
| 3 ECDSA + 1 post-quantum | 4 | Yes, but every transaction needs all four. |
| 2 post-quantum | 2 | Yes. No ECDSA key is left. |

Adding a post-quantum owner without meeting this rule changes nothing for an attacker who can forge ECDSA signatures.

## The path

| Stage | Owners | Threshold | Who must sign |
| --- | --- | --- | --- |
| Today | E1, E2, E3 | 2 | Two ECDSA owners |
| Hybrid | E1, P1, P2 | 2 | Any two, so at least one post-quantum key |
| Post-quantum only | P1, P2 | 2 | Both post-quantum keys |

`E` is an ECDSA owner and `P` a `PQSafeSigner`. The numbers are an example; apply the rule to your own.

**Stay in the hybrid stage for a while.** There an attacker has to break both ECDSA and a post-quantum scheme, which also covers a bug in the new verifiers. It is also the stage where you find out whether your post-quantum keys and tooling work, while an ECDSA owner can still help fix the owner list.

**The last step is one-way.** Once the last ECDSA owner is removed, only the post-quantum keys control the Safe. Before that step, sign a real transaction with every post-quantum key, and consider a threshold below the number of post-quantum owners (2-of-3, say) so that losing one key does not lose the Safe.

## Step by step

You need [Foundry](https://getfoundry.sh), `jq`, and the `pqsafe` CLI (`cd cli && cargo build --release`, then put `cli/target/release` on your `PATH`). The commands assume:

```sh
export ETH_RPC_URL=...          # the chain the Safe is on
SAFE=0x...                      # the Safe
RELAYER=0x...                   # private key of any funded account; it only pays gas
ZERO=0x0000000000000000000000000000000000000000
```

Commands run from `contracts/`.

### 1. Verifiers

One of each per chain, shared by everyone. There are no canonical deployments yet, so deploy them:

```sh
forge create src/verifiers/MLDSA65Verifier.sol:MLDSA65Verifier --broadcast --private-key $RELAYER
forge create src/verifiers/vendor/SlhDsaSha2_128sVerifier.sol:SlhDsaSha2_128sVerifier --broadcast --private-key $RELAYER
forge create src/lib/CodeStore.sol:CodeStore --broadcast --private-key $RELAYER   # for ML-DSA keys
```

Call the addresses `$MLDSA`, `$SLHDSA` and `$CODESTORE`.

### 2. Keys

```sh
pqsafe keygen --scheme mldsa65 --out phone.json
pqsafe keygen --scheme slhdsa128s --out vault.json
```

An SLH-DSA public key is used as it is:

```sh
SLHDSA_KEY=$(pqsafe pubkey --key vault.json)
```

An ML-DSA-65 key goes on-chain expanded, as two pieces of contract code (about 5.6M gas in total). The verifier cannot check that the two pieces match a given key, so run the expansion yourself:

```sh
pqsafe expand --key phone.json > expanded.json
A=$(jq -r .a expanded.json)
T=$(jq -r .t expanded.json)
A_STORE=$(cast call $CODESTORE 'write(bytes)(address)' $A)
cast send $CODESTORE 'write(bytes)' $A --private-key $RELAYER
T_STORE=$(cast call $CODESTORE 'write(bytes)(address)' $T)
cast send $CODESTORE 'write(bytes)' $T --private-key $RELAYER
MLDSA_KEY=$(cast abi-encode 'f(address,address)' $A_STORE $T_STORE)
```

Each `cast call` asks what address the next `write` will create; run it immediately before its `cast send`.

### 3. One signer per key

```sh
forge create src/PQSafeSigner.sol:PQSafeSigner --broadcast --private-key $RELAYER --constructor-args $MLDSA $MLDSA_KEY
forge create src/PQSafeSigner.sol:PQSafeSigner --broadcast --private-key $RELAYER --constructor-args $SLHDSA $SLHDSA_KEY
```

Call the addresses `$P1` and `$P2`. **Check each signer accepts its key before it becomes an owner:**

```sh
PROBE=$(cast keccak "probe")
pqsafe sign --key phone.json --digest $PROBE > p1.sig
cast call $P1 'isValidSignature(bytes32,bytes)(bytes4)' $PROBE $(cat p1.sig)   # 0x1626ba7e
```

`0x1626ba7e` means valid. `0xffffffff` means the signer rejects the signature: do not add it.

### 4. Signing and sending a Safe transaction by hand

Every remaining step is a Safe transaction, sent like this. `$TO`, `$VALUE` and `$DATA` are what the Safe should call.

Get the hash all owners sign:

```sh
HASH=$(cast call $SAFE \
  'getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)' \
  $TO $VALUE $DATA 0 0 0 0 $ZERO $ZERO $(cast call $SAFE 'nonce()(uint256)'))
```

Each owner signs it. An ECDSA owner signs the hash directly, without a prefix:

```sh
SIG_E1=$(cast wallet sign --no-hash --private-key $K1 $HASH)
```

A post-quantum owner signs with its key:

```sh
pqsafe sign --key phone.json --digest $HASH > p1.sig
```

`pqsafe safe-signatures` packs them the way the Safe reads them, sorted by owner address. `--ecdsa` and `--contract` each take `<owner address>:<signature>`, where the signature is hex or `@file`:

```sh
SIGS=$(pqsafe safe-signatures --ecdsa $E1:$SIG_E1 --contract $P1:@p1.sig)
```

Anyone can send it:

```sh
cast send $SAFE \
  'execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)' \
  $TO $VALUE $DATA 0 0 0 0 $ZERO $ZERO $SIGS --private-key $RELAYER
```

Both signing commands sign a bare hash. Whoever signs should compute the hash themselves from the transaction they intend, not take it from someone else.

### 5. The ECDSA owners add the signers

These are ordinary owner changes signed only by the current ECDSA owners. They are sent to the Safe itself (`TO=$SAFE`, `VALUE=0`), by hand as in step 4 or as owner changes in any Safe interface the owners already use.

Add first, remove second, so the Safe never drops below its threshold:

```sh
cast calldata 'addOwnerWithThreshold(address,uint256)' $P1 2
cast calldata 'addOwnerWithThreshold(address,uint256)' $P2 2
cast calldata 'removeOwner(address,address,uint256)' $PREV $E3 2
cast calldata 'removeOwner(address,address,uint256)' $PREV $E2 2
```

The last argument is the threshold after the change. `removeOwner` also wants the owner listed just before the one being removed. Read the list with `cast call $SAFE 'getOwners()(address[])'`; `$PREV` is the entry before it, or `0x0000000000000000000000000000000000000001` if it is first. Read it again before each removal, because the list changes.

Afterwards check the rule holds:

```sh
cast call $SAFE 'getOwners()(address[])'
cast call $SAFE 'getThreshold()(uint256)'
```

### 6. Hybrid

Every transaction now needs a post-quantum signature. Send a few real ones as in step 4, signed by the remaining ECDSA owner and each post-quantum key in turn.

### 7. The post-quantum owners remove the last ECDSA owner

```sh
DATA=$(cast calldata 'removeOwner(address,address,uint256)' $PREV $E1 2)
```

Sign it with the post-quantum keys and send it as in step 4:

```sh
SIGS=$(pqsafe safe-signatures --contract $P1:@p1.sig --contract $P2:@p2.sig)
```

From here an ECDSA signature from a former owner is refused with the Safe's error `GS026`.

## What it costs

Whole transactions, measured by `tools/migrate-local.sh` on a local chain. The figures move by a few thousand gas with the signature bytes.

| Transaction | Gas |
| --- | --- |
| Hybrid: one ECDSA owner + one ML-DSA-65 owner | about 4.5M |
| Post-quantum 2-of-2: ML-DSA-65 + SLH-DSA | about 5.5M |

One-time costs, from [benchmarks.md](benchmarks.md): about 5.6M to store an ML-DSA-65 key and about 0.44M to deploy a signer.

## What this does not solve

- **Signing in the Safe web app.** It signs through a connected Ethereum wallet and cannot produce a post-quantum signature, so signing happens in `pqsafe`. Whether the Safe Transaction Service accepts and shows these confirmations has not been tested. ZKNOX's Safe setup ships its own signer app because its signatures exceed a 5,000-byte limit on confirmations in Safe{Wallet}; if that limit still applies, ML-DSA-65 signatures (3,309 bytes) fit and SLH-DSA ones (7,856 bytes) do not.
- **Paying gas.** Until Ethereum has post-quantum transactions, an ordinary ECDSA account sends each transaction. That key cannot move the Safe's funds.
- **Everything else the Safe trusts.** Enabled modules, a guard, the fallback handler and any contract that treats an ECDSA key as its admin are unchanged by this migration. Review them separately.
- **Older Safes.** `PQSafeSigner` implements the form Safe 1.3.0 and 1.4.1 call, but only a unit test covers it.
- **Real key storage.** The Secure Enclave backend, Touch ID keys included, has passed `tools/enclave-check.sh --biometry` on one Mac.

## How others handle the same gap

- **Require both.** Hybrid accounts check an ECDSA signature and a post-quantum one on every operation, as [ZKNOX's](https://github.com/ZKNoxHQ/pq-wallet) do. The hybrid stage above gets the same effect from the Safe's threshold.
- **Externally owned accounts.** Delegating an account to post-quantum code with EIP-7702 leaves its original ECDSA key in control. [EIP-8164](https://eips.ethereum.org/EIPS/eip-8164) (draft) would switch an account to an ML-DSA-44 key permanently and make the old key inert. A Safe does not need this: its owners are replaceable.
- **Other chains.** [Stellar](https://stellar.org/blog/foundation-news/introducing-the-quantum-preparedness-plan) plans the same add-then-remove sequence at a fixed address, and [Sui](https://www.sui.io/blog/making-sui-quantum-ready) lets an account change its authorization key without moving assets.
- **Accounts that never migrate.** [EIP-8425](https://eips.ethereum.org/EIPS/eip-8425) (draft) would freeze ECDSA authorization and let owners recover through a commitment registered beforehand or a proof that they know the original seed.
- **The protocol.** Ethereum's [roadmap](https://ethereum.org/en/roadmap/security/quantum-resistance/) relies on account abstraction (EIP-8141) for per-account migration and targets 2029.
