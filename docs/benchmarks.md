# Benchmarks

_Measured 2026-12-04. Reproduce with `contracts/bench.sh` and `pqsafe bench`._

## Gas, compiled with solc

Forge 1.7.1, solc 0.8.30, optimizer at 200 runs, default pipeline (`via_ir = false`), EVM version cancun. Output of `./bench.sh solc`:

| Benchmark | Execution gas | What it measures |
| --- | --- | --- |
| `mldsa65_verify` | 4,313,067 | One call to `MLDSA65Verifier.verify` |
| `module_execute_mldsa65` | 4,416,610 | `PQSafeModule.execute` through a real Safe 1.5.0, daily key |
| `slhdsa128s_verify` | 913,565 | One call to `SlhDsaSha2_128sVerifier.verify` |
| `module_rotate_key_slhdsa128s` | 995,610 | `PQSafeModule.rotateKey`, recovery key |
| `mldsa65_store_key` | 5,634,284 | Storing one expanded ML-DSA-65 key (two `CodeStore.write` calls) |
| `keccak_f1600_permutation` | 94,642 | One Keccak-f[1600] permutation in `Keccak1600` |

These are execution gas, measured inside the EVM. A whole transaction also pays the 21,000 base cost and calldata:

| Transaction | Calldata | Whole transaction, approx. |
| --- | --- | --- |
| `execute` (ML-DSA-65 signature, 3,309 bytes) | about 0.07M | 4.49M |
| `rotateKey` (SLH-DSA signature, 7,856 bytes) | about 0.14M | 1.14M |
| Store a key (27,712 bytes, two transactions) | about 0.49M | 6.12M |

All fit under the 16.7M per-transaction cap of EIP-7825.

## Gas, compiled with Solar

**Not measured yet.** [Solar](https://www.paradigm.xyz/writing/solar-100-faster-solidity) ships in Forge releases newer than the one used above. To measure it:

```sh
foundryup
cd contracts && ./bench.sh
```

The script prints the solc table and the Solar table one after the other. Paradigm reports an average of 5% less runtime gas than solc across its benchmark projects. The verifiers here are mostly inline assembly, so the effect may be smaller, and it is not yet known whether Solar builds them.

## CLI timings

`pqsafe bench`, release build with rustc 1.100.1, on an x86-64 Linux virtual machine. Times vary by machine; the Secure Enclave will differ.

| Operation | ML-DSA-65 | SLH-DSA-SHA2-128s |
| --- | --- | --- |
| Key generation | 0.22 ms | 20.9 ms |
| Sign | 0.74 ms | 150.8 ms |
| Verify (off-chain) | 0.04 ms | 0.15 ms |
| Expand public key for the chain | 0.08 ms | not needed |

| Size | ML-DSA-65 | SLH-DSA-SHA2-128s |
| --- | --- | --- |
| Public key | 1,952 bytes | 32 bytes |
| Signature | 3,309 bytes | 7,856 bytes |
| On-chain key | 27,712 bytes (expanded, stored as code) | 32 bytes |

## What that costs

Cost = whole-transaction gas x gas price x ETH price, with ETH at $1,580. Gas prices are snapshots from public trackers in the week of 2026-12-01 ([datawallet](https://www.datawallet.com/ethereum-gas-price), [chaingate](https://chaingate.dev/gas-tracker)); they move by more than an order of magnitude within a day on L1.

| Transaction | L1 quiet (0.1 gwei) | L1 typical (0.5 gwei) | L1 busy (4 gwei) | Arbitrum (0.02 gwei) | Base (0.006 gwei) |
| --- | --- | --- | --- | --- | --- |
| `execute`, daily key | $0.71 | $3.55 | $28 | $0.14 | $0.04 |
| `rotateKey`, recovery key | $0.18 | $0.90 | $7.20 | $0.04 | $0.01 |
| Store a key, once | $0.97 | $4.83 | $39 | $0.19 | $0.06 |

In ETH, a daily `execute` is about 0.00045, 0.0022 and 0.018 on L1 at those three gas prices, 0.00009 on Arbitrum and 0.00003 on Base.

The L2 columns cover L2 execution only. Rollups also charge for posting the transaction's bytes to L1, which is not included and has not been measured here.

## Where the ML-DSA gas goes

By estimate, not a profile:

| Part | Share |
| --- | --- |
| 12 number-theoretic transforms | about 40% |
| Keccak (9 to 10 permutations at about 95k each) | about 20% |
| Matrix-vector products, hint handling, unpacking, memory | the rest |

Because the cost is arithmetic written in assembly, a compiler change can only trim it. Larger reductions need changes to the code itself (lazy modular reduction, unrolled transform layers, a tighter permutation) or a precompile.
