# Benchmarks

_Gas measured 2026-12-05, CLI timings 2026-12-04. Reproduce with `contracts/bench.sh` and `pqsafe bench`._

## Gas, compiled with solc

Forge 1.10.2-nightly, solc 0.8.30, optimizer at 200 runs, default pipeline (`via_ir = false`), EVM version cancun, `isolate = false`. Output of `./bench.sh solc`:

| Benchmark | Execution gas | What it measures |
| --- | --- | --- |
| `mldsa65_verify` | 4,313,067 | One call to `MLDSA65Verifier.verify` |
| `slhdsa128s_verify` | 913,565 | One call to `SlhDsaSha2_128sVerifier.verify` |
| `signer_is_valid_signature_mldsa65` | 4,325,418 | One call to `PQSafeSigner.isValidSignature`, ML-DSA-65 key |
| `safe_exec_mldsa65_owner` | 4,387,051 | Safe 1.5.0 `execTransaction` with one `PQSafeSigner` owner, ML-DSA-65 |
| `safe_exec_slhdsa128s_owner` | 966,194 | The same with an SLH-DSA owner |
| `safe_exec_2of2_owners` | 5,316,443 | The same with one owner of each scheme (2-of-2) |
| `signer_deploy` | 440,956 | Deploying one `PQSafeSigner` with a 32-byte key |
| `module_execute_mldsa65` | 4,421,118 | `PQSafeModule.execute` through a real Safe 1.5.0, one ML-DSA-65 signature (1-of-2) |
| `module_execute_slhdsa128s` | 1,039,269 | The same with one SLH-DSA signature (1-of-2) |
| `module_execute_2of2` | 5,256,237 | The same with one signature of each scheme (2-of-2) |
| `module_execute_3of3_mldsa65` | 13,010,333 | The same with three ML-DSA-65 signatures (3-of-3) |
| `mldsa65_store_key` | 5,634,284 | Storing one expanded ML-DSA-65 key (two `CodeStore.write` calls) |
| `keccak_f1600_permutation` | 94,642 | One Keccak-f[1600] permutation in `Keccak1600` |

These are execution gas, measured inside the EVM. A whole transaction also pays the 21,000 base cost and calldata:

| Transaction | Calldata | Whole transaction, approx. |
| --- | --- | --- |
| `execute`, one ML-DSA-65 signature (3,309 bytes) | about 0.06M | 4.50M |
| `execute`, one SLH-DSA signature (7,856 bytes) | about 0.13M | 1.19M |
| `execute`, one signature of each scheme | about 0.18M | 5.46M |
| `execute`, three ML-DSA-65 signatures | about 0.16M | 13.2M |
| Store a key (27,712 bytes, two transactions) | about 0.49M | 6.12M |

All fit under the 16.7M per-transaction cap of EIP-7825. Three ML-DSA-65 signatures are the most one `execute` can carry: a fourth would need about 17.5M by estimate. A threshold that needs more than that cannot be met with this verifier.

Measured as whole transactions on a local chain by `tools/migrate-local.sh`, a Safe `execTransaction` signed by one ECDSA owner and one ML-DSA-65 owner used about 4.5M, and one signed by an ML-DSA-65 owner and an SLH-DSA owner about 5.5M.

## Gas, compiled with Solar

Solar 0.3.1 with the same settings, from `./bench.sh solar`. It builds every contract, the vendored verifier and Safe 1.5.0 included, and all 50 tests pass.

| Benchmark | solc 0.8.30 | Solar 0.3.1 | Change |
| --- | --- | --- | --- |
| `mldsa65_verify` | 4,313,067 | 3,507,225 | -18.7% |
| `slhdsa128s_verify` | 913,565 | 875,210 | -4.2% |
| `signer_is_valid_signature_mldsa65` | 4,325,418 | 3,518,395 | -18.7% |
| `safe_exec_mldsa65_owner` | 4,387,051 | 3,576,337 | -18.5% |
| `safe_exec_slhdsa128s_owner` | 966,194 | 951,902 | -1.5% |
| `safe_exec_2of2_owners` | 5,316,443 | 4,482,678 | -15.7% |
| `signer_deploy` | 440,956 | 339,206 | -23.1% |
| `module_execute_mldsa65` | 4,421,118 | 3,613,028 | -18.3% |
| `module_execute_slhdsa128s` | 1,039,269 | 1,028,816 | -1.0% |
| `module_execute_2of2` | 5,256,237 | 4,500,063 | -14.4% |
| `module_execute_3of3_mldsa65` | 13,010,333 | 10,589,843 | -18.6% |
| `mldsa65_store_key` | 5,634,284 | 5,632,473 | -0.0% |
| `keccak_f1600_permutation` | 94,642 | 81,499 | -13.9% |

ML-DSA-65 verification is about 19% cheaper and SLH-DSA about 4%. The Safe and module rows also compile Safe 1.5.0 itself with Solar; a deployed Safe runs its solc bytecode, so on-chain only the verifier and signer savings apply. Solar's maintainers do not yet recommend it for production.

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
| `execute`, one ML-DSA-65 signature | $0.71 | $3.55 | $28 | $0.14 | $0.04 |
| `execute`, one SLH-DSA signature | $0.19 | $0.94 | $7.50 | $0.04 | $0.01 |
| `execute`, one of each (2-of-2) | $0.86 | $4.31 | $35 | $0.17 | $0.05 |
| `execute`, three ML-DSA-65 signatures | $2.08 | $10 | $83 | $0.42 | $0.13 |
| Store a key, once | $0.97 | $4.83 | $39 | $0.19 | $0.06 |

In ETH, an `execute` with one ML-DSA-65 signature is about 0.00045, 0.0022 and 0.018 on L1 at those three gas prices, 0.00009 on Arbitrum and 0.00003 on Base.

The L2 columns cover L2 execution only. Rollups also charge for posting the transaction's bytes to L1, which is not included and has not been measured here.

## Where the ML-DSA gas goes

By estimate, not a profile:

| Part | Share |
| --- | --- |
| 12 number-theoretic transforms | about 40% |
| Keccak (9 to 10 permutations at about 95k each) | about 20% |
| Matrix-vector products, hint handling, unpacking, memory | the rest |

Because the cost is arithmetic written in assembly, a compiler change can only trim it (Solar takes off about a fifth). Larger reductions need changes to the code itself (lazy modular reduction, unrolled transform layers, a tighter permutation) or a precompile.
