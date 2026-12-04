# Post-quantum smart contract wallets: landscape

_Research snapshot as of 2026-12-04. Figures are taken from the linked sources and have not been independently benchmarked._

## Summary

- Several ERC-4337 smart accounts already use a post-quantum (PQ) signature as the default or only signer. Almost all are unaudited or pre-launch; none is production-grade yet.
- Ethereum's own default is converging on a hash-based scheme, **leanSPHINCS**, delivered through **EIP-8141 frame transactions**. No leanSPHINCS wallet is live.
- Hash-based schemes are cheap to verify on the EVM but have large signatures. Lattice schemes (ML-DSA, Falcon) have smaller signatures but cost roughly 1M to 5M gas to verify in Solidity until precompiles ship.
- `PQExecutor.sol` in `src-company/multisig` is the only repo found that combines threshold PQ signing, mixed schemes per wallet and a one-way ECDSA lockdown in a single multisig module. It is experimental and testnet-only.

## Why this is moving now

| Event | Detail |
| --- | --- |
| Google resource estimate (March 2026) | Breaking secp256k1 is estimated to need fewer than 500,000 physical qubits, about a 20-fold reduction on earlier estimates. |
| EIP-8141 scheduled (August 2026) | Frame transactions moved to Scheduled for Inclusion for the Hegotá fork, planned for 2027. The spec may still change. |
| Vitalik's post (2026-12-04) | Execution-layer migration is framed as mostly wallet work. The protocol needs EIP-8141, a way to permanently set code on existing accounts (SETCODEFROM), and a leanSPHINCS frame. A standardized, formally verified leanSPHINCS smart account is in development. |

leanSPHINCS as currently specified: Keccak-based, 2^30 signature budget, 32-byte public key, about 7,740-byte signatures.

## PQ-only accounts (no ECDSA fallback)

| Project | Scheme | Notes |
| --- | --- | --- |
| PQ1 (Freedom Factory) | SPHINCS+C10 (custom parameter set, not the NIST one) | Hardware wallet plus ERC-4337 v0.6 account. Contracts on Base mainnet verify a 4,008-byte signature for about 229k gas. Shipping slated for Q4 2026. Trail of Bits review in progress. |
| Quanta | WOTS+ with Merkle tree | ERC-4337 account, no owner EOA. Self-described unaudited research code. 1,024 signatures per key set. |
| QuantumVault (0xleventis) | WOTS+ (w=16), XMSS-style tree | ERC-4337 v0.7 account for Base. Default tree covers 1,024 transactions before rotating. |
| RivaLabs Ephemeral Keys | FORS+C, rotated every operation | 2,448-byte signature, about 35k verification gas. A SPHINCS- only account is also provided (8,400 bytes, about 268k gas). |
| SPHINCS- (research) | Limited-signature SPHINCS variants | Solidity verifier at about 150k gas, with a Lean 4 formal proof. The lineage leanSPHINCS builds on. |

## Hybrid accounts (ECDSA plus PQ)

| Project | Scheme | Notes |
| --- | --- | --- |
| ZKNOX / Kohaku | ECDSA + ML-DSA-44 (Falcon also supported) | The most mature lattice stack. Every operation needs both signatures. PQBeat rates Kohaku software and hardware wallets at Stage 1. |
| krzysu/pq-wallet | ECDSA, ETHFALCON, MLDSAETH | ZeroDev Kernel v3.3 with an ERC-7579 validator wrapping ZKNOX verifiers. Starts on ECDSA; `disableECDSA` later makes it PQ-only at the same address. Design preview, no audit. |
| multivmlabs/pq-smart-wallet | ML-DSA-65 | Kernel validator whose verification runs in an Arbitrum Stylus (Rust/WASM) contract. Proof of concept. |
| Project Eleven quantum-vault | secp256k1 only today | Audited by Cure53, but a reference implementation, not a production wallet. PQ validators are not yet included. |

## Trade-offs

- **Lattice schemes are expensive on L1.** Solidity verification costs about 1.2M gas for standard ML-DSA-44 and 4.8M for Falcon-512 (0.85M and 1.55M for EVM-friendly variants that swap SHAKE for Keccak). The precompiles that would fix this (EIP-8051, EIP-8052) are unscheduled drafts.
- **Hash-based schemes verify cheaply but are large.** Signatures run from about 2.4 KB to 8 KB.
- **Mempool limit.** EIP-8141 caps unpaid validation at 100k gas, while SPHINCS+ variants need 94k to 276k.
- **EIP-7702 is not a fix.** A delegated EOA's original ECDSA key keeps full control.
- **Migration still needs ECDSA once.** Moving funds from an EOA to a new PQ account requires an ECDSA-signed transaction.
- **Stateful schemes need care.** WOTS and XMSS keys must never sign twice on the same index, across all chains and devices.
- **Marketing claims.** For token-presale "quantum wallets" such as BMIC, only marketing pages were found, with no code or audits.

## Outside the EVM

| Chain | Status |
| --- | --- |
| Algorand | Native Falcon-1024 accounts arrived in v5.0.0. |
| Solana | Opt-in Winternitz Vault for individual accounts. |
| Sui | Announced opt-in ML-DSA-65 for everyday accounts and SLH-DSA for vaults. |
| Aptos | Optional SLH-DSA account type (AIP-137) awaiting governance approval. |

## Deep dive: PQExecutor (src-company/multisig)

Source read at commit `f056556` (2026-12-03): [`src/mods/PQExecutor.sol`](https://github.com/src-company/multisig/blob/main/src/mods/PQExecutor.sol), 765 lines.

**What it is.** An executor module for a minimal k-of-n EIP-712 multisig (a fork of `z0r0z/multisig`). It is a singleton: one deployment serves every wallet, keyed by `msg.sender`. It is not an ERC-4337 account.

**Pluggable schemes.** Each key names a verifier contract behind a small `IPQVerifier` interface (`verify(publicKey, digest, signature) -> (ok, oneTime)`), so one wallet can mix schemes. Three verifiers ship, all hash-based:

| Verifier | Type | Hash | Signature size |
| --- | --- | --- | --- |
| `SlhDsaSha2_128sVerifier` | Stateless, unmodified FIPS 205 | SHA-256 precompile | 7,856 bytes |
| `WotsXmssVerifier` | Stateful (WOTS w=16, 67 chains) | keccak256 | 2,272 + 32 x height bytes |
| `TargetSumXmssVerifier` | Stateful, target-sum encoding from the EF hash-based multi-signature paper | keccak256 | 2,176 + 32 x height bytes |

**Authorization model.**

- k-of-n post-quantum signatures, up to 32 keys and 12 signatures per bundle.
- Optional hybrid mode: an ECDSA threshold over the same digest, so an attacker must break both.
- `lockWallet` (threshold-signed) or `lockSelf` makes the module the wallet's sole owner. Until then the ECDSA owners keep full authority, so the quantum guarantee holds only after lockdown.

**Safety plumbing.**

- Applies the wallet's own timelock, since executors bypass it.
- Burns the one-time index of each stateful signature, per key.
- Pins each verifier's code hash and refuses EIP-7702 delegated verifiers.
- Bumps an epoch on key rotation, which invalidates outstanding signatures and queued entries.
- The wallet's own queue is the sharp edge: entries queued by ECDSA owners before lockdown still run unless cancelled during the lock.

**Cost.** Code comments put one SLH-DSA-SHA2-128s signature at about 1.1M gas including calldata. This is the price of using the standard parameter set instead of an EVM-tuned variant.

**Status.** Marked experimental and "testnet only until audited". Deployed to Sepolia on 2026-11-30 (executor `0x00000000b6283E903Fb49E8734609676d494c2cE`, per `dapp/pqexecutor.js`). Reviews of the PQ code so far are AI pipelines (LeftClaw, internal Claude agents), not a human audit firm. No leanSPHINCS verifier yet; the interface looks like it could take one, but that is untested inference.

## Comparable repositories

### Multisig-level

| Repo | What it provides |
| --- | --- |
| [ZKNoxHQ/pq-wallet](https://github.com/ZKNoxHQ/pq-wallet) | Closest match. Hybrid (ECDSA + ML-DSA) vault clones act as owners of a Safe 1.5.0 beside normal EOAs. Unaudited. Each PQ owner signature is 41.8 kB, above Safe{Wallet}'s 5,000-byte confirmation limit, so a custom signer app is included. |

### Pluggable validator modules (ERC-7579)

| Repo | What it provides |
| --- | --- |
| [RivaLabs-Core/Ephemeral-Keys-Protocol](https://github.com/RivaLabs-Core/Ephemeral-Keys-Protocol) | Spec for rotating FORS+C keys, as a standalone ERC-4337 account or an ERC-7579 validator. |
| [RivaLabs-Core/Post-Quantum-AA-Infra](https://github.com/RivaLabs-Core/Post-Quantum-AA-Infra) | Implementation: FORS+C primary account and a SPHINCS- only account. |
| [krzysu/pq-wallet](https://github.com/krzysu/pq-wallet) | Kernel v3.3 validator wrapping ZKNOX Falcon and ML-DSA verifiers through adapters. |
| [multivmlabs/pq-smart-wallet](https://github.com/multivmlabs/pq-smart-wallet) | Kernel validator with ML-DSA-65 verification in Arbitrum Stylus. |

### Whole accounts

| Repo | What it provides |
| --- | --- |
| [EthereumPhone/PQ1](https://github.com/EthereumPhone/PQ1) | Freedom Factory's stateless Yul SPHINCS+C10 verifier, wallet contracts and a Lean 4 specification. |
| [nconsigny/SPHINCS-](https://github.com/nconsigny/SPHINCS-) | Upstream SPHINCS- Solidity verifiers, signers and account integrations, including leanSphincs variants. |
| [dilukangelosl/quanta](https://github.com/dilukangelosl/quanta) | Single-owner hash-based ERC-4337 account. |
| [0xleventis/Post-quantum-Cryptography](https://github.com/0xleventis/Post-quantum-Cryptography) | QuantumVault WOTS+ account for Base. |
| [qvltmy/quantum-vault](https://github.com/qvltmy/quantum-vault) | WOTS+ one-time-signature vault owned by an ERC-4337 account. |

### Verifier libraries only

| Repo | What it provides |
| --- | --- |
| [ZKNoxHQ/ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) | Falcon verifiers (NIST-compliant, Keccak variant, recovery variant). |
| [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM) | ML-DSA verifiers (NIST-compliant and EVM-tuned). Experimental, unaudited. |
| [ruslan-ilesik/poqeth](https://github.com/ruslan-ilesik/poqeth) | Research verifiers for WOTS+, XMSS, SPHINCS+ and MAYO. |

### How they differ

- **PQExecutor** puts threshold PQ signing, mixed schemes and ECDSA lockdown in one module.
- **ZKNOX's Safe setup** gets PQ multisig by making each owner a separate hybrid account.
- **ERC-7579 validators** are single-signer by default.

## Open gap

A scheme-agile validator with a hash-based default, designed to line up with the leanSPHINCS account standard and EIP-8141, does not appear to exist yet as an audited, reusable module.

## Sources

Protocol and threat model
- [Google: Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities (ePrint 2026/625)](https://eprint.iacr.org/2026/625)
- [Google Research blog, 2026-03-31](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/)
- [ethereum.org: Post-quantum cryptography on Ethereum](https://ethereum.org/roadmap/security/quantum-resistance/)
- [EIP-8141: Frame Transaction](https://eips.ethereum.org/EIPS/eip-8141)
- [EIP-8141 moved to Scheduled for Hegotá (nixo.eth)](https://x.com/nixorokish/status/2093021853036228665)
- [Vitalik's post, 2026-12-04](https://twitter.com/VitalikButerin/status/2128671226604495203), summarized by [ChainCatcher](https://www.chaincatcher.com/en/article/2310171) and [TokenPost](https://www.tokenpost.com/news/technology/68018)
- [EIP-8141 validation budget benchmark (ethresear.ch)](https://ethresear.ch/t/how-large-can-eip-8141s-validation-budget-be-a-mempool-dos-benchmark/26224)
- [QuanChain: Ethereum post-quantum roadmap 2026](https://www.quanchain.ai/guides/ethereum-post-quantum-roadmap-2026)

Schemes and gas costs
- [SPHINCS minus (ethresear.ch)](https://ethresear.ch/t/sphincs-minus-efficient-stateless-post-quantum-signature-verification-on-the-evm/25165)
- [Ephemeral key pairs and account abstraction (ethresear.ch)](https://ethresear.ch/t/achieving-quantum-safety-through-ephemeral-key-pairs-and-account-abstraction/24273)
- [Post-Quantum Authentication of IoT Data on Ethereum (arXiv 2611.08108)](https://arxiv.org/pdf/2611.08108)

Projects
- [PQ1: 25 quantum-wallet myths](https://freedomfactory.io/learn/25-quantum-wallet-myths-answered) and [whitepaper](https://freedomfactory.io/whitepaper)
- [PQBeat readiness tracker](https://pqbeat.xyz/)
- [krzysu: Designing a quantum-secure Ethereum wallet](https://krzysu.pckt.blog/designing-a-quantum-secure-ethereum-wallet-dc3v23r)
- [Project Eleven: quantum-vault](https://www.projecteleven.com/blog/quantum-vault---an-audited-reference-implementation-for-account-abstraction)
- [src-company/multisig](https://github.com/src-company/multisig)

Other chains
- [DropsTab: Which chains are quantum resistant (2026)](https://news.dropstab.com/research/quantum-resistant-crypto)
- [Genfinity: where chains stand on post-quantum security, 2026-12-03](https://genfinity.io/2026/12/03/ai-quantum-threat-which-blockchains-are-post-quantum-ready/)
- [Quantum Disruption SoK (arXiv 2512.13333)](https://arxiv.org/html/2512.13333v2)
