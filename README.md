<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="doc/soqucoin-wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="doc/soqucoin-wordmark-light.svg">
    <img src="doc/soqucoin-label-logo.png" alt="Soqucoin" width="380"/>
  </picture>
</p>

<h1 align="center">Soqucoin™ Core</h1>

<p align="center">
  <strong>A post-quantum Layer 1 with native ML-DSA-44 signatures, merge-mined on Scrypt. Mainnet live since 13 October 2026.</strong>
</p>

<p align="center">
  <a href="https://github.com/soqucoin/soqucoin/actions/workflows/ci.yml"><img src="https://github.com/soqucoin/soqucoin/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/soqucoin/soqucoin/releases/latest"><img src="https://img.shields.io/github/v/release/soqucoin/soqucoin?include_prereleases&label=release" alt="Release"></a>
  <a href="https://github.com/soqucoin/soqucoin/blob/main/COPYING"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License"></a>
  <a href="https://soqu.org"><img src="https://img.shields.io/badge/website-soqu.org-D47E4A" alt="Website"></a>
</p>

<p align="center">
  <a href="#about">About</a> •
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#contributing">Contributing</a> •
  <a href="#license">License</a>
</p>

---

## About

Soqucoin is a Scrypt-based proof-of-work cryptocurrency that removes ECDSA from the transaction authorization path and uses **NIST-standardized ML-DSA-44 (Dilithium)** signatures. It uses **PAT** (Practical Attestation Technique) for batch signature attestation. **SoquObscura**, the post-quantum confidential transaction system built on the LNP22/LaZer proof system with LaBRADOR block-level aggregation, is designed and partly in-tree but is **not activated on any network**. See the status note in the Architecture section before citing any of its figures.

> **Why does this matter?** Quantum computers will eventually break ECDSA. Soqucoin makes all user transaction signatures quantum-resistant without requiring a soft-fork migration from an ECDSA-based design.

### Current Status

| Milestone | Status | Date |
|-----------|--------|------|
| Consensus code merged | ✅ Complete | Nov 20, 2025 |
| ASIC validation (L7) | ✅ Complete | Nov 24, 2025 |
| Testnet3 launch | ✅ Complete | Dec 2025 |
| Stability testing (1200+ blocks) | ✅ Complete | Jan 2, 2026 |
| [Halborn security audit](https://www.halborn.com/case-studies/post/case-study-halborn-secures-soqucoin-the-first-native-post-quantum-scrypt-pow-blockchain) (30 findings) | ✅ Complete | Feb–Mar 2026 |
| Lattice-BP++ consensus wired (superseded by SoquObscura; not activated) | ✅ Complete | Apr 2026 |
| SoquObscura CT (LNP22/LaBRADOR) | ◻ Research | Not scheduled on any network |
| Release v2.5.0 (stagenet) | ✅ Complete | Sep 2026 |
| pSOQ to SOQ migration window | ✅ Closed | Sep 29 – Oct 5, 2026 |
| Mainnet block 1 | ✅ Complete | Oct 13, 2026, 15:38 UTC |
| Network opened to outside nodes | ✅ Complete | Oct 14, 2026 |
| Release v2.5.3 (stricter validation of peer messages) | ✅ Complete | Oct 20, 2026 |
| Release v2.6.0 (the chain id rule scheduled from block 67,000) | ✅ Complete | Oct 2026 |

---

## Features

### Post-Quantum Cryptography

| Component | Implementation | Security Level |
|-----------|---------------|----------------|
| **Signatures** | ML-DSA-44 (Dilithium) | NIST Level 2 (128-bit quantum) |
| **Address Hashing** | SHA-256 | 128-bit collision |
| **Batch Verification** | PAT (Merkle-aggregated) | Constant-size proofs |
| **Proof-of-Work** | Scrypt (N=1024, r=1, p=1) | Grover: quadratic speedup only |

### Confidential Transactions: SoquObscura (SOQ-P010)

> **STATUS: NOT ACTIVE ON ANY NETWORK.** `DEPLOYMENT_SOQUOBSCURA` is
> `NOT_SCHEDULED` on mainnet, testnet, regtest and stagenet, and its BIP9 entry
> is configured to never activate. The table below describes the **design**, not
> behaviour you can observe on a running node. The reference sizes and timings
> are measured against the research implementation, not against consensus code.
> Confidential outputs do not currently hide amounts.

| Component | Implementation | Security Level |
|-----------|---------------|----------------|
| **Commitments** | ABDLOP (R = Z_{12289}[X]/(X^64+1)) | NIST Category 2 (quantum-safe) |
| **Range Proofs** | LNP22 exact-binary extraction | NIST Category 2 (quantum-safe) |
| **Balance Proofs** | Corrector-chain with shift-shadow boundary pin | NIST Category 2 (quantum-safe) |
| **Verifiable Encryption** | Dual-target Module-LPR (issuer + recipient) | NIST Category 2 (quantum-safe) |
| **Block Aggregation** | LaBRADOR pack proofs (single q = 2^38 − 107) | Constant-size per block |
| **Ref Tx Size** | ~146 KB (2 range + 1 balance + 4 VE) | — |
| **Ref Verify Time** | 316 ms (single-thread, Xeon 8358, AVX-512) | — |

> **Note:** SoquObscura supersedes the earlier Lattice-BP++ system (SOQ-P002). It uses ABDLOP commitments with LNP22/LaZer proofs and LaBRADOR block-level aggregation. The exactness architecture confines approximate proof slack (ψ) to non-consensus-critical margins via compile-time static asserts. Patent pending (SOQ-P010).

### Performance Benchmarks

```
┌─────────────────────────────────┬────────────────┬─────────────┐
│ Operation                       │ Time           │ Size        │
├─────────────────────────────────┼────────────────┼─────────────┤
│ Dilithium Sign (M4)             │ 0.177 ms       │ 2,420 bytes │
│ Dilithium Verify (M4)           │ 0.041 ms       │ —           │
│ PAT root over 1000 sigs (M4)    │ 0.67 ms        │ 100 bytes   │
│ SoquObscura Range Prove (Xeon)  │ 61.8 ms        │ 17,991 B    │
│ SoquObscura Range Verify (Xeon) │ 26.8 ms        │ —           │
│ SoquObscura Balance Verify      │ 34.9 ms        │ 20,233 B    │
│ SoquObscura VE Verify           │ 56.9 ms        │ 22,426 B    │
│ Full Ref Tx Verify (Xeon 8358)  │ 316 ms         │ ~146 KB     │
└─────────────────────────────────┴────────────────┴─────────────┘
```

### ASIC Compatibility

Validated on **Antminer L7** (9.5 GH/s):
- Standard Stratum V1 protocol
- Zero firmware modifications
- Zero rejected shares across the validation run
- 640+ blocks continuous operation, zero crashes

### PAT (Practical Attestation Technique)

**Status**: ✅ Fully Implemented (v1.0) — November 2025

Soqucoin implements PAT to commit a batch of Dilithium signatures to a Merkle root. This gives a constant-size on-chain commitment for batch validation; the signatures themselves remain in witness data.

#### Implementation Details

| Component | Status | File |
|-----------|--------|------|
| Proof Generation | ✅ Complete | `CreateLogarithmicProof()` in `src/crypto/pat/logarithmic.cpp` |
| Proof Verification | ✅ Complete | `VerifyLogarithmicProof()` (proof, sibling path, tuples) |
| Simple Mode Verification | ✅ Production | `VerifyLogarithmicProof()` (proof, agg_pk, msg_root) |
| Full Mode Verification | ✅ Infrastructure Ready | Full witness validation |
| Consensus Opcode | ✅ Active | `OP_CHECKPATAGG` (0xfd) |
| Unit Tests | ✅ 26/26 Passing | `src/test/pat_tests.cpp` |
| Integration Tests | ✅ Complete | `src/test/pat_script_tests.cpp` |

#### Verification Guarantees

- ✅ **Merkle Root Binding**: Prevents proof forgery and signature omission
- ✅ **Hash Aggregation (SHA3-256)**: Prevents rogue-key substitution attacks  
- ✅ **Message Commitment**: Prevents message tampering or reordering
- ✅ **Non-Malleability**: Canonical ordering ensures unique proofs

#### Performance Metrics

| Metric | Value | Notes |
|--------|-------|-------|
| Proof Size | 100 bytes | Constant, regardless of batch size |
| Verification (Simple) | < 4 µs | O(1) constant time |
| Verification (Full) | ~800 µs @ n=1024 | O(log n) tree traversal |
| Commitment ratio | ~25,600× @ n=1024 | 100-byte commitment vs the raw signature bytes it commits; signatures remain in witness |
| Activation | Block 0 | Active since genesis |

#### Consensus Mode

```
Stack: <sigs...> <pks...> <msgs...> <count> 
       <proof> <agg_pk> <msg_root> OP_CHECKPATAGG
Use Case: Transaction validation, block verification
Trust Model: Full cryptographic verification with witness data
```

#### Documentation

- **Wire Format**: [doc/specifications/pat-specification.md](doc/specifications/pat-specification.md)
- **API Reference**: [src/crypto/pat/logarithmic.h](src/crypto/pat/logarithmic.h)
- **Test Vectors**: [src/test/pat_tests.cpp](src/test/pat_tests.cpp)

---

## Quick Start

### Prerequisites

- C++14 compiler (C++17 builds via `--enable-c++17`)
- Boost 1.60.0+
- OpenSSL 1.1+
- libevent 2.1+

### Build from Source

```bash
git clone https://github.com/soqucoin/soqucoin.git
cd soqucoin
./autogen.sh
./configure
make -j$(nproc)
make install  # optional
```

### Run a Node

Release archives for Linux, macOS and Windows are on the [releases page](https://github.com/soqucoin/soqucoin/releases/latest). [doc/node-operators.md](doc/node-operators.md) walks through downloading and checking one, starting it, and confirming you are on the real chain.

```bash
# Mainnet (live since 13 October 2026)
./src/soqucoind -daemon -server -rpcuser=soqucoin -rpcpassword=YOUR_PASSWORD

# Stagenet (the test network; see "Practicing on stagenet" in doc/node-operators.md)
./src/soqucoind -stagenet -daemon -server -rpcuser=soqucoin -rpcpassword=YOUR_PASSWORD

# Regtest (local development)
./src/soqucoind -regtest -daemon
```

### ⛏️ Mining

SOQ is mined at SOQUPOOL ([soqupool.com](https://soqupool.com)) and at other pools that merge-mine it. A pool operator adding SOQ starts at [doc/pool-integration.md](doc/pool-integration.md).

### Network Ports

| Network | P2P | RPC |
|---------|-----|-----|
| Mainnet | 33388 | 33389 |
| Testnet | 44556 | 44555 |
| Stagenet | 28333 | 28332 |
| Regtest | 18444 | 18332 |


---

## Documentation

| Document | Description |
|----------|-------------|
| [INSTALL.md](INSTALL.md) | Build instructions for all platforms |
| [doc/stagenet-mining-guide.md](doc/stagenet-mining-guide.md) | Stagenet mining & node setup |
| [doc/node-operators.md](doc/node-operators.md) | Running your own node, step by step: download and check the release, start it, what the first day looks like, and how to confirm you're on the real chain |
| [contrib/solo-miner/README.md](contrib/solo-miner/README.md) | Solo mining stratum proxy for stagenet and development, built from source |
| [doc/specifications/pat-specification.md](doc/specifications/pat-specification.md) | PAT wire format specification |
| [Whitepaper](https://soqu.org/whitepaper/soqucoin_whitepaper.pdf) | Technical specification |
| [Block explorer](https://explorer.soqu.org) | Mainnet blocks, transactions and addresses |

---

## Architecture

### Consensus Opcodes

| Opcode | Hex | Witness | Purpose |
|--------|-----|---------|----------|
| `OP_CHECKPATAGG` | 0xfd | v2 | PAT Merkle commitment verification |
| `OP_SOQUOBSCURA_RANGEPROOF` | 0xfa | v4 | SoquObscura range proof verification (deployment `NOT_SCHEDULED`) |

### Prover Implementation Status

| Component | Location | Status |
|-----------|----------|--------|
| **PAT Prover** | `src/crypto/pat/logarithmic.cpp` | ✅ In-tree |
| **PAT Verifier** | `src/crypto/pat/logarithmic.cpp` | ✅ In-tree |
| **SoquObscura disclosure + issuer registry** | `src/consensus/soquobscura/` | ◻ Scaffolding — headers only, deliberately not in the build |
| **SoquObscura Verifier** | _(planned; no path yet)_ | ◻ Not started — see note |
| **SoquObscura Prover** | _(planned; no path yet)_ | ◻ Not started |
| **LaBRADOR Aggregator** | _(planned; no path yet)_ | ◻ Not started |
| **PQ Wallet Library** | `src/wallet/pqwallet/` | ✅ In-tree |

Note: Lattice-BP++ (SOQ-P002) is superseded by SoquObscura (SOQ-P010). LatticeFold+ batch verification (`OP_CHECKFOLDPROOF`, witness v3) is deprecated. The opcode remains in the tree behind a deployment that does not activate on any network. It was reviewed in the April 2026 external extension audit. Its successor for confidential assets and succinct proofs is SoquObscura, a lattice-based confidential-asset system in research, whose deployment is not scheduled on any network and which is subject to the second external audit phase before any activation.

> ⛔ **Status note, so this table is not read as a claim of what exists.** Rows marked
> ◻ have **no code in this tree**. Earlier revisions of this table cited concrete paths
> (`src/crypto/soquobscura/`, `src/crypto/labrador/`) that have never existed; they are
> now marked as planned. Confidential outputs are **not active on any network** —
> `DEPLOYMENT_SOQUOBSCURA` is `NOT_SCHEDULED` on mainnet, testnet, regtest and stagenet
> — because the currently-shipped range verifier accepts an all-zero witness. See
> `src/test/soquobscura_degenerate_witness_tests.cpp`, whose three failing tests are
> committed red on purpose as the regression gate (zero witness, wire-reachable zero
> witness, and scaled witness; the scaled case staying red confirms the break is
> homogeneity-wide, so no "reject all zeros" patch can legitimately turn this battery
> green). Attribution for the LNP22/LaZer and
> LaBRADOR upstreams this work builds on is in [`ATTRIBUTION.md`](ATTRIBUTION.md).

### Branch Structure

| Branch | Purpose |
|--------|---------|
| `main` | Active development (default, protected) |
| `v2.x` tags | Releases (latest v2.6.1); the `release/v1.x` branches are historical |
| `feature/*` | Feature branches (PR into main) |

---

## Contributing

### Policy

Soqucoin Core has run mainnet since 13 October 2026. The consensus stack completed an external security audit before launch. The audit reports are published by Halborn: [blockchain node audit](https://www.halborn.com/audits/soqucoin/soqucoin-blockchain-node-a4f1f7), [architecture assessment](https://www.halborn.com/audits/soqucoin/blockchain-architecture-assessment---added-days-907771), and a [case study](https://www.halborn.com/case-studies/post/case-study-halborn-secures-soqucoin-the-first-native-post-quantum-scrypt-pow-blockchain).

**How to contribute:**

1. **Report bugs**: open a [GitHub Issue](https://github.com/soqucoin/soqucoin/issues). Security bugs go through [SECURITY.md](.github/SECURITY.md), never a public issue.
2. **Discuss features**: join [GitHub Discussions](https://github.com/soqucoin/soqucoin/discussions)
3. **Share test data**: regtest blocks, fuzz corpora, ASIC screenshots
4. **Open a pull request** against `main`, following [CONTRIBUTING.md](CONTRIBUTING.md)

### Code Style

This project follows [Bitcoin Core contribution guidelines](CONTRIBUTING.md):
- C++14 required; C++17 optional via `--enable-c++17`
- 4-space indentation
- No trailing whitespace
- GPG-signed commits where possible

---

## Tokenomics

| Parameter | Value |
|-----------|-------|
| **Ticker** | SOQ |
| **Algorithm** | Scrypt, merge-mined (AuxPoW from block 0) |
| **Block Time** | 1 minute |
| **Initial Block Reward** | 100,000 SOQ |
| **Halving Interval** | 250,000 blocks (~174 days) |
| **Terminal Emission** | 2,500 SOQ perpetual (after block 1,000,000) |
| **Supply Model** | Inflationary with declining rate |

Block 1 of mainnet (13 October 2026) carries the 70 outputs of the one-time pSOQ to SOQ migration, 328,627,412.935409 SOQ in total, from the window that ran from 29 September to 5 October 2026. The window closed and does not repeat; pSOQ is not a wrapped or redeemable form of SOQ. The final allocation list and its hash are published at [soqucoin.org/migration](https://soqucoin.org/migration).

---

## Security

For security vulnerabilities, please see [SECURITY.md](.github/SECURITY.md).

**Do not** open public issues for security-related bugs.

---

## License

Soqucoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for details.

---

<p align="center">
  <sub>Built with 🔐 by the Soqucoin Core developers</sub>
</p>
