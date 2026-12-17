# Soqucoin Exchange Integration Guide

> **Version**: 1.1 | **Updated**: November 22, 2026
> **Audience**: Exchange operators, custodians, and trading platform developers
> **Support**: dev@soqu.org

---

## Overview

This guide covers building, configuring and operating a Soqucoin (SOQ) node for an exchange integration.

Soqucoin is **based on Dogecoin Core**. It uses Dogecoin's well-tested foundation while replacing the cryptographic engine with post-quantum primitives and adding high-performance feature engineering upgrades. Soqucoin begins with its own Genesis Block (Block 0) with **no shared transaction history** and **no airdrop to Dogecoin holders**. It is an entirely new and independent blockchain featuring Dilithium (ML-DSA-44) signatures and AuxPoW merged mining compatibility with Litecoin/Dogecoin.

### Integration Path

Exchanges integrate through the [Soqucoin SDK](https://github.com/soqucoin-labs/soqucoin-sdk). Deposit keys, address derivation and withdrawal signing run in your own infrastructure, and the node runs with its wallet disabled as a chain reader and broadcaster. The SDK's [Exchange Integration guide](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md) covers deposits, withdrawals and key custody; the sections below link to its steps.

### Key Properties

| Property | Value |
|----------|-------|
| **Consensus** | Proof-of-Work (Scrypt) |
| **Block Time** | 60 seconds |
| **Signature** | Dilithium ML-DSA-44 (NIST FIPS 204) |
| **Address Format** | Bech32m, witness version 1 (`sq1p...` on mainnet and testnet, `ssq1p...` on stagenet) |
| **Merged Mining** | Yes (Litecoin/Dogecoin compatible) |
| **Chain ID** | 0x5351 (21329) |
| **Ticker** | SOQ |
| **Decimals** | 8 |

---

## 1. Prerequisites

### 1.1 Hardware Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| **CPU** | 4 cores | 8+ cores |
| **RAM** | 8 GB | 16+ GB |
| **Storage** | 100 GB SSD | 500 GB NVMe |
| **Network** | 50 Mbps | 100+ Mbps |

### 1.2 Operating System

- Ubuntu 22.04 LTS (recommended)
- Ubuntu 24.04 LTS (verified)
- Debian 11/12
- RHEL 8/9

> **Note**: macOS and Windows are supported for development but not recommended for production exchange deployments.

### 1.3 Build Dependencies

```bash
# Ubuntu/Debian
sudo apt-get update && sudo apt-get install -y \
  build-essential libtool autotools-dev automake \
  pkg-config bsdmainutils python3 libssl-dev \
  libevent-dev libboost-all-dev libzmq3-dev \
  libdb5.3-dev libdb5.3++-dev
```

---

## 2. Node Setup

### 2.1 Building from Source

```bash
# Clone repository
git clone https://github.com/soqucoin/soqucoin.git
cd soqucoin
git checkout soqucoin-genesis  # Mainnet branch

# Build
./autogen.sh
./configure --without-gui --with-incompatible-bdb
make -j$(nproc)
sudo make install
```

### 2.2 Configuration File

Create `~/.soqucoin/soqucoin.conf`:

```ini
# Basic Configuration
server=1
daemon=1
txindex=1

# RPC Configuration (IMPORTANT)
rpcuser=your_secure_rpc_username
rpcpassword=your_very_long_secure_password_at_least_32_chars
# Mainnet RPC port: 33389 | Testnet RPC port: 44555 | Stagenet RPC port: 28332
rpcport=33389
rpcbind=127.0.0.1
rpcallowip=127.0.0.1

# Network Configuration
listen=1
maxconnections=50

# Performance Tuning
dbcache=1000
par=4
rpcworkqueue=128
rpcthreads=8

# Wallet and notifications (keys and signing run in your own infrastructure)
disablewallet=1
blocknotify=/path/to/your/block_script.sh %s
```

**Network Port Reference**:

| Network | P2P Port | RPC Port |
|---------|----------|----------|
| **Mainnet** | 33388 | 33389 |
| **Testnet3** | 44556 | 44555 |
| **Stagenet** | 28333 | 28332 |
| **Regtest** | 18444 | 18332 |

> **Security Warning**: Never expose RPC to the public internet. Use SSH tunnels or VPN for remote access.

### 2.3 Starting the Node

```bash
# Start daemon
soqucoind -daemon

# Check status
soqucoin-cli getblockchaininfo

# Monitor sync progress
soqucoin-cli getblockchaininfo | grep -E "(blocks|headers|verificationprogress)"
```

### 2.4 Sync Time Estimates

We have not timed an initial sync on a reference host. Mainnet launched on
13 October 2026. On 22 November 2026 it was at block 58,347 with 1.5 GB of
block files; [Sizing, measured](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md#sizing-measured)
in the SDK guide has the figures for the node and the indexer.

---

## 3. Deposit Handling

### 3.1 Address Generation

Derive one deposit address per customer in your own key store with the SDK, as described in [Step 1: Generate Deposit Addresses](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md#step-1-generate-deposit-addresses). A deposit address is bech32m with witness version 1, and its 32-byte witness program is the SHA-256 of an ML-DSA-44 public key.

For an `OP_6 <32 bytes>` output, the decoded-script JSON of `getrawtransaction <txid> 1`, `decoderawtransaction`, `gettxout` and `getblock` at verbosity 2 carries `type` `witness_v6_covenant` and one entry in `addresses`, a Bech32m string with the version character `x` (`sq1x...`, on stagenet `ssq1x...`), and no `reqSigs`. `validateaddress` reports such a string as `"isvalid": false` in every state. No wallet RPC pays to it. `createrawtransaction` builds an `OP_6 <32 bytes>` output from such a string in one state. The witness version 6 deployment must be active at the block after the node's tip. The node's relay rule for that output uses the same condition. Before that state, consensus does not check the script the address commits to. The call then fails with error `-8`. The message is `Invalid parameter, witness version 6 is not active at the next block height (<n>): <address>`. `<n>` is the height of the block after the node's tip. A node that is still syncing answers from its own tip. Each network's activation height is in `src/chainparams.cpp` under `DEPLOYMENT_P2WSH_DILITHIUM`. Such a string is not an address a wallet derives or a deposit address.

Fund a version 6 output only after the block at the activation height has `nMaxReorgDepth` confirmations. `nMaxReorgDepth` is the node's reorganisation depth limit. Each network sets it in `src/chainparams.cpp`. While the next block is below the activation height, the node refuses a version 6 output at relay and refuses a spend of one, and it removes a transaction with such an output from its mempool when the tip moves back and the next block is again below that height. These are relay rules. A miner whose node does not apply them, by its own policy or on an earlier release, can still confirm such a transaction in a block below the activation height. A block below that height does not check the script the address commits to. Section 5 of `doc/specifications/WITNESS_VERSION_FORK_CLASS.md` states the bound.

### 3.2 Address Validation

Validate every address before you use it. The SDK's `address.Decode` accepts only a bech32m witness version 1 address with a 32-byte program for the network's prefix (`address/bech32m.go`). The node's `validateaddress` is wider: it first tries the legacy Base58 forms and reports a network-valid one as `"isvalid": true` without `isdilithium` or `witness_version` (`src/rpc/misc.cpp`), although nothing on this chain can spend an output to such an address and the relay refuses one (section 5). So when you use the node, accept an address only when all three fields are present and true; or use `pqvalidateaddress`, which accepts only the witness version 1 form (`src/wallet/pqwallet/rpc_pqwallet.cpp`).

```bash
soqucoin-cli validateaddress "sq1p..."
```

Accept the address only when the response carries `"isvalid": true`, `"isdilithium": true` and `"witness_version": 1` together. A legacy Base58 address with this network's version byte answers `"isvalid": true` and nothing else of the three; treat that as invalid. A malformed address answers `"isvalid": false`, which is then the only field.

### 3.3 Monitoring Deposits

With the node's wallet disabled, deposits are found through an address index. [Step 2: Monitor Deposits](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md#step-2-monitor-deposits) in the SDK guide describes the ElectrumX indexer that discovers deposits and the node check that confirms each one before it is credited.

### 3.4 Confirmation Requirements

| Deposit | Recommended Confirmations |
|---------|---------------------------|
| Small, below your first value line | 10 confirmations (~10 min) |
| Standard, below your second value line | 30 confirmations (~30 min) |
| Large, at or above your second value line | **288 confirmations (~4.8 h)** |
| Mined (coinbase) outputs | 288 confirmations on mainnet before they can be spent, a consensus rule |

The two value lines are yours to set. We suggest the amounts of SOQ worth about 100 USD and about 1,000 USD at your own price, moved when the price moves.

The two lower tiers are sized by value. Below 288 confirmations a reorganisation remains possible, and the value lines bound what one could cost. We suggest three safeguards with them:

1. A ceiling of about 10,000 USD on the total value credited below 288 confirmations at one time.
2. 288 confirmations for every deposit during the 288 blocks after a reorganisation of three or more blocks. The same holds while the hashrate of the last 120 blocks is below half that of the last 1,440 (`getnetworkhashps 120` against `getnetworkhashps 1440`, on your own node). `getchaintips` lists each branch the node knows with its length.
3. A withdrawal against a deposit is released once that deposit has reached its own tier.

These figures are our recommendation for today. They follow how mining is distributed across pools now. We plan to lower the 288 tier as more pools mine SOQ, and this guide will carry the new figures when they change.

> **Note**: Below 288 confirmations a reorganisation is a question of hashpower: more confirmations lower the risk, and a large hashpower rental can still replace recent blocks. 288 is the depth of the consensus rule `nMaxReorgDepth`. A synced node refuses a new header on a branch that forks from its chain 288 or more blocks below the tip, and a branch that would remove a transaction with 288 confirmations forks that far down. The rule is applied once, when a header is first accepted, and is off during initial block download. A header the node accepted while its branch was shallower is not judged again when its block arrives. 288 confirmations are therefore the depth of this rule; they are not unconditional finality. See [Chain Finality](https://soqu.org/docs/protocol/finality/) for the properties and tradeoffs, and [Step 4: Confirm Transactions](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md#step-4-confirm-transactions) in the SDK guide for the full table.

---

## 4. Withdrawal Handling

### 4.1 Fee Estimation

```bash
# Estimate fee for standard transaction
soqucoin-cli estimatesmartfee 6

# Estimate verification cost (PQ-specific)
soqucoin-cli pqestimatefeerate 1 2
```

**Response**:
```json
{
  "verify_cost": 9,
  "breakdown": {
    "signature_cost": 1,
    "script_cost": 6,
    "hash_cost": 2
  },
  "recommendation": "Standard transaction, no aggregation needed"
}
```

From release 2.7.0 a miner's node includes at most 200,000 weight a block of
transactions that pay less than 10 SOQ per kB of virtual size, and
`estimatesmartfee` answers no lower than the rate a transaction of 10,476
weight with no unconfirmed parent needs to enter that space in the next block.
A withdrawal sent at a fixed rate waits while transactions at a higher rate
fill the space, so read the rate from the node for each send. The answer does
not cover a heavier transaction: a consolidation enters the space only when
the space has room for the whole of it after what pays more. A transaction
heavier than 200,000 weight, about 51 ML-DSA-44 inputs, is included at 10 SOQ
per kB only.
See [Block space](../pool-integration.md#block-space-the-standard-lane-and-the-bulk-rate).

### 4.2 Sending Transactions

Build and sign each withdrawal with the SDK in your signing infrastructure, as described in [Step 3: Process Withdrawals](https://github.com/soqucoin-labs/soqucoin-sdk/blob/main/docs/EXCHANGE_INTEGRATION.md#step-3-process-withdrawals), then broadcast the signed transaction through the node:

```bash
soqucoin-cli sendrawtransaction "<signed transaction hex>"
```

On mainnet and stagenet, from 2.5.1, a transaction enters the node's mempool only if every output is `OP_RETURN` data, a witness version 1 program or a program of a witness version whose deployment is active; `sendrawtransaction` refuses any other output layout with the reason `scriptpubkey`, so a transaction built by a generic library for another address type is refused rather than confirmed as an output nothing can spend.

From 2.7.0 the node refuses a transaction heavier than 200,000 weight that pays
less than 10 SOQ per kB. `sendrawtransaction` answers `bulk fee not met`. The
two figures are the defaults of `-blocklaneweight` and `-blockbulktxfee`
(`DEFAULT_BLOCK_LANE_WEIGHT` and `DEFAULT_BLOCK_BULK_TX_FEE` in
`src/policy/policy.h`). Split a large withdrawal or a
consolidation into transactions under 200,000 weight. Or pay 10 SOQ per kB.
That fee is more than 500 SOQ. The default `-maxtxfee` is 100 SOQ
(`DEFAULT_TRANSACTION_MAXFEE` in `src/validation.h`). Pass `allowhighfees` to `sendrawtransaction` to pay
it.

### 4.3 Transaction Confirmation

```bash
# Get transaction details (txindex=1 in the configuration above)
soqucoin-cli getrawtransaction "txid..." 1
```

### 4.4 Withdrawal Security

1. **Hot wallet limits**: Maintain only 5-10% of assets in hot wallet
2. **Cold wallet**: Store bulk assets in cold storage with multisig
3. **Rate limiting**: Implement withdrawal rate limits per user/IP
4. **2FA verification**: Require 2FA for all withdrawals
5. **Whitelisting**: Allow users to whitelist withdrawal addresses

---

## 5. AuxPoW/Merged Mining Considerations

### 5.1 Understanding AuxPoW Blocks

Soqucoin supports merged mining with Litecoin and Dogecoin. This means:
- Blocks may be submitted by Litecoin/Dogecoin miners
- AuxPoW headers contain parent chain proof
- Block structure differs from native PoW blocks

### 5.2 Block Validation

```bash
# Check if block is AuxPoW
soqucoin-cli getblock "blockhash" 2 | jq '.auxpow'
```

**AuxPoW block response includes**:
- `coinbasetx`: Parent chain coinbase
- `coinbranch`: Merkle branch for coinbase
- `blockchainbranch`: Merkle branch for aux chain
- `parentblock`: Parent chain block header

### 5.3 Chain ID Verification

Soqucoin's unique chain ID is `0x5351` (21329, representing "SQ"). This prevents cross-chain replay attacks with Dogecoin (`0x0062`).

```bash
# Verify chain ID in block
soqucoin-cli getblockchaininfo | jq '.chainid'
```

---

## 6. RPC Reference (Exchange-Relevant)

### 6.1 Transactions

| Command | Description |
|---------|-------------|
| `sendrawtransaction <hex>` | Broadcast a signed transaction |
| `getrawtransaction <txid> 1` | Transaction details (needs `txindex=1`) |
| `decoderawtransaction <hex>` | Decode a transaction before broadcast |
| `gettxout <txid> <n>` | An unspent output from the UTXO set |

### 6.2 Addresses

| Command | Description |
|---------|-------------|
| `validateaddress <addr>` | Check an address against the node's network and address rules |

### 6.3 Blockchain

| Command | Description |
|---------|-------------|
| `getblockchaininfo` | Sync status, chain info |
| `getblockcount` | Current block height |
| `getblock <hash> [verbosity]` | Block details |
| `getnetworkinfo` | Network/peer status |

### 6.4 PQ Wallet

| Command | Description |
|---------|-------------|
| `pqvalidateaddress <addr>` | Valid only for a bech32m witness version 1 address with a 32-byte program for this node's network; narrower than `validateaddress`, which also reports legacy Base58 as valid (section 3.2). `pubkey_hash` is the witness program |
| `pqwalletinfo` | Wallet configuration |
| `pqestimatefeerate [ins] [outs]` | Fee estimation |

`pqgetnewaddress` is removed in 2.5.1; it kept no key.

---

## 7. Security Recommendations

### 7.1 Network Security

- [ ] Run node behind firewall
- [ ] Use SSH tunnels for RPC access
- [ ] Implement VPN for remote management
- [ ] Enable fail2ban for SSH

### 7.2 RPC Security

- [ ] Use strong 32+ character RPC password
- [ ] Bind RPC to localhost only
- [ ] Use SSL/TLS for RPC (nginx proxy)
- [ ] Implement RPC rate limiting

### 7.3 Key Security

- [ ] Keep keys in your own key store; the SDK's keystore file is encrypted with AES-256-GCM
- [ ] Back up the master secret your deposit addresses derive from, offline
- [ ] Cold storage for bulk assets
- [ ] Hardware security modules (HSM) for production

### 7.4 Monitoring

- [ ] Alert on unusual withdrawal patterns
- [ ] Monitor node connectivity
- [ ] Track mempool size
- [ ] Watch for chain reorgs > 1 block

---

## 8. Troubleshooting

### 8.1 Common Issues

| Issue | Solution |
|-------|----------|
| Node not syncing | Check network connectivity, verify peers with `getpeerinfo` |
| RPC connection refused | Verify `rpcbind`, `rpcallowip`, and firewall rules |
| Transaction stuck | Check fee was adequate, verify UTXO not already spent |
| Address validation fails | Check the prefix for the node's network (`sq` on mainnet and testnet, `ssq` on stagenet) and witness version 1 (`sq1p...`) |

### 8.2 Log Analysis

```bash
# View recent logs
tail -f ~/.soqucoin/debug.log

# Search for errors
grep -i error ~/.soqucoin/debug.log | tail -20

# Check for network issues
grep -i "connection\|peer\|banned\|discourag" ~/.soqucoin/debug.log

# List the bans set with setban. A peer disconnected for misbehaviour is
# discouraged instead, and listbanned doesn't show it.
soqucoin-cli listbanned
```

### 8.3 Node Recovery

```bash
# Reindex entire chain (if corruption suspected)
soqucoind -reindex

# Rebuild txindex
soqucoind -reindex-chainstate
```

---

## 9. Support & Resources

| Resource | Link |
|----------|------|
| **Protocol Spec** | https://soqu.org/protocol.html |
| **GitHub** | https://github.com/soqucoin/soqucoin |
| **Email Support** | dev@soqu.org |
| **Whitepaper** | https://soqu.org/whitepaper.html |

---

## Appendix A: Testnet Integration

For testing integration before mainnet:

```bash
# Testnet3 configuration
soqucoind -testnet -daemon

# Testnet RPC
soqucoin-cli -testnet getblockchaininfo

# Testnet addresses use the mainnet prefix
sq1p...
```

> **Note**: Contact dev@soqu.org for testnet node access during development.

---

## Appendix B: API Response Examples

### getblockchaininfo
```json
{
  "chain": "main",
  "blocks": 12108,
  "headers": 12108,
  "bestblockhash": "eb718060...",
  "difficulty": 170.06,
  "mediantime": 1736228400,
  "verificationprogress": 1.0,
  "chainwork": "...",
  "chainid": 21329
}
```

---

*Prepared for exchange partners*
*Soqucoin Development Team, October 2026*
