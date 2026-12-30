# Running a Soqucoin node

Mainnet has run since **13 October 2026**. Running your own node takes four steps, from the download to the check that you're on the real chain. If you've never run a node before, start at the top and go in order.

You don't need a node to mine on SOQUPOOL or to hold SOQ in SoquShield. You run one to check the chain yourself instead of relying on anyone else's copy. We'd like a lot of you to do exactly that.

## Before anything else: stay safe

New chains attract scammers. Most of what goes wrong for new operators is somebody offering "help".

- Check the signature and the checksum of what you download (step 1 shows how). Download only from the [GitHub releases page](https://github.com/soqucoin/soqucoin/releases).
- Our team never DMs you a download link, a config file or a peer list. If someone does, it's a scam.
- Don't add `addnode=` or `connect=` lines that anyone gives you. Your node finds the network on its own through the seeds built into it. A stranger's peer list is the easiest way to get you onto a fake chain. Step 2 connects to those same seeds by name, or to a node you run yourself.
- Never share a seed phrase or a `wallet.dat` file with anyone, for any reason.

Our official channels are X [@soqucoin](https://x.com/soqucoin), Telegram [t.me/officialsoqucoin](https://t.me/officialsoqucoin) and this page.

## What you need

| Your computer | What to download |
|---|---|
| 64-bit Linux, x64 or ARM64: Ubuntu 22.04 or newer, Debian 12 or newer, Fedora, Raspberry Pi OS (Trixie) | The ready-made Linux build |
| An older Linux | Build from source ([see below](#building-from-source)) |
| macOS 15 (Sequoia) or newer, Apple silicon or Intel | The ready-made macOS build |
| 64-bit Windows | The ready-made Windows build |

The chain started on 13 October 2026 and is still small, so it won't use much for a long time. Our own stagenet nodes run in about 120 MB of memory. A machine with 2 GB of RAM and 20 GB of free disk has plenty of room, and that includes a small cloud server.

The current release is **2.7.0**. It enforces the rules of witness version 6 from mainnet block **131,000**. Three deployments carry them: `p2wsh_dilithium`, `dilithium_keyhash` and `v6_controlflow`. Block 131,000 is expected about 13 January 2027. A miner on a 2.7.0 node changes nothing. Its templates follow the new rules. Every node operator upgrades before block 131,000. From that block a node still on 2.6.x accepts spends that 2.7.0 refuses. It can follow a branch the network then abandons. A confirmation seen on that branch is undone. The [release notes](release-notes/release-notes-2.7.0.md) describe what happens then. They also say how a point release can move the height later. Mainnet needs 2.5.1 or newer to start at all. Block 1 carries the genesis migration. Only those releases know its rule. An older release rejects block 1 and stops there.

## Step 1: Download and check it

### Linux

On an ARM64 machine, swap `linux-x64` for `linux-arm64` everywhere it appears below.

```bash
mkdir -p ~/soqucoin && cd ~/soqucoin
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/soqucoin-v2.7.0-linux-x64.tar.gz
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/SHA256SUMS
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/SHA256SUMS.asc
curl -LO https://raw.githubusercontent.com/soqucoin/soqucoin/main/contrib/release-signing/release-key.asc
gpg --import release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
```

`gpg` must print `Good signature` and the primary key fingerprint `6CB8525003694A4A1AC8434DAAA487B347D88593`. A warning that the key isn't certified with a trusted signature is expected. The fingerprint is what you check. If `gpg` is missing, install the `gnupg` package. `SHA256SUMS.asc` goes up on the release page after the archives. If it isn't listed yet, wait for it and download it again.

Then check the archive:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

Look for `soqucoin-v2.7.0-linux-x64.tar.gz: OK`. Anything else from either check means a bad download: delete the file and download it again. Don't run it.

Then unpack it. It needs no extra libraries.

```bash
tar xzf soqucoin-v2.7.0-linux-x64.tar.gz
```

That leaves two programs in `~/soqucoin`: `soqucoind` (the node) and `soqucoin-cli` (the tool you use to talk to it).

### macOS

On an Intel Mac, swap `macos-arm64` for `macos-x64` in both places. macOS doesn't come with `gpg`. Install it with Homebrew first: `brew install gnupg`.

```bash
mkdir -p ~/soqucoin && cd ~/soqucoin
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/soqucoin-v2.7.0-macos-arm64.tar.gz
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/SHA256SUMS
curl -LO https://github.com/soqucoin/soqucoin/releases/download/v2.7.0/SHA256SUMS.asc
curl -LO https://raw.githubusercontent.com/soqucoin/soqucoin/main/contrib/release-signing/release-key.asc
gpg --import release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Same checks as on Linux: the fingerprint, then `OK`. Anything else from either check means a bad download. Don't unpack it. If both pass, unpack it:

```bash
tar xzf soqucoin-v2.7.0-macos-arm64.tar.gz
```

Apple hasn't notarized the programs. If you downloaded with a browser instead of `curl`, macOS blocks them. Clear that with:

```bash
xattr -d com.apple.quarantine soqucoind soqucoin-cli
```

### Windows

Get these from the [release page](https://github.com/soqucoin/soqucoin/releases/tag/v2.7.0): `soqucoin-v2.7.0-windows-x64.zip`, `SHA256SUMS` and `SHA256SUMS.asc`. Save the [release key](https://raw.githubusercontent.com/soqucoin/soqucoin/main/contrib/release-signing/release-key.asc) in the same folder. The signature check needs `gpg`. Gpg4win installs it. In PowerShell, in that folder:

```powershell
gpg --import release-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
Get-FileHash .\soqucoin-v2.7.0-windows-x64.zip
Select-String windows SHA256SUMS
```

`gpg` must print `Good signature` and the fingerprint shown under Linux. The two long hashes have to match. PowerShell prints its hash in capitals. The case doesn't matter. Unzip the archive to a folder such as `C:\soqucoin`. In the steps below, run `.\soqucoind.exe` and `.\soqucoin-cli.exe` from that folder. They take the place of `./soqucoind` and `./soqucoin-cli`. Run the node in its own window without `-daemon`. The `-connect` options stay the same.

## Step 2: Start it

No config file is needed. A new node syncs from hosts you know. So does a node that was off for more than a day. From the folder with the programs:

```bash
./soqucoind -daemon -connect=seed1.soqu.org -connect=seed2.soqu.org -connect=seed3.soqu.org -connect=seed4.soqu.org
```

The project publishes those four mainnet seeds. If you already run a synced node, you can use its address instead: `-connect=<address>`. Its port 33388 has to be reachable.

Give it about ten seconds, then:

```bash
./soqucoin-cli getblockchaininfo
```

The node is synced when `initialblockdownload` is `false` and `blocks` equals `headers`. Then stop it:

```bash
./soqucoin-cli stop
```

Give it a few seconds to close. Start it again without the `-connect` options:

```bash
./soqucoind -daemon
```

From then on it finds peers on its own. Use this second command every day.

With `-connect` the node opens connections to those hosts and doesn't look for others. By default it takes no incoming connections either. Some lines in `soqucoin.conf` add other peers or turn incoming connections back on. Take these out until the node is synced:

- `addnode=` and `connect=`
- `listen=1`
- `bind=` and `whitebind=`

Check you're running the right release:

```bash
./soqucoind -version
```

The release build prints `Soqucoin Core Daemon version v2.7.0.0-c7944d8` on its first line. If you built the `v2.7.0` tag yourself, it prints `version v2.7.0`.

Then check that it carries the activation heights:

```bash
./soqucoin-cli getblockchaininfo | grep -A3 activation_heights
```

On mainnet it should show `activation_heights` with 131000 for each of the three deployments. A node built from the development branch can carry the heights too. It reports version 2.6.1, or 2.7.0 followed by a commit other than the release commit. That build isn't the release. Rebuild it from the `v2.7.0` tag, or install the release build.

The node keeps its data and its log (`debug.log`) here:

| System | Data folder |
|---|---|
| Linux | `~/.soqucoin` |
| macOS | `~/Library/Application Support/Soqucoin` |
| Windows | `%APPDATA%\Soqucoin` |

Two things catch people who've run a node before:

- **You ran stagenet.** A `stagenet=1` line in the data folder's `soqucoin.conf` means stagenet. `getblockchaininfo` tells you which one: `"chain": "main"` is mainnet and `"chain": "stagenet"` is stagenet. Delete that line and restart.
- **You ran a mainnet node with 2.5.0 or older.** Stop it. Rename the data folder, for example to `Soqucoin.old`. Then start 2.7.0 fresh. Renaming instead of deleting keeps any wallet that was in it.

## Step 3: What normal looks like

Two commands tell you everything:

```bash
./soqucoin-cli getblockcount
./soqucoin-cli getconnectioncount
```

| When | Blocks | Connections | What it means |
|---|---|---|---|
| Just started | 0 | 0 | Give it a few minutes to find peers |
| Syncing | climbing | more than 0 | Your node is catching up |
| Caught up | about one new block a minute | more than 0 | Done. Now check the hashes (step 4) |

A node that still shows 0 and 0 after ten minutes isn't finding peers. Check that the machine is online and that you run release 2.5.1 or newer. A synced node rejects a block that builds on a fork 288 blocks deep or more, with one exception: a competing chain whose headers it accepted while it was still syncing. A node downloading the chain for the first time doesn't have the protection yet. Both are why step 4 has you check two hashes.

Opening port 33388 on your router or firewall is optional. Your node syncs fine without it. Opening it lets other nodes connect to yours.

## Step 4: Check you're on the real chain

A node syncing for the first time has nothing of its own to compare against. So we publish two block hashes here: block 1, and block 1,502, the height at which the network opened to outside nodes on 14 October 2026. Check yours against both:

```bash
./soqucoin-cli getblockhash 1
./soqucoin-cli getblockhash 1502
```

| Block | Hash |
|---|---|
| 1 | `0f810805571d662db8146f869b3dc6b9fa9212a4cc3c3b11f18f03b856cffee1` |
| 1,502 | `e8820618a5fe88a67681873ba3d3dcf5143d28e3aadb2bde04f60187ec21ec56` |

The block explorer at [explorer.soqu.org](https://explorer.soqu.org) shows the same two blocks; this page and the explorer should agree. If they don't, trust neither and ask in the Telegram channel.

If either hash doesn't match, your node is on the wrong chain. Stop it, and don't send or accept anything with it. Syncing again from scratch won't fix it by itself, because the node can pick up the same wrong chain from the same peers. Check the release page and our official channels for recovery steps (usually a new release with a checkpoint for the right chain) and follow those.

## Building from source

Use this on a Linux release before Ubuntu 22.04 or Debian 12, or to build the programs yourself. These steps are for Ubuntu 24.04:

```bash
sudo apt update
sudo apt install git build-essential libtool autotools-dev automake pkg-config bsdmainutils python3 \
  libssl-dev libevent-dev libboost-all-dev libminiupnpc-dev libzmq3-dev libsqlite3-dev libdb++-dev
git clone --depth 1 --branch v2.7.0 https://github.com/soqucoin/soqucoin.git
cd soqucoin
./autogen.sh
./configure --without-gui --disable-tests --disable-bench
make -j"$(nproc)"
```

The build took under three minutes on 8 cores in our test. A smaller machine takes longer, and if it has less than 4 GB of memory, use `make -j1` so the build doesn't run out of memory. The programs end up in `src/`, so carry on from step 2 in the `soqucoin` folder with `src/soqucoind` and `src/soqucoin-cli`.

## Mining

SOQ is mined at SOQUPOOL ([soqupool.com](https://soqupool.com)) and at other pools that merge-mine it. If you run a pool, [pool-integration.md](pool-integration.md) is where adding SOQ starts.

Your node doesn't need mining turned on. On a regular node, `getblocktemplate` returns an error. That's on purpose.

## The wallet

The node's built-in wallet works on mainnet and stagenet. If you only need to validate and relay blocks, add `disablewallet=1` to `soqucoin.conf` in the data folder. That takes the wallet out of startup and out of the RPC commands. SoquShield and the SDK give you addresses and signing without the node wallet.

Every 2.7.0 release build comes with the wallet. The macOS builds of earlier releases were made without it. On a 2.6.1 macOS build, wallet commands like `getnewaddress` answer `error code: -32601`. A source build includes the wallet too. The [source build steps](#building-from-source) on this page cover Linux. [INSTALL.md](../INSTALL.md) points to the macOS build steps.

## When something goes wrong

**`error while loading shared libraries: libunivalue.so.0`** (or another `.so` file)
The 2.5.1 Linux build needed libraries it did not ship. Releases from 2.5.2 on need none. Download the current release (step 1).

**`error: Could not locate RPC credentials. No authentication cookie could be found...`**
The node isn't running, or it's still starting. Wait a few seconds and try again. If it keeps happening, look at the end of `debug.log` in the data folder. Run `soqucoin-cli` as the same user that started the node.

**`error: incorrect rpcuser or rpcpassword`**
You've put `rpcuser` or `rpcpassword` in `soqucoin.conf` and something doesn't line up. Unless you need them, remove both lines and restart the node.

**macOS says it can't verify the developer, or won't open the program**
Run the `xattr` line from step 1. If macOS says the program needs a newer version, you need macOS 15 or later.

**0 blocks and 0 connections**
Normal for the first few minutes while the node finds peers. If it stays that way, see step 3.

**`"chain": "stagenet"`**
Remove `stagenet=1` from `soqucoin.conf` and restart.

**`getblocktemplate` returns an error**
By design. See Mining.

**Startup sits on `Loading wallet...` for more than a minute**
Keep `debug.log` and tell us in the Telegram channel which release file you downloaded and whether the data folder had a `wallet.dat` from an earlier release.

## Updates in the first weeks

Release 2.6.0 pins the chain's history. A node must reach a minimum chain work before it leaves initial block download. The release also sets an assumed-valid block. It adds checkpoints at blocks 1, 1,502 and 2,029. A node that holds them accepts no fork below them. Stay on the current release. Each release's notes name the height by which you need it to stay in sync. For 2.7.0 that height is block 131,000. A point release can move the height. The release page and our channels then carry the new height. They carry it at least a week before the old one. Every node installs the point release the day it appears.

## Practicing on stagenet

Stagenet is the live test network our own nodes run today. It's a good place to prove your setup before you run a mainnet node. Put this line in `soqucoin.conf` in the data folder:

```ini
stagenet=1
```

Stagenet keeps its data in a `stagenet` folder inside the data folder, and finds peers through `stagenet.soqu.org`. Start it without the `-connect` options of step 2. Those hosts are for mainnet. A fresh node syncs in a few minutes on a fast connection. Stagenet addresses start with `ssq1p` and mainnet addresses start with `sq1p`. When you're done practicing, take the `stagenet=1` line back out.

## Getting help

Ask in the Telegram channel ([t.me/officialsoqucoin](https://t.me/officialsoqucoin)) or [open an issue on GitHub](https://github.com/soqucoin/soqucoin/issues). Include your operating system, which release file you downloaded, and the last 50 lines of `debug.log`. Never post your wallet file, a seed phrase or a private key.
