Soqucoin Core 2.7.0
===================

Soqucoin Core 2.7.0 is a scheduled consensus release for mainnet. It is also a
maintenance release for every network.

From mainnet block 131,000 three deployments are active together. They are
`p2wsh_dilithium`, `dilithium_keyhash` and `v6_controlflow`. Together they
enforce the rules of witness version 6. On testnet, regtest and stagenet the
three stay active from height 0.

Witness version 11 stays dormant on mainnet. Its three deployments (CTV, APO
and CSFS) hold no height there.

A miner on a 2.7.0 node needs to change nothing. Its templates follow the new
rules. They also carry a second release mark, bit 9 of the block version. A
pool that pins the version literal takes it from the template instead.

Block 131,000 is expected about 13 January 2027. The date assumes 1,384
blocks a day, the rate of the seven days to 8 December. A higher block rate
brings the date forward.

Every node operator upgrades before block 131,000. A pool upgrades the node
behind its templates too.

What a node on an earlier release meets at block 131,000
--------------------------------------------------------

A 2.6.x node holds no height for witness version 6. It never enforces the
version's rules. From block 131,000 it accepts a spend of a version 6 output
that 2.7.0 refuses. It relays such a spend. A producer on 2.6.x mines it from
its own templates. The producer needs no change to its own policy for that.

A 2.7.0 node refuses such a spend when a peer sends it. Where the scripts
refuse the spend, the reason begins `mandatory-script-verify-flag-failed`. A
relay rule can refuse it first under its own reason. The peer's ban score
stays at 0, as below block 131,000. A 2.6.x peer that relays the spend stays
connected and
is not banned. The 2.7.0 node never relays the refused spend. It doesn't
relay one from a whitelisted peer either. A peer that sends a block holding
the spend is still scored. On a network where the version's height is 0, the
refusal scores 100.

A 2.7.0 node counts the transactions each peer sends that the scripts
refuse with no score. The count takes in every kind of transaction. It
starts again at each block. After ten at one block, the next one pauses the
peer. Until the next block the node takes no transaction from it. It asks
the peer for none and drops any the peer sends. The peer keeps its
connection. The node takes its blocks and headers as before. The peer isn't
banned. A whitelisted peer is never paused. Nor is a peer added with
`-addnode`.

A 2.6.x peer relays each spend to a node once. The node runs the scripts on
the same bytes once. It counts them against the peer it got them from
first. Until the next block, it drops the same bytes from another peer
before the scripts run. It doesn't count them. It keeps at most 10,000 such
records. The oldest go first. A copy with another witness has other
bytes. It runs and counts against the peer that sent it. A whitelisted
peer's copy still runs. An orphan whose bytes are recorded is dropped from
any peer. A 2.6.x peer is paused when it sends eleven failing spends
at one block before other peers send the same bytes.

What follows depends on the hash power that runs 2.7.0.

- With most of the hash power on 2.7.0, the producer on 2.6.x loses each such
  block. Nodes on 2.6.x follow its branch for a time. They move back once the
  2.7.0 branch has more work. A confirmation seen on the abandoned branch is
  undone.
- With less of the hash power on 2.7.0, the refused branch can stay heavier.
  The 2.7.0 nodes then stop at the block before the refused one. They extend
  only what 2.7.0 producers build. The version 6 rules do not hold on the
  heavier branch.
- The finality horizon limits the way back. A node refuses a new header that
  forks 288 blocks or more below its tip. The rule holds on mainnet, testnet
  and stagenet outside initial block download. On regtest the horizon is off
  unless `-maxreorgdepth` sets one. A 2.6.x node can follow the refused
  branch that far. It can then refuse new headers of the 2.7.0 branch. A
  running node in that state recovers only by hand, as below.

A node upgraded after it connected such a block stays on it. Blocks already
connected are not checked again. Its operator runs `invalidateblock` on the
hash of the earliest block that 2.7.0 refuses. `invalidateblock` is a hidden
RPC that `help` doesn't list. `soqucoin-cli invalidateblock <hash>` runs it.
The node then moves to the 2.7.0 branch.

`invalidateblock` needs the block and undo data back to that block. Without it
the node stops. A node run with `-prune` keeps at least the last 1,440 blocks
of it. Without the data it starts once with `-reindex`. It downloads and checks
the chain again under the 2.7.0 rules. The wallet file is kept. A node run with
`-witnessprune` cannot go back past a block whose witness it has discarded. It
refuses `-reindex`. It syncs again into a fresh data directory, as
`doc/PAT_WITNESS_PRUNING.md` describes.

Upgrading every node and every template source before block 131,000 avoids
all of this.

The height can move once
------------------------

At block 121,000 the share of 2.7.0 blocks is read. It is the share of the
last 1,000 blocks that carry the 2.7.0 release mark. Block 121,000 is
expected about 6 January 2027 at the rate above.

Below 90 percent a point release is cut that day. It moves the height later.

Every operator installs that point release the day it appears. A 2.7.0 node
that skips it keeps block 131,000. From block 131,000 to the new height it
enforces the rules that start at 131,000. The point release doesn't enforce
them there. The node that skipped it refuses a block in that range that breaks
them. The point release accepts that block.

Upgrading
---------

Stop the running daemon. Replace `soqucoind` and `soqucoin-cli`. Start it
again.

A pool that serves `getblocktemplate` and submits with `submitblock` on one
node upgrades that node now. An earlier release can deadlock it (see
"Fixes" below). Until it upgrades, the pool can poll templates from one node
and submit blocks to another. It then sends no `submitblock` to the template
node and no `getblocktemplate` to the other. A setting that sends each block
to every node or polls every node undoes the split. A pool that mines through `getauxblock` or
`createauxblock` and `submitauxblock` isn't affected.

The data directory of a 2.6.x node carries over on every network. A mainnet
node that last ran 2.5.0 or older still needs a fresh data directory.
`doc/node-operators.md` describes the step. The peer-to-peer protocol
version is unchanged. The wallet format and every on-disk format are unchanged.
The upgrade is a binary replacement. It needs no reindex and no migration.

A new mainnet node syncs from hosts its operator knows. So does a node that
was off for more than a day. Use a synced node of your own or the four seed
hosts the project publishes:

    soqucoind -connect=seed1.soqu.org -connect=seed2.soqu.org \
        -connect=seed3.soqu.org -connect=seed4.soqu.org

The node is synced when `getblockchaininfo` shows `initialblockdownload` as
false and `blocks` equal to `headers`. Then restart it without the `-connect`
options. Step 2 of `doc/node-operators.md` covers both starts.

The node now refuses to start on some block assembly settings (see "Block
assembly" below). Check `-blocklaneweight`, `-blockbulktxfee` and `-blockmintxfee` in
`soqucoin.conf` before the restart.

A node with its wallet enabled has three more checks at start. It refuses a
`-blocklaneweight` under 100,000 and a `-bytespersigop` above 20. "Relay
rules" below describes both. It also stops on an unencrypted key record that
fails the new load check. "Wallet" below describes that check.

To confirm after the restart:

    soqucoind -version | head -1
    soqucoin-cli getnetworkinfo | grep subversion
    soqucoin-cli getblockchaininfo | grep -A3 activation_heights

`soqucoind -version` prints the build. The release archives show
`v2.7.0.0-` and the start of the `v2.7.0` tag's commit hash. A build of a
clean checkout of the tag shows `v2.7.0`. `git rev-parse v2.7.0^{commit}` prints the tag's
commit. The second command shows `"subversion": "/Soqucoin Core:2.7.0/"`. On
mainnet the third shows `activation_heights` with 131000 for each of the three
deployments. Testnet, regtest and stagenet show 0. The startup log carries one
line for each. On mainnet it reads:

    Deployment p2wsh_dilithium: active from height 131000

A build of the `main` branch at another commit is not this release. Pull
request 174 (`dd5c2db87`) put the bit 9 mark in builds of `main`. Pull request
179 (`3d3c30830`) added the height. Builds of `main` report 2.7.0 in
`subversion` since pull request 181 (`9b63ad79a`), as the release does. Before
it they reported 2.6.1. The commit that `soqucoind -version` names tells such a
build from the release. Rebuild from the `v2.7.0` tag or install the release
build.

Notable changes
---------------

### Witness version 6 from block 131,000

`nActivationHeight` is 131,000 on mainnet for the three deployments. Testnet,
regtest and stagenet keep height 0. Below block 131,000 a 2.7.0 node accepts
the same mainnet blocks as a 2.6.1 node.

From the height a spend of a version 6 output reveals the committed
witnessScript. The script must run to a single true item. The rules it runs
under:

- The script may hold only the opcodes version 6 executes. Any other byte is
  refused before execution. A byte in a branch not taken is refused too. The
  set is the data pushes, `OP_0` and `OP_1` to `OP_16`. `OP_1NEGATE` is
  refused. The set also holds these opcodes:

      IF NOTIF ELSE ENDIF DROP SIZE EQUAL EQUALVERIFY SHA256
      CHECKLOCKTIMEVERIFY CHECKSEQUENCEVERIFY CHECKDILITHIUMKEYHASH
      CAT SUBSTR LEFT RIGHT AND OR XOR MUL DIV MOD

- `OP_SIZE` pushes the length of the top item. A hashed time-lock script can
  hold its preimage to 32 bytes with `OP_SIZE 32 OP_EQUALVERIFY`.
- `OP_CHECKSEQUENCEVERIFY` follows BIP 112. It fails below transaction version
  2. It fails on an input whose sequence carries the disable flag.
- A witness holds at most 1,000 satisfaction items. Each item is at most
  2,421 bytes. That size fits an ML-DSA-44 signature with its hash type.
- The key-hash check refuses the anyprevout hash types.
- `OP_CHECKTEMPLATEVERIFY` and `OP_CHECKSIGFROMSTACK` are refused in a version 6
  script.
- `OP_MUL` fails on the product `INT64_MIN`.
- A node checks at startup that the three deployments share one height. It
  stops with an error when they differ.

Script evaluation also changed in ways that change no verdict. Script numbers
are encoded through unsigned arithmetic. The conditional stack answers in
constant time at any depth. The template hash parts are computed once for each
transaction.

### A witness version 2 output in every encoding, from block 131,000

Witness version 2 has no output type. A node already refuses its 34-byte form
at every height. The 34-byte form is `OP_2` and a 32-byte push. That rule is
unchanged.

From mainnet block 131,000 a node refuses every other encoding too. Each
is `OP_2` followed by one push of 2 to 40 bytes. Nothing follows the push.
The push may be a direct push. It may also use `OP_PUSHDATA1`, `OP_PUSHDATA2`
or `OP_PUSHDATA4`. The reject reason is `bad-txns-witness-version-not-active`.
The 34-byte rule gives the same reason.

The rule takes its height from the `p2wsh_dilithium` deployment. On testnet,
regtest and stagenet it applies from height 0.

Below the height a block could hold such an output. No transaction could
spend it. No mainnet block up to 88,321 holds one. No stagenet block up to
163,383 holds one.

A script that starts with `OP_2` in another form is left alone. A bare 2-of-n
multisig is one such script.

Relay on mainnet and stagenet already refuses a transaction with such an
output. On testnet and regtest the mempool now refuses such a transaction with
the same reason. A miner on a 2.7.0 node needs to change nothing.

### Relay rules

No block is refused for any rule below. The top five apply where standardness
is required, as on mainnet and stagenet.

- A spend of an output of a dormant witness version is refused with
  `dormant-witness-version`. After the tip moves back, a witness version can
  be dormant at the next block. The mempool then drops each transaction that
  pays to that version. It drops their descendants too.
- An input that spends a witness program with a non-empty scriptSig is
  refused with `witness-scriptsig-not-empty`.
- A version 6 or 11 script with more than 16 hash opcodes is non-standard.
- A standard version 6 witness holds at most 100 satisfaction items. Its
  witnessScript is at most 3,600 bytes. Every other item is at most 80 bytes.
  An item of the size of an ML-DSA-44 signature or key is also standard.
- The last item of a version 6 witness is standard in one form. That form is
  `0x00` followed by a 1,312-byte key.
- The mempool prices a version 6 input's sigops with the next block's flags.
  Before, it priced them at zero.
- A waiting spend of a version 6 output that sets a lock time has no opt-out
  from replacement. Between two spends that set a lock time the fee rules of
  replacement decide. A spend with a lock time of zero keeps its opt-out. The
  rule holds while version 6 is active.
- A transaction that spends a version 6 output is relayed only with that one
  input. Any other form is refused with `v6-multi-input`. Claim or refund two
  contract outputs in two transactions. A spend pays its fee from the output
  it spends. A block may hold another form. After a reorg such a transaction
  does not return to the mempool.
- A spend of a version 6 output with a lock time of zero replaces a waiting
  spend of that output that sets a lock time. The fee comparisons of
  replacement are not applied. The relay floor and the mempool's minimum fee
  still apply. A node that holds a refund now takes a claim and relays it. The
  payer's node then holds the claim. The payer reads the secret there.
- A waiting spend of a version 6 output with a lock time of zero is replaced
  by no spend that sets a lock time. The refusal is `txn-mempool-conflict`. A
  claim and a refund do not replace each other in turn.
- The two rules above read the spend's lock time. Relay takes a refund locked
  by `OP_CHECKSEQUENCEVERIFY` alone only with a lock time of zero. The
  `v6-locktime-unchecked` rule below refuses one that sets a lock time.
  The two rules treat such a refund as they treat a claim. Each has a lock
  time of zero. A waiting claim or such a refund can be replaced only when it
  signals replacement. The fee rules of replacement then decide between them.
  A contract whose
  claim must take a waiting refund's place locks its refund with
  `OP_CHECKLOCKTIMEVERIFY`.
- No transaction may spend an output of a waiting version 6 spend that sets a
  lock time. It is refused with `v6-locktime-parent`. Spend a refund's output
  once a block holds the refund. A child of a claim with a lock time of zero
  is still accepted. After a reorg a spend of a refund's output that the
  block held does not return to the mempool. One that waited in the mempool
  stays below the refund until a block, expiry or a restart takes it out, or
  the refund is replaced: a claim takes the place of both at the relay floor,
  and a second refund must pay for both.
- A spend of a version 6 output that sets a lock time is relayed only when
  its script checked a lock time above zero. A claim sets no lock time. One
  that sets a lock time is refused with `v6-locktime-unchecked`. The refusal
  comes after the scripts ran. It counts toward the limit of ten above. A
  block may hold such a claim. After a reorg it does not return to the
  mempool.
- A transaction that conflicts with a waiting version 6 spend must spend that
  output too. One that conflicts through another input is refused with
  `txn-mempool-conflict-v6-spend-kept`. Such a waiting spend can date from
  before the version 6 height.
- The seven rules above hold while version 6 is active. A peer that sends a
  transaction they refuse gets no score.
- The rules leave some cases open. A relay rule binds no block producer. A
  producer that keeps a claim to itself can hold a refund out of its own
  blocks. So can a producer that takes no refund. A producer that takes a
  claim with a lock time from its sender can keep a refund out of its own
  blocks.
- A block may hold a claim that relay refuses. If that block leaves the
  chain, the claim does not return to the mempool. The nodes that held the
  block no longer hold the refund it displaced. The payer's next refund is
  taken there.
- A payer that reads blocks alone does not see a waiting claim. From the lock
  height, read the node's mempool at each block.
- A node may never be sent the claim. Its peers may all run an earlier
  release, switch replacement off or set a higher relay floor.
- A claim below a node's mempool minimum fee is refused there. The refund
  keeps its place. A claim that pays less than a producer's template asks can
  wait unmined. The payer's node holds it in that time.
- A transaction refused for a missing witness is no longer remembered as
  refused. The same transaction with its witness is then accepted from another
  peer.
- The orphan pool holds a transaction by its txid. While it holds one, the
  node ignores every other form of that txid. A copy with a failing witness
  can be such an orphan. A peer that announces the transaction then isn't
  asked for it. Before, the node lost the transaction until it was sent
  again. Now the node asks that peer once the orphan leaves the pool
  unaccepted. The orphan may be refused or expire. It may be evicted, or
  leave with its sender. Each announcement brings one request at most. A
  peer whose answer the node dropped meanwhile is asked once more. The peer
  that sent the orphan isn't asked.
- A transaction the node already holds is no longer remembered as refused.
  While an orphan held a txid, a copy with no witness marked that txid as
  refused. Nothing had checked the copy. The node then ignored the txid from
  every peer until the next block. Now only a transaction the node checked
  and refused is remembered.
- A transaction heavier than the standard lane that pays less than the bulk
  rate is refused with `bulk fee not met`. No default template takes it. Its
  sender now learns at broadcast. The node reads its own `-blocklaneweight`
  and `-blockbulktxfee`. A fee delta counts. A peer that relays one gets
  no score. A heavy parent under the bulk rate is refused even if its child
  would pay for both.
  Pay the bulk rate on the transaction itself, or send it in parts under the
  lane. At the default `-maxtxfee` of 100 SOQ, `sendrawtransaction` needs
  `allowhighfees` to pay that rate. A node with its wallet enabled refuses a
  `-blocklaneweight` under 100,000 at start. The wallet builds no heavier
  transaction. Run with `-disablewallet` for a narrower lane. The same node
  refuses a `-bytespersigop` above its default of 20.

Witness version 11 has rules on testnet, regtest and stagenet. On mainnet it
stays dormant. Relay there refuses its outputs and their spends.

### Headers from peers

A synced node now stores new headers only when they carry enough work. The
chain work at the last header of a batch must reach the tip's. The node checks
every header's proof of work before it stores any. A batch below the tip's
work is declined. The node stores nothing of it. The peer gets no score. A
declined header isn't marked invalid. The node stores it later if a batch
brings it with enough work.

The rule covers headers messages, compact blocks and blocks the node didn't
request. It's off during initial block download. Blocks from local RPC,
`-reindex` and `-loadblock` are exempt. So are full blocks from a whitelisted
peer. No block's validity changes.

A batch that reaches the tip's work can still stop part way. The node stores
its headers in order and stops at a header it refuses. The headers ahead of
that one stay stored, even below the tip's work. A header at a target the
retarget didn't ask for scores 100. One refused as `late-legacy-block` or
`early-auxpow-block` scores 100 too. One refused as `time-too-old` or
`time-too-new` scores 0. So does one refused as `bad-chain-id` or
`bad-version(...)`. Each stored header carries real work at its own target.

A branch announced up to eight headers at a time takes one more round trip.
The node asks the peer for headers. It stores the branch once its work
reaches the tip's.

### Block download

A block's hash covers its header alone. A copy of a block can keep the header
and change the transactions or the witnesses under it. The node now tells
such a copy apart before it changes any download.

- The node checks a `block` message against its header first. The
  transactions must match the merkle root. The witnesses must match the
  commitment in the coinbase. A copy that fails is dropped at that point. Its
  sender scores 100. The reject message names the check that failed. A copy
  without its witnesses now draws `bad-witness-nonce-size` or
  `bad-witness-merkle-match`. Before, one with a spend in it drew
  `bad-txns-requires-dilithium`. The header isn't marked invalid.
- A `block` message now clears its sender's request alone. Before, it cleared
  the request whichever peer held it. Now a request stays with the peer the
  node asked. Once a block is stored, the node clears every request for it.
- A compact block is complete once its transactions match the witness
  commitment too. Before, the node checked a `blocktxn` reply against the
  merkle root alone. Now a reply with a changed witness counts as a failed
  read. A peer that holds the block's oldest request is asked for the full
  block. The request keeps its first timer. A peer that doesn't deliver is
  disconnected when the timer ends. The node then asks another peer.
- The check runs when the node has the header of the previous block. It also
  covers a copy of a block the node already holds. Before, a changed witness
  in such a copy drew no answer. Now its sender scores 100.
- A copy the check refuses is one the block rules refuse. No block's validity
  changes.
- The node records which peer sent a block until block validation reports on
  it. A good copy of a block the node already holds is passed over with no
  report. Before, the record of its sender stayed. A later copy from another
  peer could fail a check. The reject message and the score then went to the
  earlier sender. Now the record of a passed-over copy is dropped. A block
  stored beside the chain keeps its sender's record until it is connected. A
  failing copy of it is now scored to the copy's sender.

The node now asks up to three peers for one block. Before, it asked one. The
first peer to announce a block held its request. While that request stood,
other peers' announcements fetched nothing, apart from the two cases given
below. A peer that didn't answer held the block until its download timer
ended. The timer is at least five block intervals. Each other peer that holds
a block's opening request adds two and a half. On mainnet it is 300 seconds or
more.

- A block's opening request is made as before. Any peer takes it with any
  announcement.
- A second and a third request go to peers the node asked to announce by
  `cmpctblock`. The node keeps three such peers. Each sent a block that became
  the tip. The node asks such a peer for the missing transactions when its
  `cmpctblock` arrives.
- The third request is kept for an outbound peer. An inbound peer takes it
  once an outbound peer holds a request for the block.
- Once a block is stored, the node clears every request for it. A reply that
  arrives later is dropped. Its sender isn't scored.
- A second or third peer is asked for the missing transactions alone. Its
  reply can fail to match the header. Its request then ends with no score. The
  node doesn't ask it for the full block. The older requests stand.
- The node can ask the sender of a `cmpctblock` for the full block. It now
  does so only when that sender holds a request for the block. Before, a block
  in flight from another peer drew such a request in two cases. The block had
  no more work than the tip. Or it was more than two blocks ahead of the tip.
- A second or third request adds no time to any peer's download timer. It
  ends when one timer has run since the block's opening request. The peer
  isn't scored. It stays connected. The peer holding the opening request is
  dropped at its own timer, as before. Peers that take a block's requests one
  after another and don't answer hold it for one timer, as one peer could
  before. The node then fetches the block as it fetches any other.
- A new inbound announcer doesn't take the seat of the last outbound one. It
  takes an inbound peer's seat.
- A malformed compact block scores 100 from any peer. Before, the node ignored
  one from a peer it didn't ask for the block.
- Initial block download is unchanged. The node gives no announcer seat during
  it. A block that no announcer sends by `cmpctblock` keeps its one request.

### Block assembly

A template now fills a standard lane and takes the rest at a bulk rate.

- `-blocklaneweight` (default 200,000) bounds the weight of transactions that
  pay less than the bulk rate.
- `-blockbulktxfee` (default 10 SOQ per kB) is the bulk rate. A transaction
  that pays it is bound by the block limits alone.
- `estimatefee` and `estimatesmartfee` answer no lower than the rate that
  enters the lane. The node reads that rate from a dry run of its own
  template selection.
- The node refuses to start on a malformed lane weight or bulk rate. It also
  refuses a bulk rate below `-blockmintxfee`. A bulk rate or floor above
  10,000 SOQ per kB is refused too.

A default 2.7.0 template takes a transaction heavier than the lane only at
the bulk rate. The wallet builds no transaction heavier than half the default
lane, 100,000 weight. Over that bound it chooses its coins again, largest
first. A send still over the bound is refused with `Transaction too large: it
is heavier than the wallet builds in one transaction`.
Send it in smaller parts.

`doc/pool-integration.md` describes both settings for a pool. The exchange
integration guide states the effect on a withdrawal and on a consolidation.

### The 2.7.0 release mark in the block version

Templates built by this release set bit 9 beside the bit 15 mark of 2.6.0. A
directly mined block reads `0x53518204`. A merge-mined block reads
`0x53518304`. A 2.6.x block reads `0x53518004` or `0x53518104`.

No header check reads bit 9. Bit 9 is the bit of the CSFS deployment. On
testnet, regtest and stagenet CSFS is active from height 0 with no
signalling. It never starts on mainnet. A block that carries the chain id
never counts as a version-bits signal.

A marked block shows that its template came from code carrying the mark.
Builds of `main` made between the mark's merge and this tag carry the mark
too. Those made before pull request 179 carry no height. The mark alone does
not confirm readiness for block 131,000. `activation_heights` on the node
behind a miner's templates confirms it.

Pool software that pins the version literal must take it from the template.
Version rolling is not supported on this chain.

### RPC

- `getblockchaininfo` and `/rest/chaininfo.json` carry `activation_heights`.
  It gives the height of each of the three deployments. A deployment with no
  height prints 2147483647.
- On regtest `-activationheight=<deployment>:<height>` sets a deployment's
  height. The three must end with one height. Other networks refuse the option.
- `createrawtransaction` takes a fourth argument `version` from 1 to 2. It
  builds a version 6 output once the deployment is active at the next block.
- The decoded script of a version 6 output shows its address.
- A refusal for an oversized push now reads `Push value size limit exceeded`.
  It read `unknown error` before.
- `getprivacystatus` and `getdecoyoutputs` refuse with error code -1 while
  the LATTICEBP deployment is not active. It is not scheduled on any network.
  Before this release each call read the whole chain first.
- `getprivacystatus` reads the deployment by height, as block validation
  does. When it answers, `latticebp_active` is true.
- `estimatefee` and `estimatesmartfee` never answer below `-blockmintxfee`.
  That floor is 0.01 SOQ per kB by default. With no estimate they now answer
  the floor. They answered -1 before. A client that read -1 often paid the
  relay fee of 0.001 SOQ per kB. A default template takes a transaction at
  that rate only in the space it keeps for priority. A node whose floor is
  zero still answers -1 when it has no estimate and the lane has room.
- `getblockchaininfo` now reports `verificationprogress` below 1 while a
  mainnet node syncs. The chain's transaction statistics are pinned at block
  92,364. With no new block, a synced node reads below 0.9995 only after
  about 3.4 hours. The wait grows longer as the chain grows.
- `getblockchaininfo` carries `headers_declined`. It counts the headers
  declined since the node started. `getpeerinfo` carries the same count for
  each peer.

### Wallet

- The wallet checks each unencrypted key record when it loads. A record
  that names one public key and holds another is refused. A record stored
  without its hash is refused when its private key does not produce its
  public key. Before this release both loaded, and a payment to such a key
  could be unspendable. Every record this wallet has written passes. A wallet
  with a refused record stops at start. `debug.log` then reads `Error reading
  wallet database: CPrivKey corrupt`. `-salvagewallet` writes a new wallet
  file without the record and keeps the old file as `wallet.<time>.bak`.
  An encrypted wallet already checked its keys at unlock.

### Peer-to-peer

- A node that reads its own nonce in an inbound version message drops that
  connection. The line `connected to self at <address>, disconnecting` is now
  in the `net` log category. `-debug=net` and `-debug=1` write it. Before,
  every such connection added the line to `debug.log`.
- The node writes a log line for some messages it refuses and does not
  score. These lines are now in the `net` log category. They cover a message
  header with errors and a wrong checksum. They cover a message that does not
  parse. They cover a `getblocktxn` or `getdata` request for a block the node
  does not serve. They cover an invalid header in a `headers` message or a
  compact block when the refusal adds no score. A refusal that adds a score
  keeps its line in `debug.log`. The text of each line is unchanged.
  `-debug=net` and `-debug=1` write them. Before, each such message added its
  line to `debug.log`. An operator who reads these lines sets `-debug=net`.
- The line `FAILED peer=` follows every message the node fails to process. It
  is now in the `net` category for all of them, a message that adds a score
  included. The line that states the score stays in `debug.log`.
- A message that fails to parse for any other reason now writes one line in
  the `net` category. Before, it wrote a block of seven lines to `debug.log`.
  It wrote the same block to standard error.
- A peer whose ban score reaches `-banscore` is now discouraged. The node
  disconnects it as before and no longer bans its address. The address goes
  into a filter held in memory. The filter keeps at least the last 50,000
  discouragements and takes about 540 kB. An address discouraged twice takes
  two entries. The node picks no discouraged address for its automatic
  outbound and feeler connections. `-addnode`, `-connect` and `-seednode`
  still connect to one. So do the `addnode` RPC and the GUI's peer dialog.
  The node accepts one inbound from a discouraged address while two or more
  inbound slots are free. When the slots fill, the node evicts that peer
  before the others it doesn't protect. About one other address in a million
  also matches the filter and is treated the same way. A discouraged address can
  reconnect while slots are free. An operator who wants a repeat offender kept
  out bans it with `setban`. `listbanned` no longer shows a misbehaving peer.
  It shows the bans set with `setban` or the GUI. It also shows the bans an
  earlier release wrote to `banlist.dat` until they expire. Those bans still
  refuse the address. An operator who wants them gone runs `clearbanned` after
  the upgrade. It also removes the bans set by hand. `clearbanned` and
  `setban remove` don't clear a discouraged address. A restart clears every
  discouraged address. `-bantime` now sets the default length of a manual ban
  only. The log line `BAN THRESHOLD EXCEEDED` now reads
  `DISCOURAGE THRESHOLD EXCEEDED`. Before, each misbehaving address was banned
  for 24 hours into a list with no cap. The node read the whole list at every
  connection.
- Each peer's queue of transactions to announce drains faster as it grows.
  A queue of 1,000 or more sends five more each pass for every thousand it
  holds, up to 1,000 a pass. Before, a pass sent 35 at most. A queued
  transaction that has left the mempool now leaves the queue at the next
  pass. Below 1,000 the node announces as before.

### Regtest

Regtest now has the CSV deployment active from genesis, as the other networks
do. Regtest blocks enforce BIP 68 sequence locks and BIP 113 median time past
from height 0. Before, neither applied to a regtest block. A regtest block
that holds a transaction whose sequence lock hasn't passed is now refused.

### Fixes

- `submitblock` could deadlock the node while a `getblocktemplate` call ran.
  Both calls then waited for good. The node stopped connecting and relaying
  blocks. A block passed to `submitblock` could fail to reach the network.
  Later RPC calls hung. Once the work queue was full, each new call was
  refused with HTTP 500 `Work queue depth exceeded`. Only killing the process ended it. Every earlier mainnet release has the
  fault. It reaches a node that serves `getblocktemplate` and takes blocks
  through `submitblock`. A pool on `getauxblock` or `createauxblock` and
  `submitauxblock` wasn't exposed. Those calls take a lock of their own.
  `submitblock` now runs one call at a time under a lock of its own too.
  PowerPool found and fixed the fault in pull request 215.
- Six functions computed a value through a step C++ leaves undefined. They
  include the SHA-256 and RIPEMD-160 write loops. Each now computes the same
  value without that step. No digest, verdict or address changes.
- `DisconnectBlock` took a block's token mint back before its burn. A block
  that minted and burned more than was outstanding could not be disconnected.
  It now takes the burn back first. Neither token is scheduled on mainnet.
- A reorganisation could meet a block that could not be disconnected. The
  node kept that block as its tip. It could not reach the chain of most work.
  It now stops there with an error. The mempool size limit also runs on that
  path.
- `MAX_MONEY` bounds one transaction and the supply has no cap. Several sums
  of amounts had no check that they fit the amount type. Block validation now
  refuses a block whose fees do not fit. The reason is
  `bad-blk-fees-overflow`. A block whose fees plus subsidy do not fit is
  refused as `bad-blk-reward-overflow`. The largest amount is
  92,233,720,368.54775807 SOQ. Fewer coins than that exist below block
  19,000,000. No block before it can reach either refusal. The check adds no
  limit below that amount and applies at every height. A block's token mint
  and burn totals get the same check on testnet, regtest and stagenet. Neither
  token is scheduled on mainnet. A coinbase is one
  transaction and pays 20 billion SOQ at most. The miner now leaves
  out a transaction whose fee would carry the coinbase past it. The mempool
  refuses a transaction whose inputs do not fit as
  `bad-txns-inputvalues-outofrange`. The fee totals the mempool keeps for a
  package stop at the largest amount. The fee delta of `prioritisetransaction`
  is held to 20 billion SOQ either way for one transaction. `getblockstats`
  reports the largest amount for `total_out` when a block's outputs sum past
  it.

### Release signing

Each node release from 2.7.0 on carries `SHA256SUMS.asc`. It is a detached
signature over `SHA256SUMS` made with the Soqucoin release key.

Verify the download

Download `SHA256SUMS`, `SHA256SUMS.asc` and the archive for your platform into
one folder. Import the Soqucoin release key and check the signature:

    curl -sSLO https://raw.githubusercontent.com/soqucoin/soqucoin/main/contrib/release-signing/release-key.asc
    gpg --import release-key.asc
    gpg --verify SHA256SUMS.asc SHA256SUMS

gpg must print "Good signature" and the primary key fingerprint
`6CB8525003694A4A1AC8434DAAA487B347D88593`. A warning that the key is not
certified with a trusted signature is expected. The fingerprint is what you
check. Then check the archive against `SHA256SUMS`:

    sha256sum -c --ignore-missing SHA256SUMS            # Linux
    shasum -a 256 -c --ignore-missing SHA256SUMS        # macOS

The archive's line must read OK.

### Build and packaging

- The version is 2.7.0 in `configure.ac`, `src/clientversion.h` and
  `doc/Doxyfile`.
- The macOS archives now carry the wallet. Their build makes Berkeley DB 5.3
  for it. The 2.6.1 macOS archives were built without the wallet. A macOS
  node now loads a wallet unless it runs with `-disablewallet`. The three
  wallet checks at start under "Upgrading" then apply to it. The Linux
  and Windows archives are built as the 2.6.1 archives were. The release page
  shows this file as its notes.

### Documentation

- The exchange integration guide gives three deposit tiers by value: 10, 30
  and 288 confirmations.
- `doc/ECDSA_ELIMINATION.md` states that the `secp256k1` library was removed.
- Stale comments and documents now match the code. The README and the desktop
  icons carry the new brand assets.
- `doc/specifications/STAGE_5_L2_SPECIFICATION.md` is the channel
  specification. A status banner at its top marks the document historical.
  `doc/specifications/CONSENSUS_COST_SPEC.md` is the cost specification. It
  carries a status banner at its channel subsection and at its CTV row.

Known limitations
-----------------

- Verification-cost budgeting for post-quantum signatures is defined but not
  enforced. The block weight limit and the sigop budget bound the verification
  work a block can demand. Peer limits and ban thresholds cover the rest. A fix
  is planned for a later release.
- The manual pages under `doc/man/` still describe an earlier release.

Credits
-------

Thanks to PowerPool for finding and fixing the `submitblock` deadlock.
Thanks to everyone who contributed to this release.
