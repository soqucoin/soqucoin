# DL — Witness-version fork class and the additive asset-rule posture

Status: ratified 2026-09-07. Applies to the mainnet genesis binary and every later release.

## 1. The rule

A release is a soft fork iff every block it accepts, the genesis binary also accepts. A release
may therefore **add** a rejection, and may never accept anything the genesis binary rejects.
Two corollaries decide everything below:

1. A consensus rule in the genesis binary that **rejects** a shape is a promise every later
   release must keep. An **exemption, skip or widening** that is dormant in the genesis binary
   and switches ON at activation is a loosening, i.e. a hard fork; an exemption the genesis
   binary applies may be dropped later, since dropping it only tightens.
2. So the genesis binary carries **no consensus behaviour keyed on a dormant feature's shape**
   unless that behaviour is one every later release will keep verbatim.

"Dormant in the binary" is necessary for a later flag-day activation to be a soft fork. It is not
sufficient. The *shape* of the dormant feature's rules decides the fork class, and a rule that
switches from reject to accept at activation is a hard fork however it is gated.

## 2. What was in the genesis candidate and what changed (2026-09)

| rule | where | class before | disposition |
|---|---|---|---|
| SOQ-I009 creation reservation: a block may not create an output of a dormant witness version | `validation.cpp` ConnectBlock | rejection relaxed at activation → **hard fork per version** | retired for every version except v2 |
| SOQ-ARCH-001: confidential (v4/v10) outputs rejected while SoquObscura dormant | ConnectBlock | same | retired |
| `bad-*-authority-not-active`: authority-shaped tx rejected while the asset deployment is dormant | `CheckInputs` | same (the activation release accepts the shape) | replaced by fall-through to ordinary per-input script verification |
| Undo mirrors for asset supply, authority outpoint, freeze registry and key images | `DisconnectBlock` | state corruption, not fork class: reversed ops ConnectBlock never applied | gated on the deployment exactly as ConnectBlock is |
| Asset/attestation opcodes inside a v6 script: `BAD_OPCODE` while the asset flag is clear, executed once set | `interpreter.cpp` v6 path | rejection relaxed at asset activation → hard fork for every asset activation after P2WSH-Dilithium | made unconditionally invalid inside v6 (opcodes are dispatched by witness version, never by script) |
| Coinbase asset bans (`bad-cb-usdsoq-asset`, `bad-cb-btcsoq-asset`) and dual-marker ban | `CheckTransaction` | rejections every release keeps | **kept**, coinbase USDSOQ ban extended to v10 and to the v5 authority marker (2026-09-08), matching the v9 ban; §4.4 authority transactions are ordinary transactions that spend a marker, never coinbases, so this is a rejection every activation release keeps |
| `HasDilithiumSignatures` (`bad-txns-requires-dilithium`): the LAST witness item of every non-coinbase input must begin `0x00`, with a whole-tx exemption when an `OP_5` output plus an authority-shaped witness is present | `CheckTransaction` via `primitives/transaction.cpp` | the check is a rejection every release keeps; the exemption is applied by the genesis binary (dropping it later only tightens) | **kept**; constrains every future witness layout (§4.8) |
| PAT attested set: v7/v8 two-item spends joined the set only when their deployment was active | `consensus/pat_attestation.cpp`, `ConnectBlock` commitment check | commitment became a function of activation state → genesis and upgraded nodes reject each other's commitments = **hard fork** | set fixed at v0/v1/v7/v8 for every height |
| Mempool marker-spend mirrors (`bad-*-marker-spend`) | `AcceptToMemoryPoolWorker` | policy, not fork class, but DoS(100) on a consensus-valid spend of a dormant marker | gated on the deployment like their ConnectBlock twins |
| Per-asset `nValue` conservation and per-asset fee filter | `CheckTxInputs`, ConnectBlock | rejections/accounting every release keeps | kept; satisfied trivially forever under §4 |
| Ex-nihilo mint exemption from conservation; authority script skip | `CheckTxInputs`, `CheckInputs` | gated on deployment active and authority initialised; never fire on mainnet in the genesis binary | kept dormant; **the activation release must delete both** (§4) |

Net posture of the genesis binary on mainnet: witness v3–v16 are creatable, anyone-can-spend at
consensus and non-standard until their deployment activates. Every `nValue` is plaintext SOQ.
The asset holding shapes v7/v8/v10 can only be created with `nValue == 0` (the unconditional
per-asset conservation rule and the coinbase bans); every other shape carries whatever SOQ it is
paid. v2 (PAT) is permanently unconstructable because its spend path binds neither the witness
program nor the sighash.

## 3. Per-version fork class after the change

| ver | owner | activation class | note |
|---|---|---|---|
| v0/v1 | Dilithium | active | base forms |
| v2 | PAT | n/a | not an output type; permanently unfundable |
| v3 | LatticeFold (retired) | soft, if ever revived with a sound verifier | creatable, anyone-can-spend |
| v4 | SoquObscura pool (confidential SOQ) | **soft**, provided the activation release follows §4 (shielded-pool value model) | |
| v5 / v7 | USDSOQ authority / holding | **soft**, provided the activation release follows §4 | |
| v6 | P2WSH-Dilithium | **soft**, provided the activation release follows §3a | spend binds `SHA256(witnessScript)` to the program and the sighash inside the script. The version runs three deployments, `P2WSH_DILITHIUM` (the gate), `DILITHIUM_KEYHASH` and `V6_CONTROLFLOW`. ⛔ The last two are NOT separable from the gate in time: CDKH (pops 3 when set, NOP7 when clear) and V6_CONTROLFLOW (its opcodes do nothing when clear) each change the stack depth between states, so a script that fails the clean-stack check while one of them is dormant passes once it activates. A later activation of either is a LOOSENING, so the three activate in one flag-day, block 131,000 on mainnet: `witness_version_allocation_tests::v6_swap_deployments_activate_together` enforces that on the compiled parameters, and a node whose three heights differ refuses to start (`WitnessV6ActivationHeightsAgree`, `init.cpp`). `OP_CHECKTEMPLATEVERIFY` and `OP_CHECKSIGFROMSTACK` are outside the version's opcode set, and its key-hash check refuses an anyprevout hash type, each in every state of `ctv`, `apo` and `csfs`: no verdict of the version depends on the three (`witness_v6_narrowing_tests`). See §3a |
| v8 / v9 | BTCSOQ holding / authority | **soft**, provided the activation release follows §4 | |
| v10 | confidential USDSOQ | **soft**, provided the activation release follows §4 | the USDSOQ-gated backstop `bad-txns-usdsoq-confidential-not-active` stays: it is a tightening |
| v11 | key-hash and covenant script, gated by `ctv`, `apo` and `csfs` | **soft**: on this version each of the three activations only refuses | `OP_11 <SHA256(sub-version byte ‖ script)>`. Dormant while the three deployments are inactive, and so creatable, anyone-can-spend and non-standard; it runs when any one of them is active (`IsWitnessV11Active`, `script/interpreter.h`). Inside a running version no byte has a no-op state. `OP_CHECKTEMPLATEVERIFY` and `OP_CHECKSIGFROMSTACK` are reserved bytes while their own deployment is inactive, as `0xbb` to `0xef` are in every state, and a script that holds a reserved byte in any branch is not evaluated: its input succeeds in a block and is refused at relay. The same holds for a committed item whose first byte is not `0xc0`. A key-hash check on a key item whose type byte is not `0x00` passes in a block after the hash comparison and is refused at relay. A release that later defines a reserved byte, a sub-version or a key type therefore only refuses spends that succeeded before it, and a spend valid with a set of the three deployments active is valid with every subset (`witness_v11_script_tests`, `witness_v11_chain_tests`). No verdict of witness v6 depends on the three, so §3a's sequencing rule does not cover them. |
| v12–v16 | unallocated | soft for any future version whose rules are additive | allocation-time review applies §1 |

### 3a. Anyprevout hash types, and the activation-sequencing rule (bead mpu9, ruled 2026-09-08; witness v6 narrowed, ruled 2026-11-03)

D1 found that `DEPLOYMENT_APO` gated SIGHASH_ANYPREVOUT at consensus on the v1/v7/v8 single-key
path, so activating it would relax a rejection = hard fork. Option (a) was ruled and is
implemented:

* **The single-key path (v0/v1, and the v7/v8 holding shapes) rejects APO hashtypes
  UNCONDITIONALLY** (`interpreter.cpp`, `IsAPOSigHashType` at the VerifyScript call site). v1 is
  active from genesis, so the genesis binary rejects those spends and every later release must
  keep rejecting them. `DEPLOYMENT_APO` can no longer open this path, so the trap cannot be
  sprung by scheduling a height.
* **Witness v6 rejects them too, in every state of the deployment.** The handler of
  `OP_CHECKDILITHIUMKEYHASH` refuses a signature whose hash type is `0x41` or `0x42`, with or
  without `ANYONECANPAY`, before a message is computed. The version's opcode set leaves out
  `OP_CHECKTEMPLATEVERIFY` and `OP_CHECKSIGFROMSTACK`, so a v6 script that holds either byte is
  refused before it runs. No verdict of a v6 spend depends on `ctv`, `apo` or `csfs`, and v11
  defines no key type for an anyprevout signature. A v6 output cannot be spent through any of
  the three forms. Of the transactions `src/stagenet-eltoo.cpp` builds, the update signed
  `0x42` is refused. The cooperative close signed `SIGHASH_ALL` passes its script check, and
  its one input is an output of the update, which no block holds. The sigop count of
  a v6 input charges an `OP_CHECKSIGFROMSTACK` byte while `csfs` is active, as it did before
  this rule. A script that holds the byte is refused in both states, so the count of a spend
  that verifies is the same in both.
* **One exception, by block hash.** Stagenet ran the earlier rule, under which the v6 key-hash
  check accepted an anyprevout signature while `apo` was active, and two of its blocks, at
  heights 1057 and 1064, hold such a spend. `Consensus::Params::witnessV6AnyprevoutHistoryBlocks`
  names the two by hash. `ConnectBlock` sets `SCRIPT_VERIFY_V6_ANYPREVOUT_HISTORY` for a block
  on the list and for no other, so that chain validates from genesis. The list is empty on
  every other network, and the mempool never sets the flag.

⛔ **SEQUENCING IS PART OF THE FORK CLASS. This is a rule on the activation coordination.**
`DEPLOYMENT_P2WSH_DILITHIUM`, `DEPLOYMENT_DILITHIUM_KEYHASH` and `DEPLOYMENT_V6_CONTROLFLOW`
MUST activate in the SAME flag-day. Measured against the genesis
binary a combined activation is a soft fork, because a dormant v6 output is anyone-can-spend and
the genesis binary accepts any v6 script. Activating the key-hash check or the control-flow set
LATER is a loosening measured against the intermediate release: between the two heights a v6
script that uses the dormant opcodes fails the clean-stack check, and after the second height
it passes, which splits every node running the release in between. The atomic-swap stack of v6
(the version gate, CDKH, V6_CONTROLFLOW) therefore activates as ONE flag-day. `ctv`, `apo` and
`csfs` are outside this rule: on v11 each of the three activations only refuses (§3, the v11
row).

Pinned by `apo_hashtype_gate_tests` (the single-key path rejects APO *with the deployment
active*, with an ordinary-hashtype spend as the positive control), by
`witness_v6_narrowing_tests` (the refusals in v6 in every state of the three flags, the history
list and its one writer) and by
`witness_version_allocation_tests::v6_swap_deployments_activate_together`.

## 4. The additive asset-rule design the activation releases must follow

The genesis binary makes activation *possible* as a soft fork. The activation release makes it
*actual* only if every rule it adds is a rejection. Concretely:

1. **Asset amounts live outside `nValue`.** Every v7/v8/v10 output carries `nValue = 0`. The
   asset amount is committed in a per-transaction ledger output (`OP_RETURN`, tag, version,
   `(vout, amount)` pairs) that old nodes ignore and new nodes parse. An asset output without a
   ledger entry has amount 0. Pre-activation asset-shaped outputs have amount 0 by definition.
2. **SOQ conservation stays asset-blind.** `in ≥ out` and `fee = in − out` over every output.
   The genesis binary's per-asset conservation and fee-filter rules only ever see zeros for
   asset outputs and are therefore satisfied trivially forever; they are not relaxed, and they
   need not be.
3. **Asset conservation is an added rule** over ledger amounts, with an outpoint-keyed asset
   index in the coins database (no wire-format change). Mint and burn are additional checks that
   permit a ledger imbalance iff the authority check passes; they are never exemptions from (2).
4. **Authority verification is additive.** The authority transaction's fee input is an ordinary
   v1 spend with an ordinary signature; the M-of-N ML-DSA-44 signatures ride in the witness of
   the v5/v9 marker input it spends (the authority UTXO chain). The genesis binary sees that
   marker spend as anyone-can-spend; the activation release requires the M-of-N. **The
   whole-transaction script-verification skip and the conservation exemption in the genesis
   binary must be deleted by the activation release**; inheriting either would accept
   transactions the genesis binary rejects.
5. **Every asset rule is gated on its deployment and only ever rejects.** Freeze is a rejection
   of spends of listed outpoints. Coinbase and dual-marker bans are rejections. Nothing keyed on
   a shape may exempt, skip, widen, or change how SOQ value is counted.
6. **SoquObscura uses the shielded-pool model.** Shielding pays visible SOQ into pool outputs,
   unshielding spends them back to visible SOQ, and only the notes inside the pool (commitments
   that are not UTXOs) hide amounts and links. Every UTXO's `nValue`, including every pool
   output's, stays plaintext, so no conservation rule changes. SOQ conservation holds publicly
   at every pool boundary. Per-output hidden amounts in `nValue` on the base layer cannot be a
   soft fork on any UTXO chain.
7. **UTXO_COST**, when scheduled, exempts zero-value asset outputs as it already exempts the
   authority markers. It is dormant in the genesis binary, so any version of it is a tightening.
8. **Witness layout constraint from `HasDilithiumSignatures`.** The genesis binary rejects any
   non-coinbase transaction whose input witness does not END with a `0x00`-prefixed item, unless
   the `OP_5`-marker exemption applies (which the activation release deletes with the script
   skip). Every future layout must satisfy it: the authority M-of-N witness on a v5/v9 marker
   input must end with a `0x00`-prefixed item (for example a `0x00`-prefixed authority set), and
   a pool-spend witness for SoquObscura must end with a `0x00`-prefixed item rather than a bare
   commitment.

   **What the last item binds in witness v6.** A v6 witness is the satisfaction items, the
   witnessScript and a last item, the trailer. Consensus reads the trailer's first byte and
   nothing more: no opcode reads the item, no signature covers it and no consensus rule holds
   its length. A trailer of another length therefore gives the same transaction id another size.
   Relay holds the trailer to one form while v6 is active: `0x00` and 1,312 bytes, 1,313 in
   all, the form the builders send (`IsWitnessStandard` in `policy.cpp`, the length from
   `STANDARD_V6_PUBKEY_SIZE` in `policy.h`). The rule is relay's alone. A block may carry a v6
   trailer of any length that begins `0x00`, and no rule reads the 1,312 bytes after the first.
   Witness v11 differs for a script this release evaluates: consensus holds the trailer of
   such a spend to the one byte `0x00` (`interpreter.cpp`). A v11 spend that leaves through
   an upgrade hook, a sub-version this release does not define or a script with a reserved
   byte, is outside that rule. Pinned by `v6_trailer_relay_tests` and by
   `qa/rpc-tests/v6-trailer-relay.py`.

## 5. Why the retired rules existed, and what bounds the hazard now

SOQ-I009 (2026-08-24) closed two hazards: fund-and-sweep of a dormant shape, and asset markers
buying consensus exemptions while the verifier was dormant. The second is closed at its source:
every exemption is gated on the deployment being active *and* the authority initialised, so the
shape alone buys nothing, and the activation release deletes the exemptions outright. The first
is bounded and stays open, exactly as it is on Bitcoin: dormant-version outputs are non-standard
(`policy.cpp`, mask from `NextBlockWitnessVersionMask`), no wallet or RPC path builds an output
from an address of a dormant witness version, and a stock miner builds blocks from its mempool.
The address bound has two parts. `DecodeDestination` decodes witness v1 only (`utiladdress.cpp`),
and it is the only Bech32m decoder the wallet's send paths and the mining payout address call.
`createrawtransaction` also reads a witness v6 address (`DecodeWitnessV6Address`) and builds
its `OP_6` output only when the v6 deployment is active at the next block height, the condition
under which the relay mask accepts that output; in every other state it refuses with an error
that names the height (`rpc/rawtransaction.cpp`). The decoded-script
output of the RPCs shows an address for a witness v6 output (`ScriptPubKeyToJSON`,
`rpc/rawtransaction.cpp`); `DecodeDestination` refuses that string.

Where relay requires standardness, as on mainnet and stagenet (`fRequireStandard`,
`chainparams.cpp`), three relay rules read one mask of the next block
(`NextBlockWitnessVersionMask`, `validation.cpp`). An output of a dormant version is non-standard
(`IsStandard`). A spend of an output of a dormant version is refused, whatever its witness
(`SpendsDormantWitnessProgram`, `policy.cpp`), so no spend accepted in the dormant state waits in a
mempool when the version begins. The reason is `dormant-witness-version`, with no score for the
peer, unless an earlier check of the transaction refuses it first; a transaction whose one input has
no witness and an empty scriptSig is one such case (`CheckTransaction`,
`bad-txns-requires-dilithium`). The rule reads the output each input spends, and neither the witness
nor the scriptSig of the input: where the earlier checks pass a transaction, a spend of a dormant
output gets the reason whether or not the input carries a witness, and whatever the transaction's
other inputs are. After the tip has moved back, the
mempool removes, with its descendants, each transaction that has an output the mask of the new next
block refuses (`RemoveOutputsOfDormantWitnessVersions`, `validation.cpp`), so a witness v6 output
accepted while the next block was at or above the activation height is not mined below that height
from the mempool of a node with these rules. The removal runs wherever a block was disconnected with
the mempool in use, the returns on which a reorganisation or `invalidateblock` stops part way among
them (`ActivateBestChainStep`, `InvalidateBlock`). On those returns `removeForReorg` runs before it
only when the coins view is the tip's: after a failed write of the chain state the view is one block
from the tip, the node has asked for its shutdown, and what `removeForReorg` would take stays. It
keeps a spend of a confirmed output that it accepted under the version's rules: a block below the
height takes that spend with nothing read, and a block from the height takes it under the rules it
was checked with. `relay_dormant_witness_version_tests` holds each rule on a mined chain.

The three are relay policy. A block below the activation height that creates such an output or
holds such a spend is valid, so reaching the anyone-can-spend window takes raw construction
plus a miner whose node does not apply them, by its own policy or because it runs a release
without them. That state is bounded by the height of the tip, since every block at or above
the activation height runs the committed script, and by the reorganisation depth limit, since
a node refuses a header whose branch leaves its active chain `nMaxReorgDepth` or more blocks
below its tip (`ContextualCheckBlockHeader`, `bad-fork-beyond-finality`; skipped during
initial block download, and off where the constant is 0, as on regtest). The only funds at
risk are those paid into the output. Where standardness is not required, as on testnet and
regtest, none of the three applies.

Residual, tracked separately: the USDSOQ bootstrap in `ConnectBlock` selects its authority
input by SHAPE — any `OP_5 <32>` prevout, while the tracked outpoint is null — and does not
require the program to equal `ComputeAuthorityKeyHash`. BTCSOQ does not have this shape: its
bootstrap pins the authority input to index 0 and signs against the tx's own new v9 marker
output. Neither is exploitable without the authority keyset, since a bootstrap still verifies
M-of-N ML-DSA-44 against the configured keys. The coinbase bans are defence in depth rather
than the closure of a live hole: `ContextualCheckBlock` already rejects any coinbase output that
is not `OP_1 <32>` or `OP_RETURN` with `bad-cb-output-type`, on every network except regtest,
above height 0, and has done since 2025-11-21. On regtest the `CheckTransaction` bans are the
only such rule. An ordinary transaction can still create a marker by paying its own SOQ into it,
which is the route that matters. Pinning the USDSOQ fallback is a tightening, so it is safe to add in the release that
schedules USDSOQ, alongside the keyset.

Tests: `witness_version_reservation_tests` (creation posture, the steal, relay refusal,
activation-tightens, the value premise on both paths, reorg over dormant shapes, the coinbase
marker bans for v5 and v9), `v6_asset_opcode_ban_tests`, `authority_skip_gate_tests`,
`usdsoq_v10_reject_path_tests`, `witness_v11_script_tests` and `witness_v11_chain_tests` (the
dormant state, the three upgrade hooks in a block and at relay, the eight combinations of the
three deployments).
