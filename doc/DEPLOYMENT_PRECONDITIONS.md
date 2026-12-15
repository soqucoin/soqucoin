# Per-deployment activation preconditions

**Status:** working document. Bead `x7hb` asked for exactly this and said why:

> the freeze needs to ship alongside a written per-deployment precondition list —
> what must be true before THIS deployment may be activated — rather than the
> current situation where that constraint is restated in five separate beads and
> depends on whoever is holding the pen remembering it.

**What this is.** One row per consensus deployment: its state in the genesis
binary, what it gates, and the conditions that must ALL be true before anyone
sets an activation height for it. It is the checklist a reviewer, an auditor or a
future maintainer reads instead of reconstructing the answer from beads.

**What this is not.** It is not a schedule. One height is set: mainnet block
131,000 for the three deployments of witness v6. No other deployment here has a
height, and the absence of one is deliberate.

---

## The rules that apply to every deployment

These come from bead `9iu` (the flag-day runbook) and from the fund-loss path
closed by commit `b4b8fddab`. They are preconditions in their own right: a
feature that satisfies its own row and violates one of these is **not** ready.

1. **Activation is by scheduled HEIGHT, not BIP9 signalling.** Soqucoin is
   merge-mined and AuxPoW occupies the version high bits, so there is no
   signalling constituency. Activation is `DeploymentActiveAtHeight` in
   `ConnectBlock`, mirrored in the mempool.

2. **Every consensus node must run a binary that knows the height BEFORE that
   block arrives.** That means all `soqucoind` instances — broadcast, services,
   relayers — and every merge-mining pool node. A node on an older binary does
   not enforce the new rule and forks off at the activation block. Set the height
   far enough ahead to guarantee 100% fleet coverage plus buffer.

3. **One feature at a time, and only after its audit scope clears.** Never
   batch-activate. `NOT_SCHEDULED` stays until the relevant Halborn Phase 2 scope
   signs off on that specific feature.

   ⛔ **ONE EXCEPTION, AND IT IS MANDATORY: the three deployments of witness
   v6.** `DEPLOYMENT_P2WSH_DILITHIUM`,
   `DEPLOYMENT_DILITHIUM_KEYHASH` and `DEPLOYMENT_V6_CONTROLFLOW` MUST activate
   at the SAME height, in one flag-day. Splitting them is a hard fork, and the
   mechanism is stack arity:
   `OP_CHECKDILITHIUMKEYHASH`, and among the control-flow opcodes `OP_IF`,
   `OP_NOTIF`, `OP_DROP`, `OP_SIZE`, `OP_EQUAL` and `OP_EQUALVERIFY`, change the
   stack depth between their clear and set states (`OP_CHECKLOCKTIMEVERIFY`,
   `OP_CHECKSEQUENCEVERIFY`, `OP_SHA256`, `OP_ELSE` and `OP_ENDIF` leave it
   unchanged), so a v6 script that fails the
   clean-stack check while one of them is dormant PASSES once it activates.

   `DEPLOYMENT_P2WSH_DILITHIUM` is the version gate itself, and the baseline the
   other two are measured against.
   `witness_version_allocation_tests::v6_swap_deployments_activate_together`
   enforces the one height on every consensus tier, and a node whose three
   heights differ in any tier refuses to start
   (`WitnessV6ActivationHeightsAgree`, `init.cpp`). On mainnet the height is
   block 131,000.

   A later activation of either of the two is a loosening measured against the
   intermediate release, and it splits every node running that release. Measured
   against the genesis binary the combined activation is a soft fork, because a
   dormant v6 output is anyone-can-spend. The three are therefore reviewed as
   one scope and scheduled together.

   **The review behind the height of the three.** The height was set on the
   project's own review of the witness v6 stack and on the tests in this tree.
   No external audit has covered witness v6. The Halborn Phase 2 condition of
   this rule holds for every other deployment on this page.

   `DEPLOYMENT_CTV`, `DEPLOYMENT_APO` and `DEPLOYMENT_CSFS` are outside this
   exception. No verdict of witness v6 depends on them. They gate witness v11, where each
   activation only refuses. Rationale and the per-opcode arity trace:
   `doc/specifications/WITNESS_VERSION_FORK_CLASS.md` §3a and the v6 and v11
   rows of §3.

4. **Relay policy must move in lockstep with consensus, never ahead of it.** A
   gated witness version is anyone-can-spend until its deployment activates. If
   relay policy also calls it standard, the pair is not a safe failure, it is a
   fund-loss path: the output relays, confirms, and then anybody may spend it.
   That shipped for v5–v9 and was closed by replacing the carve-out list with an
   activation mask that defaults to zero. **Precondition: the standardness mask
   for this version derives from the same deployment state `ConnectBlock`
   enforces.** Do not hand-add a version to a carve-out list.

5. **Post-activation verification is part of the activation, not follow-up.**
   After the height passes: confirm every node agrees on tip, and confirm the
   feature actually engages — for example that a newly created output of that
   type is no longer anyone-can-spend.

   ⛔ **The first test written for any new output or script type is: create one,
   fund it, mine it, and TRY TO STEAL IT.** Unit-testing a verifier proves what
   it computes, never what it *authorizes*. This is not a style preference — it
   is the control that failed. `DL-PAT-REMEDIATION.md` prescribed exactly this
   test for witness v2 and it was never written, which is the direct reason a
   fund-loss defect (bead `pat-v2-anyone-can-spend-ae6u`) survived a full L1
   audit: every PAT test asserted the proof arithmetic, and none asserted that a
   stranger could not spend the output. A verifier-only test suite is green in
   precisely the case that loses the money. The test belongs in
   `witness_version_reservation_tests.cpp`, must drive a real block through
   `ConnectBlock`, and must be shown to fail against the pre-fix rule.

6. **A rollback posture must be written down BEFORE the height is set.** A
   soft-fork cannot be cleanly un-activated without coordination.

7. **⛔ Adding a verifier where one did not exist is a RELAXATION.** Several rows
   below ship a dispatch that fails closed. Replacing that reject with real
   verification makes previously invalid spends valid, so it is only safe inside
   a coordinated flag-day upgrade — which is why the scaffolding must be present
   in the genesis binary (Gate 0 ruling, bead `r0vn`). Never satisfy a row by
   deleting the dispatch.

---

## Active from genesis

These are live on mainnet at block 0. Their preconditions are **launch**
preconditions, not activation preconditions.

### `DEPLOYMENT_CSV`, `DEPLOYMENT_SEGWIT` — `ALWAYS_ACTIVE`
Historical Bitcoin deployments. Nothing outstanding.

⚠️ **SegWit being active from genesis is load-bearing for everything else.** If
it were not, every witness-dispatched feature (USDSOQ v5/v7, SoquObscura v4/v10,
P2WSH-Dilithium, v6) would never execute even once height-activated. Confirm the
launch binary carries the `g7c` fix (`7117c22f9`).

### `DEPLOYMENT_CHECKPATAGG` (bit 3) — `ALWAYS_ACTIVE`
PAT, the Practical **Attestation** Technique: Dilithium batch attestation via
`OP_CHECKPATAGG`.

⛔ **This deployment no longer means "witness v2 outputs are allowed."** Ruled
2026-08-31: PAT's attestation is block metadata — a commitment in the coinbase,
validated in `ConnectBlock` — and not an output type. **Witness v2 is
permanently unfundable at consensus, unconditionally and not gated on this
deployment** (the v2 creation rule in `ConnectBlock`). Read the flag as "the
PAT commitment rules are in force", never as a witness-version gate.

The creation rule reads the 34-byte form, `OP_2` and a 32-byte push, at every
height. From the height of the three witness v6 deployments it also reads every
other encoding of a v2 output: `OP_2` followed by one push of 2 to 40 bytes and
nothing after it, written with any push opcode
(`CScript::IsWitnessV2OutputOfAnyEncoding`). Below that height a block could
hold such an output, and no spend of it could verify. A script that starts with
`OP_2` in another form is not a v2 output. A bare 2-of-n multisig is one such
script.

The reason is recorded because it is counter-intuitive: the v2 spend path binds
neither the witness program nor the sighash, and PAT by design verifies no
signature — only the internal consistency of witness-supplied 32-byte tuples. So
any v2 output that ever confirmed would be spendable by anybody. That is not a
binding bug to fix: PAT stores 32-byte commitments, and a commitment cannot
verify a signature, which is information-theoretic. Unfundability is therefore
the control, and it must not be re-openable by flipping a deployment. Pinned by
`pat_v2_unfundable_tests.cpp` and `witness_version_reservation_tests.cpp`.

**This is the only Soqucoin-specific consensus cryptography live at launch, so it
carries the launch risk the others defer.**

- ✅ Covered by Halborn Phase 1 (the L1/PQ engagement, 30 findings, all
  remediated). Scope included the PAT batch-verification primitive.
- ✅ Its verdicts are now inside the consensus digest, with valid proofs at
  n=1..4 executed through the opcode and a tampered proof required to reject
  (bead `71z6`). Before 2026-08-27 the digest reached no PAT cryptography at all.
- ☐ **Cross-build evidence.** Run `contrib/f4-digest-sweep.sh` and record that
  every optimisation level produces one digest. This is the F4 check, and it was
  not meaningful for the script path until the coverage fix landed.
- ☐ **Naming fix owed before the audit.** `consensus.h:36` mislabels PAT as
  *Aggregation* where the technique is *Attestation* (bead `uv58`). ⚠️ PAT
  verifies no signatures **by design** — two separate false P1 escalations have
  been filed against it by readers who did not check the design intent first.
  Read the patent and the headers before reporting anything here as a defect.

---

## Withdrawn — not to be activated

### `DEPLOYMENT_LATTICEFOLD` (bit 28) — `nStartTime=0 / nTimeout=0`
Terminal `THRESHOLD_FAILED`. `OP_CHECKFOLDPROOF` and witness v3. Deprecated: the
opcode remains in the tree behind a deployment that does not activate on any
network. Its successor for confidential assets and succinct proofs is SoquObscura
(`DEPLOYMENT_SOQUOBSCURA`, `NOT_SCHEDULED` on every network, subject to the second
external audit phase before any activation).

Withdrawn from launch consensus because the verifier reads its statement fields
from the untrusted proof blob and every algebraic check is homogeneous in the
witness, so an all-zero witness carrying a recomputed Fiat-Shamir seed verifies.
A proof with no valid Dilithium signature therefore passes.

**Preconditions to ever reactivate — all three, not any:**
1. A real prover exists. There has never been one.
2. The statement is anchored to a commitment fixed **outside** the proof.
3. Re-audit. Halborn finding 7.3 was remediated and signed off SOLVED, and the
   zero-witness class **survived that remediation** (bead `quwp`) because the fix
   was scoped to external binding. A sign-off on one class is not a sign-off on
   the defect.

⛔ While inactive, witness v3 must stay relay-nonstandard via the BIP141 s4
future-witness rejection. Do **not** add `OP_3` to the v5–v9 carve-outs.

Guard: `latticefold_tests.cpp::mainnet_latticefold_deployment_never_active`.

---

## Post-launch with machinery: scheduled or activation candidates

On mainnet all of these are `nStartTime=0 / nTimeout=0`, and each holds
`nActivationHeight = NOT_SCHEDULED` except the three witness v6 deployments
(`DEPLOYMENT_P2WSH_DILITHIUM`, `DEPLOYMENT_V6_CONTROLFLOW` and
`DEPLOYMENT_DILITHIUM_KEYHASH`), which hold block 131000. On testnet, regtest
and stagenet each is `ALWAYS_ACTIVE` with `nActivationHeight = 0`, except
`DEPLOYMENT_SOQUOBSCURA`, which is `nStartTime=0 / nTimeout=0` and
`NOT_SCHEDULED` on all four networks.

### `DEPLOYMENT_SOQUOBSCURA` (bit 5)
Confidential transactions. Gates witness v4 (confidential SOQ) and, compounded
with `DEPLOYMENT_USDSOQ`, witness v10 (confidential USDSOQ).

Both dispatches currently **fail closed** when active, because no confidential
verifier ships. v10 has done so since FC4; v4 joined it in
`consensus: stop routing the v4 range proof to an unsound verifier`.

**Preconditions:**
1. ☐ **A verifier that binds the amount.** The in-tree `LatticeRangeProofV2` does
   not: Check 4 compares a prover-supplied value against a homogeneous relation,
   so `(0,0,0)` with an honest seed passes. Seeding the generators from
   `consensus.latticeBPSeed` is **necessary but not sufficient** (bead `uv34`,
   SOQ-I011). The replacement is the extracted LaZer subset.
2. ☐ **All 18 degenerate-witness vectors reject.** Three mutation classes across
   six honest bases; two of the three are **non-zero**, so a reject-if-all-zeros
   patch cannot satisfy them. ⛔ The deliberate failures in
   `soquobscura_degenerate_witness_tests.cpp` must never be patched at the symptom.
3. ☐ **Halborn Phase 2 clearance** for the confidential layer. Per bead `uv58` the
   audit cannot start until the layer is code-complete and wired: "Halborn gets
   the FINISHED layer."
4. ☐ **If the flag-2 pack aggregate is in scope: the portable LaBRADOR port**
   (bead `bx46`). `validation.cpp:4987` puts `VerifyBlockAggregate` on the
   `ConnectBlock` path and the archive requires AVX-512 by ratified decision D1.
   6 of 8 fleet nodes have none, and a node without it rejects the block — no DoS
   score, correctly, but it still stalls. **A hardware feature must not become a
   de facto consensus requirement.**
5. ☐ **Amount privacy must be true before it is claimed.** A v4/v10 output still
   carries its amount in cleartext `nValue` (bead `sh2u`). Public copy has been
   corrected to say "research direction, not yet available"; do not re-claim
   amount privacy on activation unless this is actually fixed.

Guard: `witness_version_allocation_tests::soquobscura_must_stay_dormant_on_every_network`.

### `DEPLOYMENT_USDSOQ` (bit 6)
Stablecoin authority opcodes, witness v5 (authority) and v7 (holdings).

**Preconditions:**
1. ☐ Halborn Phase 2 clearance for the USDSOQ layer.
2. ☐ Per-asset value conservation enforced in `ConnectBlock` **and** mirrored in
   the mempool. Policy-equals-consensus on both the input and output side; the
   output side was the `b4b8fddab` fix.
3. ☐ The authority registry and rotation path reviewed as part of that scope.
4. ⛔ Activating USDSOQ alone does **not** enable confidential USDSOQ. Witness v10
   is compound-gated on USDSOQ **and** SOQUOBSCURA, and fails closed when both are
   active. Activating both without satisfying the SoquObscura row above turns a
   fail-closed reject into a live confidential path with no verifier.
5. ☑ **Not an attestation change** (amended 2026-09-07). The PAT attested set
   is fixed at v0/v1/v7/v8 for every height (`doc/PAT_BLOCK_ATTESTATION.md` §2,
   Decision 1 as amended), so this activation does not change any node's
   recomputed block attestation. The earlier "joins at this height" rule was
   removed with the additive-asset genesis door because an activation-dependent
   attested set is a hard fork.

### `DEPLOYMENT_BTCSOQ` (bit 14)
Bitcoin-backed consensus asset, witness v8 (holding) and v9 (authority).

**Preconditions:**
1. ☐ The v8/v9 history sweep gate (bead `uen6.2`) run against the target network.
2. ☐ Reorg and release hardening cluster closed (bead `1g6`) — notably that
   `attemptRelease` re-verifies the deposit before paying.
3. ☐ Bridge-side validator signatures actually verified. `mint_from_deposit`
   currently counts set membership and never checks the signature bytes, and the
   field is 64-byte Ed25519-shaped, which cannot carry ML-DSA-44 (bead `23q1`).
   ⛔ This violates the standing rule: ML-DSA-44 only in the bridge signing path.
4. ☐ Halborn Phase 2 clearance for the BTCSOQ layer.
5. ☑ **Not an attestation change** (amended 2026-09-07). Same as the USDSOQ
   row: the attested set is fixed at v0/v1/v7/v8, so v8 is attested at every
   height and this activation leaves every node's recomputed attestation
   unchanged.

### `DEPLOYMENT_CTV` (bit 7), `DEPLOYMENT_APO` (bit 8), `DEPLOYMENT_CSFS` (bit 9)
The three deployments of witness v11. The version runs when any one of them is
active; inside it `ctv` defines `OP_CHECKTEMPLATEVERIFY` (BIP 119) and `csfs`
defines `OP_CHECKSIGFROMSTACK` (BIP 348). `apo` defines no hash type: no
witness version takes `SIGHASH_ANYPREVOUT` (BIP 118), outside the two stagenet
blocks of the history list (`WITNESS_VERSION_FORK_CLASS.md` §3a).

**Preconditions:**
1. ☐ Halborn Phase 2 covenant scope cleared. Groundwork exists in
   `DL-COVENANT-ADVERSARIAL-AUDIT.md` and `DL-COVENANT-POST-AUDIT-HARDENING.md`.
2. ☐ APO specifically: the refusal of the anyprevout hash types must stay
   pinned on every path (`apo_hashtype_gate_tests.cpp`,
   `witness_v6_narrowing_tests.cpp`), so that activating `apo` makes no path
   accept one.
3. ☐ The three gate witness v11, and no verdict of witness v6 depends on them
   (`WITNESS_VERSION_FORK_CLASS.md` §3, the v11 row, and §3a). They are outside
   the witness v6 exception to rule 3: on v11 each activation only refuses, so
   none of them has to share a height with `DEPLOYMENT_P2WSH_DILITHIUM`,
   `DEPLOYMENT_DILITHIUM_KEYHASH` and `DEPLOYMENT_V6_CONTROLFLOW`. They are
   three separate audit decisions.

### `DEPLOYMENT_P2WSH_DILITHIUM` (bit 10)
Witness v6: P2WSH with Dilithium. Script execution held to the witness v6
opcode set (`IsWitnessV6ScriptOpcode`, `src/script/interpreter.cpp`): pushes,
the key-hash check, the four conditionals, `OP_DROP`, `OP_SIZE`, `OP_EQUAL`,
`OP_EQUALVERIFY`, `OP_SHA256` and the two timelock opcodes, which are the forms
of the atomic swap, and with them `OP_CAT` and the nine restored byte and
arithmetic opcodes.

**Preconditions:**
1. **An audit: the project's own; no external audit.** `b4b8fddab` named an
   audit as a condition beyond the deployment being inactive. The height was set
   on the project's own review of the witness v6 stack and on the tests in this
   tree. No external audit has covered witness v6, and none is scheduled.
2. ☐ ⛔ The witness-version allocation must be re-derived from `interpreter.cpp`
   before any adjacent version is allocated. A v6 collision with P2WSH-Dilithium
   was green in CI once already and forced a reallocation to v10. Never derive
   the free list from a document.
3. **The review's scope includes every opcode reachable from `EvalScript`,
   beyond the covenant set.** A v6 witnessScript executes with the live flag
   set, and `SCRIPT_VERIFY_PAT` is always on. `VerifyScript` refuses a v6
   witnessScript that holds `OP_CHECKPATAGG`, an asset opcode or a proof opcode
   (`SCRIPT_ERR_BAD_OPCODE`), and any other opcode outside
   `IsWitnessV6ScriptOpcode` (`SCRIPT_ERR_DISALLOWED_OPCODE`), before
   `EvalScript` runs; `v6_witness_script_opcode_set_tests` pins it. Without that
   walk, a witnessScript of `OP_CHECKPATAGG` would verify attacker-supplied
   self-consistent tuples and succeed: an anyone-can-spend contract. The funder
   chooses the script, so that case is self-inflicted in the same class as
   funding `OP_TRUE`, and it steals from nobody. It is recorded here because
   the v6 activation review must
   treat "which opcodes can a witnessScript reach, and what does each one
   actually bind" as in scope; the PAT anyone-can-spend defect (bead
   `pat-v2-anyone-can-spend-ae6u`) came from precisely this question going
   unasked at a different dispatch site. Note that v6 witness data is also
   outside the PAT block attestation (`doc/PAT_BLOCK_ATTESTATION.md` §2), so
   these scripts stay unpruned regardless.

### `DEPLOYMENT_V6_CONTROLFLOW` (bit 13)
`OP_IF`, `OP_NOTIF`, `OP_ELSE`, `OP_ENDIF`, `OP_DROP`, `OP_SIZE`,
`OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`, `OP_SHA256`, `OP_EQUAL` and
`OP_EQUALVERIFY` inside v6 `EvalScript`, for timelocked branches and HTLCs.

**Preconditions:**
1. ✅ Cannot precede `DEPLOYMENT_P2WSH_DILITHIUM`: it extends v6 script execution,
   so activating it first has no meaning. The two hold one height, and a node
   whose heights differ refuses to start.
2. Halborn Phase 2 clearance for the restored control-flow surface: not
   obtained. The surface is in the project's own review of witness v6 (rule 3);
   no external audit has covered it.

### `DEPLOYMENT_DILITHIUM_KEYHASH` (bit 12)
`OP_CHECKDILITHIUMKEYHASH`: key-committed Dilithium verification, for the
2-of-2 and the HTLC of the atomic swap.

**Preconditions:**
1. Halborn Phase 2 clearance: not obtained. The opcode is in the project's own
   review of witness v6 (rule 3); no external audit has covered it.
2. ✅ Committed-keyhash tests green (`dilithium_keyhash_committed_tests.cpp`).

### `DEPLOYMENT_UTXO_COST` (bit 11)
SOQ-ARCH-003, consensus-enforced minimum UTXO value.

**Preconditions:**
1. ☐ Confirm it remains a **tightening**. A tightening can be added later as a
   soft fork, which is why bead `x7hb` places it outside the freeze scope.
2. ☐ The 0-value v4 dust and utxo-cost exemption (seam-audit F8/R1) must be
   settled first, or activating this rejects outputs the confidential design
   depends on.

---

## Maintaining this document

- A new deployment is not complete until it has a row here.
- A precondition is discharged by **evidence**, not by assertion. Link the commit,
  the test, or the audit finding.
- When a row's conditions are all met, that is the input to the activation
  decision. It is not the decision.
