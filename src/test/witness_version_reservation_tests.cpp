// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// witness_version_reservation_tests.cpp — the witness-version CREATION posture
// at consensus, after the additive-asset genesis door (2026-09).
//
// The posture is BIP141's: an output of any witness version except v2 may be
// created in a block. A dormant version is anyone-can-spend at the script
// layer and non-standard at the relay layer, and its activation only ADDS the
// requirement that the spend verify — which is what makes every activation a
// SOFT fork. Until 2026-09 this file pinned the opposite (SOQ-I009: every
// dormant version consensus-reserved), which closed a fund-and-sweep hazard
// at the price of making every activation a hard fork. The hazard is bounded
// instead by the relay layer (policy.cpp gates v2-v16 on the live activation
// mask; witness_standardness_tests) and by the fact that no wallet or RPC path
// builds an output from an address of a dormant version: DecodeDestination
// decodes witness v1 only (utiladdress.cpp), and createrawtransaction builds
// an output from a witness v6 address only when the v6 deployment is active at
// the next block height (rpc/rawtransaction.cpp; witness_v6_address_tests).
// Relay also refuses a spend of an output of a dormant version, and after the
// tip has moved back the mempool removes each transaction with an output the
// mask of the new next block refuses (relay_dormant_witness_version_tests). A
// block built outside relay policy can still hold such an output below the
// activation height. The height of the tip and nMaxReorgDepth bound that state
// (doc/specifications/WITNESS_VERSION_FORK_CLASS.md, section 5).
//
// What this file pins, in order:
//   1. only v2 is reserved; every other version is creatable while dormant.
//      The 34-byte form of a v2 output is refused at every height. From the
//      height of the witness version 6 deployments a v2 output is refused in
//      every encoding: OP_2 and one push of 2 to 40 bytes, whatever the push
//      opcode. A script that starts with OP_2 and is not of that form (a bare
//      multisig among them) is not a v2 output and connects. The mempool
//      refuses a transaction with an output the next block would refuse, with
//      the block rule's reason and no score where standardness is not
//      required, so the node's own template is never one its own rule refuses;
//      where it is, the standardness rule refuses it first, with
//      `scriptpubkey`, as before;
//   2. the STEAL: a dormant-version output is swept with a garbage witness and
//      the sweep CONNECTS. Expected. It is the price of soft-forkability, and
//      it is why (3) and (4) are the only defences;
//   3. the same output is non-standard, so it never relays;
//   4. ACTIVATION TIGHTENS: the identical garbage sweep is rejected once the
//      version's deployment is active. That is the soft-fork property as a test;
//   5. the premise of the additive asset design: no asset-shaped output (v7,
//      v8, v10) can hold SOQ value before its deployment activates — the
//      per-asset conservation rule catches the non-coinbase path and
//      CheckTransaction's coinbase bans catch the coinbase path. This is what
//      lets the activation release mandate nValue == 0 on asset outputs without
//      relaxing any rule the genesis binary carries;
//   6. a reorg over a block that CONTAINS dormant asset shapes must not touch
//      asset state (supply, authority outpoint, freeze registry), because
//      ConnectBlock never applied any: the undo mirrors are gated on the
//      deployment exactly as the apply side is.
//
// Regtest runs USDSOQ, BTCSOQ and P2WSH-Dilithium active from height 0, so
// each case withdraws the deployment it needs dormant rather than relying on
// the network default; SoquObscura and LatticeFold are dormant everywhere.

#include "consensus/btcsoq.h"
#include "consensus/merkle.h"
#include "consensus/params.h"
#include "consensus/usdsoq.h"
#include "consensus/privacy.h"
#include "policy/policy.h"
#include "test/dilithium_chain_setup.h"
#include "test/testutil.h"   // ScopedRegtestActivation
#include "txdb.h"

#include <boost/test/unit_test.hpp>

namespace {

//! Withdraw a deployment for the duration of a scope (the inverse of
//! ScopedRegtestActivation, which only turns things ON).
struct ScopedRegtestWithdrawal {
    Consensus::DeploymentPos pos;
    int restore;
    ScopedRegtestWithdrawal(Consensus::DeploymentPos p, int restoreHeight)
        : pos(p), restore(restoreHeight)
    {
        UpdateRegtestActivationHeight(pos, Consensus::BIP9Deployment::NOT_SCHEDULED);
        SelectParams(CBaseChainParams::REGTEST);
    }
    ~ScopedRegtestWithdrawal()
    {
        UpdateRegtestActivationHeight(pos, restore);
        SelectParams(CBaseChainParams::REGTEST);
    }
};

//! How a script writes the length of its one push.
enum V2Push { DIRECT, PUSHDATA1, PUSHDATA2, PUSHDATA4 };

//! `version` followed by one push of `n` bytes written the given way, as raw
//! bytes: CScript's operator<< always picks the shortest push opcode.
CScript OnePush(opcodetype version, size_t n, V2Push how = DIRECT)
{
    std::vector<unsigned char> b;
    b.push_back((unsigned char)version);
    switch (how) {
    case DIRECT:    b.push_back((unsigned char)n); break;
    case PUSHDATA1: b.push_back(OP_PUSHDATA1); b.push_back((unsigned char)n); break;
    case PUSHDATA2: b.push_back(OP_PUSHDATA2); b.push_back((unsigned char)(n & 0xff)); b.push_back((unsigned char)(n >> 8)); break;
    case PUSHDATA4: b.push_back(OP_PUSHDATA4); b.push_back((unsigned char)(n & 0xff)); b.push_back((unsigned char)(n >> 8)); b.push_back(0); b.push_back(0); break;
    }
    b.insert(b.end(), n, 0x42);
    return CScript(b.begin(), b.end());
}

//! OP_2 <key> ... OP_n OP_CHECKMULTISIG with 33-byte keys.
CScript BareMultisig2of(int n)
{
    CScript s;
    s << OP_2;
    for (int i = 0; i < n; i++) {
        std::vector<unsigned char> key(33, (unsigned char)(0x10 + i));
        key[0] = 0x02;
        s << key;
    }
    s << CScript::EncodeOP_N(n) << OP_CHECKMULTISIG;
    return s;
}

//! Sets the three witness version 6 deployments to one height for a scope.
struct ScopedWitnessV6Height {
    ScopedRegtestActivation a, b, c;
    explicit ScopedWitnessV6Height(int nHeight)
        : a(WITNESS_V6_DEPLOYMENTS[0], nHeight), b(WITNESS_V6_DEPLOYMENTS[1], nHeight), c(WITNESS_V6_DEPLOYMENTS[2], nHeight) {}
};

//! Sets fRequireStandard for a scope. The unit fixture runs with it true, as
//! mainnet and stagenet do; testnet and regtest nodes run with it false.
struct ScopedRequireStandard {
    const bool previous;
    explicit ScopedRequireStandard(bool value) : previous(fRequireStandard) { fRequireStandard = value; }
    ~ScopedRequireStandard() { fRequireStandard = previous; }
};

struct NamedScript { const char* name; CScript script; };

//! Every encoding of a witness version 2 output but the 34-byte one.
std::vector<NamedScript> NonCanonicalV2Outputs()
{
    return {
        { "OP_2 <20>, 22 bytes",                 OnePush(OP_2, 20) },
        { "OP_2 <40>, 42 bytes",                 OnePush(OP_2, 40) },
        { "OP_2 OP_PUSHDATA1 <32>, 35 bytes",    OnePush(OP_2, 32, PUSHDATA1) },
        { "OP_2 <2>, 4 bytes",                   OnePush(OP_2, 2) },
        { "OP_2 <31>, 33 bytes",                 OnePush(OP_2, 31) },
        { "OP_2 <33>, 35 bytes",                 OnePush(OP_2, 33) },
        { "OP_2 OP_PUSHDATA1 <2>",               OnePush(OP_2, 2, PUSHDATA1) },
        { "OP_2 OP_PUSHDATA1 <40>",              OnePush(OP_2, 40, PUSHDATA1) },
        { "OP_2 OP_PUSHDATA2 <32>",              OnePush(OP_2, 32, PUSHDATA2) },
        { "OP_2 OP_PUSHDATA4 <32>",              OnePush(OP_2, 32, PUSHDATA4) },
    };
}

//! Scripts that start with OP_2, or that are another version's odd encoding,
//! and are not a witness version 2 output.
std::vector<NamedScript> ScriptsThatAreNotV2Outputs()
{
    CScript pushThenMore = OnePush(OP_2, 32);
    pushThenMore << OP_1;
    CScript lone;
    lone << OP_2;
    CScript twoSmallInts;
    twoSmallInts << OP_2 << OP_3;
    CScript emptyPush;
    emptyPush << OP_2 << OP_0;
    return {
        { "bare multisig 2-of-2",                BareMultisig2of(2) },
        { "bare multisig 2-of-3",                BareMultisig2of(3) },
        { "OP_2 <1>, 3 bytes",                   OnePush(OP_2, 1) },
        { "OP_2 <41>, 43 bytes",                 OnePush(OP_2, 41) },
        { "OP_2 OP_PUSHDATA1 <1>",               OnePush(OP_2, 1, PUSHDATA1) },
        { "OP_2 OP_PUSHDATA1 <41>",              OnePush(OP_2, 41, PUSHDATA1) },
        { "OP_2 <32> OP_1",                      pushThenMore },
        { "OP_2 alone",                          lone },
        { "OP_2 OP_3",                           twoSmallInts },
        { "OP_2 OP_0",                           emptyPush },
        { "OP_3 <20>, another version",          OnePush(OP_3, 20) },
        { "OP_16 OP_PUSHDATA1 <32>",             OnePush(OP_16, 32, PUSHDATA1) },
    };
}

//! A 0x00-prefixed blob: satisfies CheckTransaction's pubkey-prefix shape test
//! (bad-txns-requires-dilithium) and nothing else. The point of the steal.
std::vector<unsigned char> GarbageWitnessItem()
{
    std::vector<unsigned char> v(33, 0x5a);
    v[0] = 0x00;
    return v;
}

} // namespace

struct WitnessReservationSetup : public DilithiumChainSetup {
    // A minimal correctly-signed spend of `cb` paying everything to `destSpk`.
    // The signature is valid, so any rejection is about the OUTPUT SHAPE alone.
    CMutableTransaction SpendTo(const CTransaction& cb, const CScript& destSpk)
    {
        const CAmount inVal = cb.vout[0].nValue;
        CMutableTransaction tx;
        tx.nVersion = 2;
        CTxIn in;
        in.prevout = COutPoint(cb.GetHash(), 0);
        in.nSequence = CTxIn::SEQUENCE_FINAL;
        tx.vin.push_back(in);
        CTxOut out;
        out.nValue = inVal - 10000;
        out.scriptPubKey = destSpk;
        tx.vout.push_back(out);
        SignInput(tx, 0, coinbaseSpk, inVal);
        return tx;
    }

    // Spend `funding`'s single output back to a v1 form with a witness that
    // proves nothing: one 0x00-prefixed blob. Connects iff the funded version
    // is anyone-can-spend right now.
    CMutableTransaction GarbageSweep(const CTransaction& funding)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        CTxIn in;
        in.prevout = COutPoint(funding.GetHash(), 0);
        in.nSequence = CTxIn::SEQUENCE_FINAL;
        in.scriptWitness.stack.push_back(GarbageWitnessItem());
        tx.vin.push_back(in);
        CTxOut out;
        out.nValue = funding.vout[0].nValue - 10000;
        out.scriptPubKey = Spk(OP_1);
        tx.vout.push_back(out);
        return tx;
    }

    // Connect a block carrying `tx` and require that it became the tip.
    void Connect(const CMutableTransaction& tx)
    {
        const int before = chainActive.Height();
        CBlock b = CreateAndProcessBlock({tx}, coinbaseSpk);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == before + 1 &&
                              chainActive.Tip()->GetBlockHash() == b.GetHash(),
            "funding block did not connect");
    }

    // What the mempool answered to a transaction.
    struct MempoolAnswer {
        bool accepted;
        std::string reason;
        unsigned int code;
        int score;
    };

    MempoolAnswer SendToMempool(const CMutableTransaction& tx)
    {
        LOCK(cs_main);
        CValidationState state;
        bool fMissingInputs = false;
        MempoolAnswer a;
        a.accepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, &fMissingInputs, nullptr, true, 0);
        BOOST_REQUIRE_MESSAGE(!fMissingInputs, "the case spends an output that does not exist");
        a.reason = state.GetRejectReason();
        a.code = state.GetRejectCode();
        a.score = 0;
        state.IsInvalid(a.score);
        return a;
    }

    // What CreateNewBlock threw for the next block, or "" when it built one.
    std::string TemplateError()
    {
        try {
            BlockAssembler(Params()).CreateNewBlock(coinbaseSpk, true);
        } catch (const std::runtime_error& e) {
            return e.what();
        }
        return std::string();
    }

    // One block further that holds no transaction but its coinbase. For an
    // empty mempool: the coinbase claims the fees of the template.
    void ConnectEmpty()
    {
        const int before = chainActive.Height();
        CreateAndProcessBlock({}, coinbaseSpk);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == before + 1, "an empty block did not connect");
    }

    // Reject reason for a block whose COINBASE pays to `spk` (empty if valid).
    // CreateNewBlock validates its own template and returns nullptr for a
    // coinbase CheckTransaction rejects, so the block is solved for the normal
    // coinbase first and the coinbase output is rewritten afterwards. Only the
    // coinbase txid changes (its witness hash is zero by convention, so the
    // witness commitment stays valid); the merkle root and PoW are redone.
    std::string CoinbaseRejectReason(const CScript& spk)
    {
        CBlock B = BuildSolvedBlock({}, coinbaseSpk);
        {
            CMutableTransaction cb(*B.vtx[0]);
            cb.vout[0].scriptPubKey = spk;
            B.vtx[0] = MakeTransactionRef(std::move(cb));
        }
        B.hashMerkleRoot = BlockMerkleRoot(B);
        const CChainParams& cp = Params();
        B.nNonce = 0;
        while (!CheckProofOfWork(B.GetPoWHash(), B.nBits, cp.GetConsensus(0)))
            ++B.nNonce;
        CValidationState st;
        bool ok;
        {
            LOCK(cs_main);
            ok = TestBlockValidity(st, Params(), B, chainActive.Tip(), true, true);
        }
        return ok ? std::string() : st.GetRejectReason();
    }
};

BOOST_FIXTURE_TEST_SUITE(witness_version_reservation_tests, WitnessReservationSetup)

// ---------------------------------------------------------------------------
// 1. Only v2 is reserved.
// ---------------------------------------------------------------------------

// ⛔ THE STEAL TEST for witness v2 (PAT). Bead pat-v2-anyone-can-spend-ae6u.
//
// DEPLOYMENT_CHECKPATAGG is ALWAYS_ACTIVE on every network, and the v2 spend
// path binds neither the witness program nor the sighash (the spend itself is
// driven in pat_v2_unfundable_tests.cpp, PIN 1), so a stranger could sweep any
// v2 output that confirmed. Unfundability is therefore the control, and it is
// UNCONDITIONAL rather than deployment-gated. This test asserts the deployment
// is active first: if the rejection ever starts depending on dormancy, the
// guarantee has silently weakened to the one that already failed.
BOOST_AUTO_TEST_CASE(v2_output_unfundable_even_though_checkpatagg_is_active)
{
    const int h = chainActive.Height() + 1;
    const auto& dep = Params().GetConsensus(h).vDeployments[Consensus::DEPLOYMENT_CHECKPATAGG];
    BOOST_REQUIRE_MESSAGE(dep.nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE,
        "DEPLOYMENT_CHECKPATAGG is no longer ALWAYS_ACTIVE on regtest, so this test "
        "would now be proving dormancy rather than unconditional unfundability. Read "
        "bead pat-v2-anyone-can-spend-ae6u before changing it.");

    CMutableTransaction tx = SpendTo(coinbaseTxns[0], Spk(OP_2));
    BOOST_CHECK_EQUAL(RejectReasonFor({tx}), "bad-txns-witness-version-not-active");
}

// A witness version 2 output in any other encoding. The spend classifiers of
// VerifyScript read the 34-byte form alone, so such an output connected and no
// spend of it could ever verify. From the height of the witness version 6
// deployments a block that creates one is refused; below it the block
// connects, as it did. The 34-byte form is refused on both sides of the
// height. Bead 1soz.
BOOST_AUTO_TEST_CASE(a_v2_output_of_any_encoding_is_refused_from_the_v6_height)
{
    const int H = chainActive.Height() + 2;
    ScopedWitnessV6Height gate(H);
    const std::vector<NamedScript> encodings = NonCanonicalV2Outputs();

    // The next block is H - 1.
    BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, H - 1);
    for (const NamedScript& e : encodings) {
        BOOST_CHECK_MESSAGE(RejectReasonFor({SpendTo(coinbaseTxns[0], e.script)}).empty(),
            e.name << " must connect at H - 1");
        BOOST_CHECK_MESSAGE(CoinbaseRejectReason(e.script).empty(),
            e.name << " in the coinbase must connect at H - 1");
    }
    BOOST_CHECK_EQUAL(RejectReasonFor({SpendTo(coinbaseTxns[0], Spk(OP_2))}), "bad-txns-witness-version-not-active");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_2)), "bad-txns-witness-version-not-active");

    // Block H - 1 is connected with one transaction that holds the three
    // encodings of the report after an ordinary output.
    CMutableTransaction held = SpendTo(coinbaseTxns[0], Spk(OP_1));
    held.vout[0].nValue -= 3 * COIN;
    for (int i = 0; i < 3; i++)
        held.vout.push_back(CTxOut(COIN, encodings[i].script));
    held.vin[0].scriptWitness.SetNull();
    SignInput(held, 0, coinbaseSpk, coinbaseTxns[0].vout[0].nValue);
    Connect(held);

    // Every encoding refused in the next block: in a transaction, as the last
    // of three outputs and in the coinbase; the 34-byte form too.
    auto refusedInTheNextBlock = [&](const CTransaction& cb, const char* where) {
        for (const NamedScript& e : encodings) {
            BOOST_CHECK_MESSAGE(RejectReasonFor({SpendTo(cb, e.script)}) == "bad-txns-witness-version-not-active",
                e.name << " must be refused at " << where);
            BOOST_CHECK_MESSAGE(CoinbaseRejectReason(e.script) == "bad-txns-witness-version-not-active",
                e.name << " in the coinbase must be refused at " << where);
            CMutableTransaction last = SpendTo(cb, Spk(OP_1));
            last.vout[0].nValue -= 2 * COIN;
            last.vout.push_back(CTxOut(COIN, Spk(OP_1)));
            last.vout.push_back(CTxOut(COIN, e.script));
            last.vin[0].scriptWitness.SetNull();
            SignInput(last, 0, coinbaseSpk, cb.vout[0].nValue);
            BOOST_CHECK_MESSAGE(RejectReasonFor({last}) == "bad-txns-witness-version-not-active",
                e.name << " as the last output must be refused at " << where);
        }
        BOOST_CHECK_EQUAL(RejectReasonFor({SpendTo(cb, Spk(OP_2))}), "bad-txns-witness-version-not-active");
    };

    // The next block is H.
    BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, H);
    refusedInTheNextBlock(coinbaseTxns[1], "H");

    // And at H + 1.
    Connect(SpendTo(coinbaseTxns[1], Spk(OP_1)));
    BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, H + 1);
    refusedInTheNextBlock(coinbaseTxns[2], "H + 1");
}

// The block refusal carries a score of 100, so a peer that relays such a block
// is banned. Read from the TestBlockValidity state, for one encoding at H and
// for the 34-byte form. Bead 1soz.
BOOST_AUTO_TEST_CASE(a_block_with_a_v2_output_is_refused_with_a_score_of_100)
{
    const int H = chainActive.Height() + 1;
    ScopedWitnessV6Height gate(H);
    const NamedScript forms[] = {
        NonCanonicalV2Outputs()[0],
        { "OP_2 <32>, the 34-byte form", Spk(OP_2) },
    };
    for (const NamedScript& e : forms) {
        CBlock B = BuildSolvedBlock({SpendTo(coinbaseTxns[0], e.script)}, coinbaseSpk);
        CValidationState st;
        bool ok;
        {
            LOCK(cs_main);
            ok = TestBlockValidity(st, Params(), B, chainActive.Tip(), true, true);
        }
        int nDoS = 0;
        BOOST_CHECK_MESSAGE(!ok, e.name << " must be refused at H");
        BOOST_CHECK_MESSAGE(st.IsInvalid(nDoS), e.name << ": the state must be invalid");
        BOOST_CHECK_MESSAGE(nDoS == 100, e.name << ": score " << nDoS << ", expected 100");
        BOOST_CHECK_EQUAL(st.GetRejectReason(), "bad-txns-witness-version-not-active");
    }
}

// The definition itself, over every version opcode, every push opcode and
// every push length from 0 to 80: true for OP_2 with one push of 2 to 40
// bytes and for nothing else. With a direct push it agrees with
// IsWitnessProgram at version 2.
BOOST_AUTO_TEST_CASE(the_definition_of_a_v2_output_of_any_encoding)
{
    std::vector<opcodetype> versions = { OP_0, OP_1NEGATE, OP_RETURN, OP_DUP };
    for (int n = 1; n <= 16; n++)
        versions.push_back(CScript::EncodeOP_N(n));
    const V2Push pushes[] = { DIRECT, PUSHDATA1, PUSHDATA2, PUSHDATA4 };
    int nTrue = 0;
    for (opcodetype version : versions) {
        for (V2Push how : pushes) {
            for (size_t n = 0; n <= 80; n++) {
                if (how == DIRECT && n > 75)
                    continue; // 76 and above are the PUSHDATA opcodes
                const CScript s = OnePush(version, n, how);
                const bool expected = version == OP_2 && n >= 2 && n <= 40;
                BOOST_CHECK_MESSAGE(s.IsWitnessV2OutputOfAnyEncoding() == expected,
                    "version opcode " << (int)version << ", push kind " << (int)how << ", " << n << " bytes");
                nTrue += expected;
                if (how == DIRECT) {
                    int v = -1;
                    std::vector<unsigned char> program;
                    const bool fProgramV2 = s.IsWitnessProgram(v, program) && v == 2;
                    BOOST_CHECK_EQUAL(s.IsWitnessV2OutputOfAnyEncoding(), fProgramV2);
                }
                // One byte short: the push runs past the end of the script.
                if (n > 0) {
                    const CScript cut(s.begin(), s.end() - 1);
                    BOOST_CHECK_MESSAGE(!cut.IsWitnessV2OutputOfAnyEncoding(),
                        "a truncated push, version opcode " << (int)version << ", " << n << " bytes");
                }
                // One opcode after the push.
                CScript more = s;
                more << OP_1;
                BOOST_CHECK_MESSAGE(!more.IsWitnessV2OutputOfAnyEncoding(),
                    "a push and one more opcode, version opcode " << (int)version << ", " << n << " bytes");
            }
        }
    }
    BOOST_CHECK_EQUAL(nTrue, 4 * 39);

    BOOST_CHECK(Spk(OP_2).IsWitnessV2OutputOfAnyEncoding());
    for (const NamedScript& e : NonCanonicalV2Outputs())
        BOOST_CHECK_MESSAGE(e.script.IsWitnessV2OutputOfAnyEncoding(), e.name);
    for (const NamedScript& e : ScriptsThatAreNotV2Outputs())
        BOOST_CHECK_MESSAGE(!e.script.IsWitnessV2OutputOfAnyEncoding(), e.name);
    BOOST_CHECK(!CScript().IsWitnessV2OutputOfAnyEncoding());

    // Relay: no encoding is standard, with every version's bit set in the
    // mask, so where standardness is required only a block can hold one.
    WitnessVersionMask every = 0;
    for (int v = 0; v <= 16; v++)
        every |= WitnessVersionBit(v);
    txnouttype type;
    BOOST_CHECK(!IsStandard(Spk(OP_2), type, every));
    for (const NamedScript& e : NonCanonicalV2Outputs())
        BOOST_CHECK_MESSAGE(!IsStandard(e.script, type, every), e.name << " must not be standard");
}

// A script that starts with OP_2 and is not OP_2 with one push of 2 to 40
// bytes is no witness version 2 output: a bare 2-of-n multisig, a push
// outside the witness program lengths, a push followed by anything. The rule
// leaves each alone at and above the height, in a transaction and in the
// coinbase. So it does another version's odd encodings.
BOOST_AUTO_TEST_CASE(a_script_that_starts_with_op_2_and_is_no_v2_output_connects)
{
    // Regtest holds the witness version 6 deployments at height 0.
    const int h = chainActive.Height() + 1;
    BOOST_REQUIRE(Consensus::DeploymentActiveAtHeight(h, Params().GetConsensus(h), WITNESS_V6_DEPLOYMENTS[0]));
    // The control: the rule is in force for this block.
    BOOST_REQUIRE_EQUAL(RejectReasonFor({SpendTo(coinbaseTxns[0], OnePush(OP_2, 20))}), "bad-txns-witness-version-not-active");

    for (const NamedScript& e : ScriptsThatAreNotV2Outputs()) {
        BOOST_CHECK_MESSAGE(RejectReasonFor({SpendTo(coinbaseTxns[0], e.script)}).empty(),
            e.name << " is not a witness version 2 output and must connect");
        BOOST_CHECK_MESSAGE(CoinbaseRejectReason(e.script).empty(),
            e.name << " in the coinbase is not a witness version 2 output and must connect");
    }
    // One of them connected for real.
    Connect(SpendTo(coinbaseTxns[0], BareMultisig2of(3)));
}

// The mempool and the creation rule. Where standardness is not required
// (testnet, regtest) no relay rule reads an output's script, so a transaction
// with a witness version 2 output entered the mempool, the node put it in its
// own template, and CreateNewBlock threw at the validity check of that
// template for as long as the transaction stayed. The mempool now refuses the
// output the next block would refuse: the 34-byte form, and with the wider
// rule in force (regtest holds its height at 0) every encoding. The reason is
// the block rule's and the sender gets no score. Bead 36326.
BOOST_AUTO_TEST_CASE(the_mempool_refuses_a_v2_output_and_the_template_is_built)
{
    ScopedRequireStandard off(false);
    const int h = chainActive.Height() + 1;
    BOOST_REQUIRE(Consensus::DeploymentActiveAtHeight(h, Params().GetConsensus(h), WITNESS_V6_DEPLOYMENTS[0]));

    std::vector<NamedScript> refused = NonCanonicalV2Outputs();
    refused.insert(refused.begin(), NamedScript{ "OP_2 <32>, 34 bytes", Spk(OP_2) });
    for (const NamedScript& e : refused) {
        const CMutableTransaction tx = SpendTo(coinbaseTxns[0], e.script);
        const MempoolAnswer a = SendToMempool(tx);
        BOOST_CHECK_MESSAGE(!a.accepted, e.name << " must be refused by the mempool");
        BOOST_CHECK_MESSAGE(a.reason == "bad-txns-witness-version-not-active", e.name << ": reason '" << a.reason << "'");
        BOOST_CHECK_MESSAGE(a.code == REJECT_INVALID, e.name << ": reject code " << a.code);
        BOOST_CHECK_MESSAGE(a.score == 0, e.name << ": score " << a.score);
        BOOST_CHECK_MESSAGE(!mempool.exists(tx.GetHash()), e.name << " must not be in the mempool");
        const std::string error = TemplateError();
        BOOST_CHECK_MESSAGE(error.empty(), "after " << e.name << " was sent: " << error);
        mempool.clear();
    }

    // As the last of three outputs.
    CMutableTransaction last = SpendTo(coinbaseTxns[0], Spk(OP_1));
    last.vout[0].nValue -= 2 * COIN;
    last.vout.push_back(CTxOut(COIN, Spk(OP_1)));
    last.vout.push_back(CTxOut(COIN, OnePush(OP_2, 20)));
    last.vin[0].scriptWitness.SetNull();
    SignInput(last, 0, coinbaseSpk, coinbaseTxns[0].vout[0].nValue);
    BOOST_CHECK_EQUAL(SendToMempool(last).reason, "bad-txns-witness-version-not-active");
    mempool.clear();

    // A script that is no version 2 output is not this rule's to refuse, and
    // the block that holds it is built.
    for (const NamedScript& e : ScriptsThatAreNotV2Outputs()) {
        const CMutableTransaction tx = SpendTo(coinbaseTxns[0], e.script);
        const MempoolAnswer a = SendToMempool(tx);
        BOOST_CHECK_MESSAGE(a.accepted, e.name << " must be accepted: '" << a.reason << "'");
        const std::string error = TemplateError();
        BOOST_CHECK_MESSAGE(error.empty(), "with " << e.name << " in the mempool: " << error);
        mempool.clear();
    }
}

// The height the mempool reads is the next block's, the one ConnectBlock will
// read for the block that would hold the transaction. With the height of the
// wider rule ahead, another encoding is accepted while the next block is
// below it and refused when the next block is that height, one block before
// the tip reaches it. The 34-byte form is refused on both sides.
BOOST_AUTO_TEST_CASE(the_mempool_reads_the_height_of_the_next_block)
{
    ScopedRequireStandard off(false);
    const int H = chainActive.Height() + 3;
    ScopedWitnessV6Height gate(H);
    const std::vector<NamedScript> encodings = NonCanonicalV2Outputs();

    for (int next = H - 2; next <= H + 1; ++next) {
        BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, next);
        const bool below = next < H;
        for (const NamedScript& e : encodings) {
            const CMutableTransaction tx = SpendTo(coinbaseTxns[0], e.script);
            const MempoolAnswer a = SendToMempool(tx);
            if (below) {
                BOOST_CHECK_MESSAGE(a.accepted, e.name << " must be accepted when the next block is H" << (next - H) << ": '" << a.reason << "'");
            } else {
                BOOST_CHECK_MESSAGE(!a.accepted && a.reason == "bad-txns-witness-version-not-active" && a.score == 0,
                    e.name << " must be refused when the next block is H+" << (next - H) << ": accepted " << a.accepted << ", '" << a.reason << "'");
            }
            const std::string error = TemplateError();
            BOOST_CHECK_MESSAGE(error.empty(), e.name << ", next block H" << (below ? "" : "+") << (next - H) << ": " << error);
            mempool.clear();
            // The mempool and the block rule agree at this height.
            BOOST_CHECK_MESSAGE(RejectReasonFor({tx}).empty() == below, e.name << ": the block rule at the same height");
        }
        BOOST_CHECK_EQUAL(SendToMempool(SpendTo(coinbaseTxns[0], Spk(OP_2))).reason, "bad-txns-witness-version-not-active");
        mempool.clear();
        ConnectEmpty();
    }
}

// Where standardness is required (mainnet, stagenet, and this fixture as it
// stands) the verdict is the one it was: the standardness rule refuses the
// output first, with its own reason and code. The new rule changes nothing a
// mainnet node answers.
BOOST_AUTO_TEST_CASE(where_standardness_is_required_the_verdict_on_a_v2_output_is_unchanged)
{
    BOOST_REQUIRE_MESSAGE(fRequireStandard, "the unit fixture applies standardness, as mainnet and stagenet do");
    std::vector<NamedScript> refused = NonCanonicalV2Outputs();
    refused.insert(refused.begin(), NamedScript{ "OP_2 <32>, 34 bytes", Spk(OP_2) });
    for (const NamedScript& e : refused) {
        const MempoolAnswer a = SendToMempool(SpendTo(coinbaseTxns[0], e.script));
        BOOST_CHECK_MESSAGE(!a.accepted && a.reason == "scriptpubkey" && a.code == REJECT_NONSTANDARD && a.score == 0,
            e.name << ": accepted " << a.accepted << ", '" << a.reason << "', code " << a.code << ", score " << a.score);
    }
    BOOST_CHECK(TemplateError().empty());
}

// mempool.dat. A transaction saved with such an output is dropped when the
// file is read: each entry goes through the mempool's rules at the tip of the
// start. This is what an upgraded test-network node does with a file an
// earlier release wrote. Nothing can put the output in the file under the
// rule, so the case saves another encoding with the height of the wider rule
// ahead of the next block, and reads the file with the height regtest holds.
BOOST_AUTO_TEST_CASE(a_v2_output_saved_in_mempool_dat_is_dropped_at_the_reload)
{
    ScopedRequireStandard off(false);
    ConnectEmpty(); // the second coinbase is mature
    // The file is read with the limit on free transactions applied, so both
    // pay more than the relay fee.
    auto paying = [&](const CTransaction& cb, const CScript& spk) {
        CMutableTransaction tx = SpendTo(cb, spk);
        tx.vout[0].nValue = cb.vout[0].nValue - COIN;
        tx.vin[0].scriptWitness.SetNull();
        SignInput(tx, 0, coinbaseSpk, cb.vout[0].nValue);
        return tx;
    };
    const CMutableTransaction held = paying(coinbaseTxns[0], OnePush(OP_2, 20));
    const CMutableTransaction plain = paying(coinbaseTxns[1], Spk(OP_1));
    {
        ScopedWitnessV6Height ahead(chainActive.Height() + 2);
        BOOST_REQUIRE(SendToMempool(held).accepted);
        BOOST_REQUIRE(SendToMempool(plain).accepted);
        DumpMempool();
    }
    mempool.clear();

    BOOST_REQUIRE(LoadMempool());
    BOOST_CHECK_MESSAGE(mempool.exists(plain.GetHash()), "the ordinary transaction must return from the file");
    BOOST_CHECK_MESSAGE(!mempool.exists(held.GetHash()), "the transaction with the version 2 output must not return from the file");
    const std::string error = TemplateError();
    BOOST_CHECK_MESSAGE(error.empty(), "after the reload: " << error);
    mempool.clear();
}

// A disconnected block. Its transactions go back through the mempool's rules
// while the tip is still that block, so the height read is the block's own
// plus one. Another encoding mined two blocks below the height returns to the
// mempool. One mined in the last block below the height does not: the rule
// reads the height itself there. It is lost from this node's mempool and
// never kept against the rule.
BOOST_AUTO_TEST_CASE(what_a_disconnected_block_returns_to_the_mempool)
{
    ScopedRequireStandard off(false);
    const int H = chainActive.Height() + 3;
    ScopedWitnessV6Height gate(H);

    const CMutableTransaction early = SpendTo(coinbaseTxns[0], OnePush(OP_2, 20));
    Connect(early);
    const CMutableTransaction late = SpendTo(coinbaseTxns[1], OnePush(OP_2, 40));
    Connect(late);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), H - 1);

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), H - 2);
    BOOST_CHECK_MESSAGE(!mempool.exists(late.GetHash()), "block H - 1 was disconnected while the next block was H");
    BOOST_CHECK(TemplateError().empty());

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), H - 3);
    BOOST_CHECK_MESSAGE(mempool.exists(early.GetHash()), "block H - 2 was disconnected while the next block was H - 1");
    BOOST_CHECK(TemplateError().empty());
    mempool.clear();
}

// Every other version is creatable while its deployment is dormant. Each row
// withdraws the deployment regtest runs active (or asserts the version has no
// active deployment to withdraw), then connects a correctly-signed spend into
// that shape. A rejection here would mean a consensus rule keyed on the shape
// survived the door, and every such rule is a future hard fork.
BOOST_AUTO_TEST_CASE(every_version_but_v2_is_creatable_while_dormant)
{
    struct Row { opcodetype op; const char* name; int deployment; };
    // deployment == -1: no deployment to withdraw (dormant on regtest already,
    // or unallocated).
    const Row rows[] = {
        { OP_3,  "v3 LatticeFold (retired)",     -1 },
        { OP_4,  "v4 confidential SOQ",          -1 },
        { OP_5,  "v5 USDSOQ authority marker",   Consensus::DEPLOYMENT_USDSOQ },
        { OP_6,  "v6 P2WSH-Dilithium",           Consensus::DEPLOYMENT_P2WSH_DILITHIUM },
        { OP_9,  "v9 BTCSOQ authority marker",   Consensus::DEPLOYMENT_BTCSOQ },
        { OP_12, "v12 unallocated",              -1 },
        { OP_13, "v13 unallocated",              -1 },
        { OP_14, "v14 unallocated",              -1 },
        { OP_15, "v15 unallocated",              -1 },
        { OP_16, "v16 unallocated",              -1 },
    };
    int cbIdx = 1;
    for (const Row& r : rows) {
        std::unique_ptr<ScopedRegtestWithdrawal> off;
        if (r.deployment >= 0)
            off.reset(new ScopedRegtestWithdrawal((Consensus::DeploymentPos)r.deployment, 0));
        const int h = chainActive.Height() + 1;
        const Consensus::Params& cons = Params().GetConsensus(h);
        if (r.deployment >= 0) {
            BOOST_REQUIRE(!Consensus::DeploymentActiveAtHeight(h, cons, (Consensus::DeploymentPos)r.deployment));
        }
        CMutableTransaction tx = SpendTo(coinbaseTxns[cbIdx++], Spk(r.op));
        BOOST_CHECK_MESSAGE(RejectReasonFor({tx}).empty(),
            r.name << " output must be consensus-valid to create while dormant; a rejection "
            "keyed on this shape makes the version's activation a hard fork");
    }
    // Witness version 11 runs while any of its three deployments is active, so
    // the three are withdrawn together.
    {
        ScopedRegtestWithdrawal ctv(Consensus::DEPLOYMENT_CTV, 0), apo(Consensus::DEPLOYMENT_APO, 0),
                                csfs(Consensus::DEPLOYMENT_CSFS, 0);
        const int h11 = chainActive.Height() + 1;
        const Consensus::Params& cons11 = Params().GetConsensus(h11);
        for (Consensus::DeploymentPos d : {Consensus::DEPLOYMENT_CTV, Consensus::DEPLOYMENT_APO, Consensus::DEPLOYMENT_CSFS})
            BOOST_REQUIRE(!Consensus::DeploymentActiveAtHeight(h11, cons11, d));
        CMutableTransaction tx = SpendTo(coinbaseTxns[cbIdx++], Spk(OP_11));
        BOOST_CHECK_MESSAGE(RejectReasonFor({tx}).empty(),
            "a v11 output must be consensus-valid to create while dormant; a rejection "
            "keyed on this shape makes the version's activation a hard fork");
    }
    // Sanity: LatticeFold and SoquObscura really are dormant on regtest, so the
    // v3/v4 rows above tested dormancy and not an active deployment.
    const int h = chainActive.Height() + 1;
    const Consensus::Params& cons = Params().GetConsensus(h);
    BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(h, cons, Consensus::DEPLOYMENT_LATTICEFOLD));
    BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(h, cons, Consensus::DEPLOYMENT_SOQUOBSCURA));
}

// The base forms must stay unconditionally constructable — this rule must never
// be able to brick ordinary spending.
BOOST_AUTO_TEST_CASE(v1_base_form_always_constructable)
{
    CMutableTransaction tx = SpendTo(coinbaseTxns[13], Spk(OP_1));
    BOOST_CHECK_MESSAGE(RejectReasonFor({tx}).empty(),
        "v1 Dilithium outputs must never be gated");
}

// ---------------------------------------------------------------------------
// 2-4. The steal, the relay refusal, and activation as a tightening.
// ---------------------------------------------------------------------------

// For each dormant version: fund it for real, then sweep it with a witness
// that proves nothing.
//   (2) the sweep CONNECTS while dormant — expected, and the reason the next
//       two assertions are the only defences;
//   (3) the funding tx is NON-STANDARD with the live (empty) activation mask,
//       and standard with the version's bit set where Solver names the form;
//   (4) with the deployment active, the identical sweep is REJECTED. Nothing
//       that the active rules accept was rejected while dormant, and this
//       sweep is something they reject that was accepted: activation only
//       tightens. (Rejection is asserted as "block invalid" rather than by
//       reject string because it comes from script verification, which
//       ConnectBlock reports with an empty reason; any other active-state
//       rejection would also satisfy the tightening property.)
BOOST_AUTO_TEST_CASE(dormant_output_is_anyone_can_spend_nonstandard_and_activation_tightens)
{
    struct Row { opcodetype op; int version; const char* name; int deployment; bool solverNames; };
    const Row rows[] = {
        { OP_4,  4,  "v4 confidential SOQ",        Consensus::DEPLOYMENT_SOQUOBSCURA,      false },
        { OP_5,  5,  "v5 USDSOQ authority marker", Consensus::DEPLOYMENT_USDSOQ,           true  },
        { OP_6,  6,  "v6 P2WSH-Dilithium",         Consensus::DEPLOYMENT_P2WSH_DILITHIUM,  true  },
        { OP_9,  9,  "v9 BTCSOQ authority marker", Consensus::DEPLOYMENT_BTCSOQ,           true  },
    };
    int cbIdx = 20;
    for (const Row& r : rows) {
        CMutableTransaction sweep;
        {
            // SoquObscura is dormant on regtest already; the others must be
            // withdrawn for the funding and the steal.
            std::unique_ptr<ScopedRegtestWithdrawal> off;
            if (r.deployment >= 0 && r.deployment != Consensus::DEPLOYMENT_SOQUOBSCURA)
                off.reset(new ScopedRegtestWithdrawal((Consensus::DeploymentPos)r.deployment, 0));

            CMutableTransaction fund = SpendTo(coinbaseTxns[cbIdx++], Spk(r.op));

            // (3) relay refuses the shape while dormant.
            std::string reason;
            BOOST_CHECK_MESSAGE(!IsStandardTx(CTransaction(fund), reason, 0) && reason == "scriptpubkey",
                r.name << " funding tx must be non-standard while dormant (got '" << reason << "')");
            if (r.solverNames) {
                BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(fund), reason, WitnessVersionBit(r.version)),
                    r.name << " funding tx must be standard once its version bit is active");
            }

            Connect(fund);
            sweep = GarbageSweep(CTransaction(fund));

            // (2) THE STEAL. Connects while dormant.
            BOOST_CHECK_MESSAGE(BlockIsValid({sweep}),
                r.name << ": a garbage-witness sweep must connect while the version is dormant. "
                "If this fails, some rule verifies a dormant version's spend, which means the "
                "version was never anyone-can-spend and its activation was never a soft fork.");
        }

        // (4) ACTIVATION TIGHTENS. Same UTXO, same sweep, deployment active.
        if (r.deployment >= 0) {
            std::unique_ptr<ScopedRegtestActivation> on;
            if (r.deployment == Consensus::DEPLOYMENT_SOQUOBSCURA)
                on.reset(new ScopedRegtestActivation(Consensus::DEPLOYMENT_SOQUOBSCURA, 0));
            const int h = chainActive.Height() + 1;
            BOOST_REQUIRE(Consensus::DeploymentActiveAtHeight(h, Params().GetConsensus(h),
                                                              (Consensus::DeploymentPos)r.deployment));
            BOOST_CHECK_MESSAGE(!BlockIsValid({sweep}),
                r.name << ": the garbage sweep must be REJECTED once the deployment is active. "
                "If it still connects, activating the deployment enforces nothing on this version.");
        }
    }

    // Witness version 11 has three deployments and runs while any of them is
    // active. Funded and swept with the three withdrawn; the same sweep is
    // refused with the three active and with each one alone.
    {
        const Consensus::DeploymentPos three[] = {Consensus::DEPLOYMENT_CTV, Consensus::DEPLOYMENT_APO, Consensus::DEPLOYMENT_CSFS};
        CMutableTransaction sweep;
        {
            ScopedRegtestWithdrawal ctv(three[0], 0), apo(three[1], 0), csfs(three[2], 0);
            CMutableTransaction fund = SpendTo(coinbaseTxns[cbIdx++], Spk(OP_11));
            std::string reason;
            BOOST_CHECK_MESSAGE(!IsStandardTx(CTransaction(fund), reason, 0) && reason == "scriptpubkey",
                "a v11 funding tx must be non-standard while dormant (got '" << reason << "')");
            BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(fund), reason, WitnessVersionBit(11)),
                "a v11 funding tx must be standard once its version bit is active");
            Connect(fund);
            sweep = GarbageSweep(CTransaction(fund));
            BOOST_CHECK_MESSAGE(BlockIsValid({sweep}),
                "v11: a garbage-witness sweep must connect while its three deployments are withdrawn");
        }
        BOOST_CHECK_MESSAGE(!BlockIsValid({sweep}),
            "v11: the garbage sweep must be refused with its three deployments active");
        for (int alone = 0; alone < 3; ++alone) {
            ScopedRegtestWithdrawal a(three[(alone + 1) % 3], 0), b(three[(alone + 2) % 3], 0);
            const int h = chainActive.Height() + 1;
            BOOST_REQUIRE(Consensus::DeploymentActiveAtHeight(h, Params().GetConsensus(h), three[alone]));
            BOOST_CHECK_MESSAGE(!BlockIsValid({sweep}),
                "v11: the garbage sweep must be refused with one of its deployments alone active");
        }
    }
}

// ---------------------------------------------------------------------------
// 5. The premise of the additive asset design: asset shapes cannot hold value
//    before activation, on either path.
// ---------------------------------------------------------------------------

// Non-coinbase path: the per-asset conservation rule in Consensus::CheckTxInputs
// rejects SOQ paid into a v7/v8/v10 output (asset out > asset in = 0). These
// rules are unconditional and stay in the genesis binary; the activation
// release satisfies them trivially by mandating nValue == 0 on asset outputs.
BOOST_AUTO_TEST_CASE(asset_holdings_cannot_hold_value_before_activation)
{
    {
        ScopedRegtestWithdrawal off(Consensus::DEPLOYMENT_USDSOQ, 0);
        CMutableTransaction v7  = SpendTo(coinbaseTxns[30], Spk(OP_7));
        CMutableTransaction v10 = SpendTo(coinbaseTxns[31], Spk(OP_10));
        BOOST_CHECK_EQUAL(RejectReasonFor({v7}),  "bad-txns-usdsoq-not-conserved");
        BOOST_CHECK_EQUAL(RejectReasonFor({v10}), "bad-txns-usdsoq-not-conserved");
    }
    {
        ScopedRegtestWithdrawal off(Consensus::DEPLOYMENT_BTCSOQ, 0);
        CMutableTransaction v8 = SpendTo(coinbaseTxns[32], Spk(OP_8));
        BOOST_CHECK_EQUAL(RejectReasonFor({v8}), "bad-txns-btcsoq-not-conserved");
    }
}

// Coinbase path: CheckTransaction bans asset holdings and BOTH authority
// markers in a coinbase, unconditionally. A coinbase is the one transaction the
// conservation rule does not see, so without these bans a miner could create a
// valued asset-shaped output while the deployment is dormant. v10 is covered
// by the same ban as v7 (IsAnyUSDSOQ), which is the part this PR added.
//
// THE ATTACK THIS PINS: a miner mines a coinbase paying to a v5 (USDSOQ
// authority) or v9 (BTCSOQ authority) marker while the deployment is dormant.
// It costs nothing — a coinbase spends no inputs. The two markers are NOT
// symmetric in what that buys the miner:
//
//   v5 (USDSOQ) is the one with a shape-matching consumer. The bootstrap
//   fallback selects THE authority input by SHAPE, taking the first input
//   whose prevout is OP_5 <32> while the tracked outpoint is null (see the
//   localAuthOutpoint.IsNull() branch in ConnectBlock), with the
//   attacker-chosen prevout supplying the authorityScriptCode.
//
//   v9 (BTCSOQ) is not. Its bootstrap pins nAuthorityInputIndex = 0 and never
//   scans inputs for a v9 prevout, so a planted v9 marker UTXO is inert. Its
//   ban is a tightening in its own right, not a fix for this attack. Do not
//   restate it as one.
//
// ⚠️ AND THE COINBASE ROUTE IS ALREADY CLOSED OUTSIDE REGTEST, corrected
// 2026-09-08 after review. ContextualCheckBlock rejects any coinbase output
// that is not OP_1 <32> or OP_RETURN with bad-cb-output-type, on every network
// except regtest, above height 0, and has done since 2025-11-21. So on
// mainnet, testnet and stagenet a miner cannot mine this block at all, and
// this case passes here only because the suite runs on regtest, where that
// rule is exempted. What this test pins is the CheckTransaction layer:
// defence in depth on the real networks, and the ONLY such rule on regtest.
// It is not evidence that a live hole was closed.
//
// v9 was banned when BTCSOQ landed; v5 was not, and before the additive-asset
// genesis door it did not matter, because creating a v5 output at all was
// consensus-reserved while USDSOQ was dormant. The door removed that
// reservation, so the ban has to carry the weight.
BOOST_AUTO_TEST_CASE(coinbase_cannot_create_asset_shapes)
{
    ScopedRegtestWithdrawal offU(Consensus::DEPLOYMENT_USDSOQ, 0);
    ScopedRegtestWithdrawal offB(Consensus::DEPLOYMENT_BTCSOQ, 0);
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_7)),  "bad-cb-usdsoq-asset");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_10)), "bad-cb-usdsoq-asset");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_5)),  "bad-cb-usdsoq-asset");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_8)),  "bad-cb-btcsoq-asset");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_9)),  "bad-cb-btcsoq-asset");
    // Control: the ban is about asset shapes and markers, not about non-v1
    // coinbases. Scoped to the CheckTransaction layer under test: a coinbase
    // paying to v6 is rejected bad-cb-output-type by ContextualCheckBlock on
    // every network except regtest, so this control holds here because the
    // suite runs on regtest. It asserts that THIS ban does not over-reach.
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_1)), "");
    BOOST_CHECK_EQUAL(CoinbaseRejectReason(Spk(OP_6)), "");
}

// ---------------------------------------------------------------------------
// 5b. The activation release's authority-transaction SHAPE is valid in the
//     genesis binary while dormant.
// ---------------------------------------------------------------------------

// Under the additive design an authority transaction spends the previous
// marker output, carries the M-of-N signatures in THAT input's witness, and
// creates the next marker. The genesis binary must ACCEPT that shape while the
// deployment is dormant (marker input anyone-can-spend, ordinary verification
// for everything else), so that the activation release's M-of-N requirement is
// a pure tightening. Until 2026-09 CheckInputs rejected this exact shape while
// dormant ("bad-*-authority-not-active"), which would have made the asset
// activation a hard fork. The witness below is authority-SHAPED (6 items, tag
// at [2], a 2420-byte item) but proves nothing; the marker input is
// anyone-can-spend, so it connects. The same tx spending a v1 input with that
// witness is rejected by ordinary script verification (authority_skip_gate_tests).
BOOST_AUTO_TEST_CASE(dormant_authority_shape_spending_a_marker_input_connects)
{
    struct Row { opcodetype op; unsigned char tag; int deployment; const char* name; };
    const Row rows[] = {
        { OP_5, 0x55,           Consensus::DEPLOYMENT_USDSOQ, "USDSOQ" },
        { OP_9, BTCSOQ_OP_MINT, Consensus::DEPLOYMENT_BTCSOQ, "BTCSOQ" },
    };
    int cbIdx = 40;
    for (const Row& r : rows) {
        ScopedRegtestWithdrawal off((Consensus::DeploymentPos)r.deployment, 0);

        CMutableTransaction fund = SpendTo(coinbaseTxns[cbIdx++], Spk(r.op));
        Connect(fund);
        const CTransaction funded(fund);

        CMutableTransaction auth;
        auth.nVersion = 2;
        CTxIn in;
        in.prevout = COutPoint(funded.GetHash(), 0);
        in.nSequence = CTxIn::SEQUENCE_FINAL;
        // [0] payout_sig [1] payout_pk [2] tag [3] payload [4] auth_sig [5] authority_set
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(2421, 0x01));
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(1313, 0x00));
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(1, r.tag));
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(32, 0x02));
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(2420, 0x03));
        // CheckTransaction requires the LAST witness item of every input to be
        // 0x00-prefixed (bad-txns-requires-dilithium) unless the tx carries the
        // OP_5 marker exemption. The USDSOQ row is exempt (OP_5 output plus an
        // authority-shaped witness); the BTCSOQ row is NOT, so its last item
        // must be 0x00-prefixed or the genesis binary rejects the shape. That
        // rule is one the genesis binary keeps forever, so the activation
        // release's authority_set item must be 0x00-prefixed
        // (WITNESS_VERSION_FORK_CLASS.md §4.8).
        std::vector<unsigned char> authoritySet(64, 0x04);
        authoritySet[0] = 0x00;
        in.scriptWitness.stack.push_back(authoritySet);
        auth.vin.push_back(in);
        CTxOut nextMarker;
        nextMarker.nValue = funded.vout[0].nValue - 10000;
        nextMarker.scriptPubKey = Spk(r.op);
        auth.vout.push_back(nextMarker);

        BOOST_CHECK_MESSAGE(RejectReasonFor({auth}).empty() && BlockIsValid({auth}),
            r.name << ": an authority-SHAPED spend of a dormant marker input must connect in the "
            "genesis binary. A rejection here is a rule the activation release must relax, "
            "i.e. a hard fork.");
    }
}

// ---------------------------------------------------------------------------
// 6. Reorg over dormant asset shapes leaves asset state untouched.
// ---------------------------------------------------------------------------

// THE ATTACK: while BTCSOQ is dormant, a block carries a raw transaction with
// a v9 marker output and a well-formed BTCSOQ FREEZE envelope (UNFREEZE of an
// arbitrary outpoint). ConnectBlock applies nothing (its BTCSOQ block is
// gated). Before the undo mirrors were gated the same way, disconnecting that
// block REVERSED the op it never applied: the registry gained a phantom
// freeze on the target, and the tracked authority outpoint was overwritten.
// A phantom freeze is a griefing write against a future asset holder.
BOOST_AUTO_TEST_CASE(reorg_over_dormant_asset_shapes_does_not_touch_asset_state)
{
    ScopedRegtestWithdrawal off(Consensus::DEPLOYMENT_BTCSOQ, 0);

    const COutPoint target(uint256S("0x00000000000000000000000000000000000000000000000000000000deadbeef"), 7);
    const COutPoint sentinel(uint256S("0x0000000000000000000000000000000000000000000000000000000000c0ffee"), 3);

    // [tag 0x63][freeze_op 0x01 = UNFREEZE][txid 32][vout 4] = 38-byte push.
    std::vector<unsigned char> envelope;
    envelope.push_back(BTCSOQ_OP_FREEZE);
    envelope.push_back(FREEZE_OP_UNFREEZE);
    envelope.insert(envelope.end(), target.hash.begin(), target.hash.end());
    for (int i = 0; i < 4; i++) envelope.push_back((target.n >> (8 * i)) & 0xff);
    BOOST_REQUIRE_EQUAL(envelope.size(), 38u);

    const CTransaction& cb = coinbaseTxns[35];
    const CAmount inVal = cb.vout[0].nValue;
    CMutableTransaction tx;
    tx.nVersion = 2;
    CTxIn in; in.prevout = COutPoint(cb.GetHash(), 0); in.nSequence = CTxIn::SEQUENCE_FINAL;
    tx.vin.push_back(in);
    CTxOut marker; marker.nValue = inVal - 10000; marker.scriptPubKey = Spk(OP_9);
    tx.vout.push_back(marker);
    CTxOut op; op.nValue = 0; op.scriptPubKey = CScript() << OP_RETURN << envelope;
    tx.vout.push_back(op);
    SignInput(tx, 0, coinbaseSpk, inVal);

    {
        uint8_t tag; std::vector<uint8_t> payload;
        BOOST_REQUIRE_MESSAGE(ParseBTCSOQAuthorityOp(CTransaction(tx), tag, payload) && tag == BTCSOQ_OP_FREEZE,
            "the envelope must parse as a BTCSOQ freeze op, or the attack is not being exercised");
    }

    BOOST_REQUIRE(!pcoinsdbview->IsBTCSOQFrozen(target));
    {
        LOCK(cs_main);
        g_btcsoq_authority_outpoint = sentinel;
    }

    Connect(tx);
    const int tipHeight = chainActive.Height();

    {
        LOCK(cs_main);
        CValidationState st;
        BOOST_REQUIRE(InvalidateBlock(st, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), tipHeight - 1);

    BOOST_CHECK_MESSAGE(!pcoinsdbview->IsBTCSOQFrozen(target),
        "disconnecting a block that carried a dormant BTCSOQ envelope wrote a phantom freeze: "
        "the undo path reversed an op ConnectBlock never applied");
    BOOST_CHECK_MESSAGE(g_btcsoq_authority_outpoint == sentinel,
        "disconnecting a block that carried a dormant v9 marker overwrote the tracked "
        "authority outpoint: the undo path restored state ConnectBlock never advanced");

    LOCK(cs_main);
    g_btcsoq_authority_outpoint = COutPoint();   // do not leak into the next suite
}

// The USDSOQ twin. Regtest's USDSOQ freeze-reversal path is height-gated
// (nUSDSOQAuthorityEnforcementHeight = 7700) and the supply path needs a v7
// output with value, which conservation forbids; the authority-outpoint
// reversal has neither guard. Before the undo gate, disconnecting a block with
// a v5-marker-shaped tx that spends no marker input reverted the tracked
// outpoint to null ("bootstrap disconnected") while USDSOQ was dormant.
BOOST_AUTO_TEST_CASE(reorg_over_dormant_usdsoq_marker_does_not_touch_authority_outpoint)
{
    ScopedRegtestWithdrawal off(Consensus::DEPLOYMENT_USDSOQ, 0);
    const COutPoint sentinel(uint256S("0x0000000000000000000000000000000000000000000000000000000000c0ffee"), 5);

    CMutableTransaction tx = SpendTo(coinbaseTxns[36], Spk(OP_5));
    {
        LOCK(cs_main);
        g_usdsoq_authority_outpoint = sentinel;
    }
    Connect(tx);
    const int tipHeight = chainActive.Height();
    {
        LOCK(cs_main);
        CValidationState st;
        BOOST_REQUIRE(InvalidateBlock(st, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), tipHeight - 1);
    BOOST_CHECK_MESSAGE(g_usdsoq_authority_outpoint == sentinel,
        "disconnecting a block that carried a dormant v5 marker overwrote the tracked USDSOQ "
        "authority outpoint: the undo path restored state ConnectBlock never advanced");

    LOCK(cs_main);
    g_usdsoq_authority_outpoint = COutPoint();
}

// The SoquObscura twin. ConnectBlock writes key images only while the
// deployment is active; the undo path erases the key image derived from the
// last witness item of every spend of a confidential-shaped input. Before the
// gate, disconnecting a block that spent a dormant v4 output with a garbage
// witness erased whatever key image that garbage happened to hash to. Seed
// that hash first so the erasure is observable.
BOOST_AUTO_TEST_CASE(reorg_over_dormant_confidential_spend_does_not_touch_key_images)
{
    const int h = chainActive.Height() + 1;
    BOOST_REQUIRE(!Consensus::DeploymentActiveAtHeight(h, Params().GetConsensus(h),
                                                       Consensus::DEPLOYMENT_SOQUOBSCURA));

    CMutableTransaction fund = SpendTo(coinbaseTxns[37], Spk(OP_4));
    Connect(fund);
    CMutableTransaction sweep = GarbageSweep(CTransaction(fund));
    const LatticeKeyImageHash kiHash =
        LatticeKeyImageHash::FromSerializedKeyImage(sweep.vin[0].scriptWitness.stack.back());
    BOOST_REQUIRE(pcoinsdbview->WriteKeyImage(kiHash.hash, 1));
    BOOST_REQUIRE(pcoinsdbview->HaveKeyImage(kiHash.hash));

    Connect(sweep);
    const int tipHeight = chainActive.Height();
    {
        LOCK(cs_main);
        CValidationState st;
        BOOST_REQUIRE(InvalidateBlock(st, Params(), chainActive.Tip()));
    }
    BOOST_REQUIRE_EQUAL(chainActive.Height(), tipHeight - 1);
    BOOST_CHECK_MESSAGE(pcoinsdbview->HaveKeyImage(kiHash.hash),
        "disconnecting a block that spent a dormant v4 output erased a key image: the undo "
        "path reversed a write ConnectBlock never made");

    pcoinsdbview->EraseKeyImage(kiHash.hash);   // do not leak into the next suite
}

BOOST_AUTO_TEST_SUITE_END()
