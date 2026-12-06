// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// v6_trailer_relay_tests.cpp — the relay rule for the last witness item of a
// witness v6 (P2WSH-Dilithium) spend.
//
// A v6 witness is [satisfaction items...] [witnessScript] [trailer]. No
// signature covers the trailer and consensus asks only that it begins 0x00
// (CTransaction::HasDilithiumSignatures), so a trailer of another length can
// stand in the place of the one a spend was built with: the transaction id is
// the same and the size is not. While the v6 rules are active, relay policy
// (IsWitnessStandard) takes the trailer in one form, 0x00 and
// STANDARD_V6_PUBKEY_SIZE bytes, the form the builders send. The rule is
// relay's alone: a block may carry any trailer consensus accepts.
//
// Two suites. The first drives the rule through IsWitnessStandard with the v6
// bit of the activation mask set and clear. The second funds the hashed
// time-lock template in a mined regtest block, signs its claim and its refund,
// and gives the mempool and a block each spend as built and with its trailer
// replaced.

#include "chainparams.h"
#include "coins.h"
#include "consensus/params.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "key.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "test/dilithium_chain_setup.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const WitnessVersionMask V6_ACTIVE = WitnessVersionBit(6);
const WitnessVersionMask V6_DORMANT = 0;

//! The length of the trailer the builders send: 0x00 and an ML-DSA-44 public key.
const size_t BUILT = STANDARD_V6_PUBKEY_SIZE + 1;

//! The other lengths: each is standard for a satisfaction item and not for the trailer.
const size_t OTHER_LENGTHS[] = {1, MAX_STANDARD_V6_ITEM_SIZE, STANDARD_V6_PUBKEY_SIZE,
                            STANDARD_V6_SIGNATURE_SIZE, STANDARD_V6_SIGNATURE_SIZE + 1};

//! A trailer of `size` bytes that begins 0x00, as consensus asks, and is
//! filled with another byte.
valtype TrailerOf(size_t size)
{
    valtype t(size, 0x5a);
    if (!t.empty())
        t[0] = 0x00;
    return t;
}

//! [items...] [witnessScript] [trailer]
CScriptWitness WitnessOf(const std::vector<valtype>& items, const valtype& witnessScript, const valtype& trailer)
{
    CScriptWitness w;
    w.stack = items;
    w.stack.push_back(witnessScript);
    w.stack.push_back(trailer);
    return w;
}

valtype Sha256(const valtype& m)
{
    valtype h(32);
    CSHA256().Write(m.data(), m.size()).Finalize(h.data());
    return h;
}

//! A coins view holding one transaction with a 32-byte witness v6, v1 and v11
//! output and a v6 version byte over a 20-byte program, and the verdict of
//! IsWitnessStandard on a spend of them. IsWitnessStandard reads the spent
//! output's script and the witness and verifies neither, so the programs and
//! the witnessScript bytes are placeholders.
struct TrailerStandardnessSetup : public BasicTestingSetup {
    enum { V6 = 0, V1 = 1, V11 = 2, V6_SHORT_PROGRAM = 3 };

    CCoinsView base;
    CCoinsViewCache view;
    CMutableTransaction funding;

    TrailerStandardnessSetup() : view(&base)
    {
        funding.vout.push_back(CTxOut(COIN, CScript() << OP_6 << valtype(32, 0x06)));
        funding.vout.push_back(CTxOut(COIN, CScript() << OP_1 << valtype(32, 0x08)));
        funding.vout.push_back(CTxOut(COIN, CScript() << OP_11 << valtype(32, 0x0b)));
        funding.vout.push_back(CTxOut(COIN, CScript() << OP_6 << valtype(20, 0x0c)));
        view.ModifyCoins(funding.GetHash())->FromTx(funding, 0);
    }

    //! A spend of the funded outputs `outs`, input i carrying witnesses[i].
    CTransaction SpendOf(const std::vector<unsigned int>& outs, const std::vector<CScriptWitness>& witnesses) const
    {
        BOOST_REQUIRE_EQUAL(outs.size(), witnesses.size());
        CMutableTransaction spend;
        for (size_t i = 0; i < outs.size(); ++i) {
            spend.vin.push_back(CTxIn(COutPoint(funding.GetHash(), outs[i])));
            spend.vin[i].scriptWitness = witnesses[i];
        }
        spend.vout.push_back(CTxOut(COIN, CScript() << OP_1 << valtype(32, 0x08)));
        return CTransaction(spend);
    }

    bool Standard(unsigned int out, const CScriptWitness& w, WitnessVersionMask mask) const
    {
        return IsWitnessStandard(SpendOf({out}, {w}), view, mask);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(v6_trailer_relay_policy_tests, TrailerStandardnessSetup)

// The figure: 1,313 bytes, the length of the key item of witness v11.
BOOST_AUTO_TEST_CASE(the_length_is_a_prefixed_public_key)
{
    BOOST_CHECK_EQUAL(BUILT, 1313u);
    BOOST_CHECK_EQUAL(BUILT, (size_t)STANDARD_V11_KEY_ITEM_SIZE);
}

// The trailer is standard at one length, behind any satisfaction items: with
// none, with the items of the hashlock claim and with those of the key-hash
// 2-of-2. With the v6 rules dormant no v6 limit applies.
BOOST_AUTO_TEST_CASE(the_trailer_is_standard_at_one_length)
{
    const size_t lengths[] = {
        0, 1, 2, MAX_STANDARD_V6_ITEM_SIZE - 1, MAX_STANDARD_V6_ITEM_SIZE, MAX_STANDARD_V6_ITEM_SIZE + 1,
        STANDARD_V6_PUBKEY_SIZE - 1, STANDARD_V6_PUBKEY_SIZE, STANDARD_V6_PUBKEY_SIZE + 1, STANDARD_V6_PUBKEY_SIZE + 2,
        STANDARD_V6_SIGNATURE_SIZE - 1, STANDARD_V6_SIGNATURE_SIZE, STANDARD_V6_SIGNATURE_SIZE + 1,
        STANDARD_V6_SIGNATURE_SIZE + 2,
    };
    const valtype script(100, (unsigned char)OP_1);
    const valtype sig(STANDARD_V6_SIGNATURE_SIZE + 1, 0x01);
    const valtype key(STANDARD_V6_PUBKEY_SIZE, 0x04);
    const valtype preimage(32, 0x05);
    const valtype selector(1, 0x01);
    const struct {
        const char* shape;
        std::vector<valtype> items;
    } shapes[] = {
        {"no satisfaction item", {}},
        {"the items of the claim", {sig, key, preimage, selector}},
        {"the items of the 2-of-2", {sig, key, sig, key}},
    };

    for (const auto& shape : shapes) {
        for (const size_t length : lengths) {
            const CScriptWitness w = WitnessOf(shape.items, script, TrailerOf(length));
            const bool expected = (length == BUILT);
            BOOST_CHECK_MESSAGE(Standard(V6, w, V6_ACTIVE) == expected,
                "behind " << shape.shape << " a trailer of " << length << " bytes must be "
                << (expected ? "standard" : "non-standard") << " while v6 is active");
            BOOST_CHECK_MESSAGE(Standard(V6, w, V6_DORMANT),
                "behind " << shape.shape << " a trailer of " << length << " bytes must be standard while v6 is dormant");
        }
    }
}

// The trailer begins 0x00. Consensus asks the same of the last witness item of
// every input, so this half of the rule refuses nothing CheckTransaction lets
// through but a transaction under the authority exemption of
// HasDilithiumSignatures. The bytes after the first are not read.
BOOST_AUTO_TEST_CASE(the_trailer_begins_with_a_zero_byte)
{
    const valtype script(100, (unsigned char)OP_1);

    valtype otherFirstByte = TrailerOf(BUILT);
    otherFirstByte[0] = 0x01;
    BOOST_CHECK(!Standard(V6, WitnessOf({}, script, otherFirstByte), V6_ACTIVE));
    BOOST_CHECK(Standard(V6, WitnessOf({}, script, otherFirstByte), V6_DORMANT));

    BOOST_CHECK(Standard(V6, WitnessOf({}, script, valtype(BUILT, 0x00)), V6_ACTIVE));
    valtype otherBytes(BUILT, 0xff);
    otherBytes[0] = 0x00;
    BOOST_CHECK(Standard(V6, WitnessOf({}, script, otherBytes), V6_ACTIVE));
}

// The length is the trailer's alone: the satisfaction items keep the lengths
// they had, and the trailer does not take the other four.
BOOST_AUTO_TEST_CASE(the_satisfaction_items_keep_their_lengths)
{
    const valtype script(100, (unsigned char)OP_1);
    const size_t standard[] = {0, 1, MAX_STANDARD_V6_ITEM_SIZE, STANDARD_V6_PUBKEY_SIZE, STANDARD_V6_PUBKEY_SIZE + 1,
                               STANDARD_V6_SIGNATURE_SIZE, STANDARD_V6_SIGNATURE_SIZE + 1};
    for (const size_t length : standard) {
        BOOST_CHECK_MESSAGE(Standard(V6, WitnessOf({valtype(length, 0x00)}, script, TrailerOf(BUILT)), V6_ACTIVE),
            "a satisfaction item of " << length << " bytes must be standard");
    }
    BOOST_CHECK(!Standard(V6, WitnessOf({valtype(MAX_STANDARD_V6_ITEM_SIZE + 1, 0x00)}, script, TrailerOf(BUILT)), V6_ACTIVE));
}

// Every v6 input is read: a transaction is refused for the trailer of its
// second input, behind a witness v1 input and behind a v6 input as built.
BOOST_AUTO_TEST_CASE(every_v6_input_is_read)
{
    const valtype script(100, (unsigned char)OP_1);
    const CScriptWitness built = WitnessOf({}, script, TrailerOf(BUILT));
    CScriptWitness plain;
    plain.stack.push_back(valtype(STANDARD_V6_SIGNATURE_SIZE + 1, 0x01));
    plain.stack.push_back(TrailerOf(BUILT));

    BOOST_CHECK(IsWitnessStandard(SpendOf({V1, V6}, {plain, built}), view, V6_ACTIVE));
    for (const size_t length : OTHER_LENGTHS) {
        const CScriptWitness other = WitnessOf({}, script, TrailerOf(length));
        BOOST_CHECK_MESSAGE(!IsWitnessStandard(SpendOf({V1, V6}, {plain, other}), view, V6_ACTIVE),
            "a second input with a trailer of " << length << " bytes, behind a v1 input");
        BOOST_CHECK_MESSAGE(IsWitnessStandard(SpendOf({V1, V6}, {plain, other}), view, V6_DORMANT),
            "the same transaction while v6 is dormant, trailer of " << length << " bytes");
    }
    // Two inputs spend one output here; the rule reads witnesses and judges no conflict
    const CScriptWitness oneByte = WitnessOf({}, script, TrailerOf(1));
    BOOST_CHECK(IsWitnessStandard(SpendOf({V6, V6}, {built, built}), view, V6_ACTIVE));
    BOOST_CHECK(!IsWitnessStandard(SpendOf({V6, V6}, {built, oneByte}), view, V6_ACTIVE));
    BOOST_CHECK(!IsWitnessStandard(SpendOf({V6, V6}, {oneByte, built}), view, V6_ACTIVE));
}

// The rule is for a 32-byte witness v6 program: witness v11 keeps its trailer
// of the one byte 0x00, and a witness v1 input and a v6 version byte over a
// 20-byte program keep a last item of any length.
BOOST_AUTO_TEST_CASE(the_rule_is_for_a_32_byte_v6_program)
{
    WitnessVersionMask everyBit = 0;
    for (int v = 0; v <= 16; ++v)
        everyBit |= WitnessVersionBit(v);

    valtype committed(100, (unsigned char)OP_1);
    committed[0] = WITNESS_V11_SUBVERSION_SCRIPT;
    BOOST_CHECK(Standard(V11, WitnessOf({}, committed, TrailerOf(1)), everyBit));

    const valtype script(100, (unsigned char)OP_1);
    const CScriptWitness oneByte = WitnessOf({}, script, TrailerOf(1));
    BOOST_CHECK(!Standard(V6, oneByte, everyBit));
    BOOST_CHECK(Standard(V6_SHORT_PROGRAM, oneByte, everyBit));
    BOOST_CHECK(Standard(V1, oneByte, everyBit));
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// The chain path: the hashed time-lock template funded in a mined block, its
// claim and its refund as built and with the trailer replaced.
// ---------------------------------------------------------------------------
namespace {

const CAmount FEE = COIN;

//! The height the refund branch waits for, below the fixture's tip.
const int64_t REFUND_HEIGHT = 100;

const std::string NONSTANDARD = "bad-witness-nonstandard";

CScript V6ProgramFor(const CScript& witnessScript)
{
    return CScript() << OP_6 << Sha256(valtype(witnessScript.begin(), witnessScript.end()));
}

//! A party to the contract: an ML-DSA-44 key and the key hash the script
//! commits to.
struct Party {
    CKey key;
    valtype pub;      //!< the raw 1,312-byte key, as the witness carries it
    valtype keyhash;  //!< SHA256 of it, the script literal

    Party()
    {
        key.MakeNewKey(true);
        const CPubKey pk = key.GetPubKey();  // a local first: begin() and end() of one object
        pub.assign(pk.begin(), pk.end());
        keyhash = Sha256(pub);
    }

    //! SIGHASH_ALL over the witnessScript as scriptCode, input 0.
    valtype Sign(const CScript& ws, const CMutableTransaction& mtx, CAmount amount) const
    {
        const CTransaction tx(mtx);
        const uint256 sighash = SignatureHash(ws, tx, 0, SIGHASH_ALL, amount, SIGVERSION_WITNESS_V0, nullptr);
        valtype sig;
        BOOST_REQUIRE(key.Sign(sighash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);
        return sig;
    }
};

//! The hashed time-lock template: the claim on the IF branch, the refund on
//! the ELSE branch.
CScript HtlcScript(const valtype& H, const Party& payee, const Party& payer)
{
    CScript s;
    s << OP_IF
        << OP_SIZE << CScriptNum(32) << OP_EQUALVERIFY
        << OP_SHA256 << H << OP_EQUALVERIFY << payee.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ELSE
        << CScriptNum(REFUND_HEIGHT) << OP_CHECKLOCKTIMEVERIFY << OP_DROP
        << payer.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ENDIF;
    return s;
}

//! What AcceptToMemoryPool said of a transaction, and what a peer's handler
//! reads of it: the reject code, the mark that keeps the transaction id out of
//! the filter of refused ids, and the score against the sender.
struct RelayVerdict {
    bool accepted;
    std::string reason;
    unsigned int code;
    bool corruptionPossible;
    int score;
};

//! Sets fRequireStandard for the life of the object and puts back what it found.
struct ScopedRequireStandard {
    const bool previous;
    explicit ScopedRequireStandard(bool value) : previous(fRequireStandard) { fRequireStandard = value; }
    ~ScopedRequireStandard() { fRequireStandard = previous; }
};

//! Moves the regtest activation height of the v6 deployment, on every consensus
//! tier, for the life of the object, and puts back the height it found.
struct ScopedV6ActivationHeight {
    const int previous;
    explicit ScopedV6ActivationHeight(int nHeight)
        : previous(Params().GetConsensus(0).vDeployments[Consensus::DEPLOYMENT_P2WSH_DILITHIUM].nActivationHeight)
    {
        UpdateRegtestActivationHeight(Consensus::DEPLOYMENT_P2WSH_DILITHIUM, nHeight);
        SelectParams(CBaseChainParams::REGTEST);
    }
    ~ScopedV6ActivationHeight()
    {
        UpdateRegtestActivationHeight(Consensus::DEPLOYMENT_P2WSH_DILITHIUM, previous);
        SelectParams(CBaseChainParams::REGTEST);
    }
};

struct TrailerChainSetup : public DilithiumChainSetup {
    const Party payee, payer;
    const valtype secret;
    const CScript ws;
    CMutableTransaction F;
    CAmount each;

    TrailerChainSetup() : secret(32, 0x07), ws(HtlcScript(Sha256(secret), payee, payer)), each(0) {}

    //! F: coinbase[0] to `n` outputs of the contract, mined.
    void Fund(unsigned int n)
    {
        const CAmount cbValue = coinbaseTxns[0].vout[0].nValue;
        each = (cbValue - FEE) / (CAmount)n;
        BOOST_REQUIRE(each > 2 * FEE);
        F.nVersion = 2;
        F.vin.push_back(CTxIn(COutPoint(coinbaseTxns[0].GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        for (unsigned int i = 0; i < n; ++i)
            F.vout.push_back(CTxOut(each, V6ProgramFor(ws)));
        SignInput(F, 0, coinbaseSpk, cbValue);
        const CBlock bF = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, F), coinbaseSpk);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == bF.GetHash(), "the funding block must connect");
        BOOST_REQUIRE(chainActive.Height() > REFUND_HEIGHT);
    }

    //! The claim of output n as the builders send it:
    //! [sig] [key] [secret] [true selector] [witnessScript] [0x00 and the key].
    CMutableTransaction Claim(unsigned int n) const
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.vin.push_back(CTxIn(COutPoint(F.GetHash(), n), CScript(), CTxIn::SEQUENCE_FINAL));
        S.vout.push_back(CTxOut(each - FEE, coinbaseSpk));
        S.vin[0].scriptWitness = WitnessOf({payee.Sign(ws, S, each), payee.pub, secret, valtype(1, 0x01)},
                                           valtype(ws.begin(), ws.end()), PrefixedPubkey(payee.pub));
        return S;
    }

    //! The refund of output n as the builders send it, locked to the refund
    //! height: [sig] [key] [false selector] [witnessScript] [0x00 and the key].
    CMutableTransaction Refund(unsigned int n) const
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = REFUND_HEIGHT;
        S.vin.push_back(CTxIn(COutPoint(F.GetHash(), n), CScript(), 0xfffffffe));
        S.vout.push_back(CTxOut(each - FEE, coinbaseSpk));
        S.vin[0].scriptWitness = WitnessOf({payer.Sign(ws, S, each), payer.pub, valtype()},
                                           valtype(ws.begin(), ws.end()), PrefixedPubkey(payer.pub));
        return S;
    }

    //! The same transaction with another trailer in the place of its own.
    static CMutableTransaction WithTrailer(const CMutableTransaction& S, const valtype& trailer)
    {
        CMutableTransaction M(S);
        M.vin[0].scriptWitness.stack.back() = trailer;
        return M;
    }

    //! Gives the transaction to the mempool, which keeps it when it accepts.
    RelayVerdict Relay(const CMutableTransaction& S)
    {
        LOCK(cs_main);
        CValidationState st;
        RelayVerdict v;
        v.accepted = AcceptToMemoryPool(mempool, st, MakeTransactionRef(S), false, nullptr, nullptr, true, 0);
        v.reason = v.accepted ? std::string("accepted") : FormatStateMessage(st);
        v.code = st.GetRejectCode();
        v.corruptionPossible = st.CorruptionPossible();
        v.score = 0;
        st.IsInvalid(v.score);
        BOOST_TEST_MESSAGE("relay: " << v.reason);
        return v;
    }

    bool ValidInABlock(const CMutableTransaction& S) { return BlockIsValid(std::vector<CMutableTransaction>(1, S)); }

    bool Unspent(unsigned int n) const
    {
        LOCK(cs_main);
        const CCoins* coins = pcoinsTip->AccessCoins(F.GetHash());
        return coins != nullptr && coins->IsAvailable(n);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(v6_trailer_relay_chain_tests, TrailerChainSetup)

// A claim and a refund of the template, each signed and built with the trailer
// of 0x00 and the signer's key, and the same two transactions with a trailer of
// each other length in its place: the transaction id and the signature hold,
// the size does not. Relay refuses every such form and scores nobody for it,
// the refusal leaves the transaction id free, and the spend as built, of the
// same id, is then accepted and mined. A block may carry any of the forms.
BOOST_AUTO_TEST_CASE(a_trailer_of_another_length_is_refused_at_relay_and_the_spend_as_built_is_mined)
{
    BOOST_REQUIRE_MESSAGE(fRequireStandard,
        "unit tests must run with fRequireStandard set, as mainnet and stagenet do");
    Fund(2);
    const struct {
        const char* name;
        CMutableTransaction built;
    } spends[] = {
        {"claim", Claim(0)},
        {"refund", Refund(1)},
    };

    for (const auto& spend : spends) {
        const uint256 txid = spend.built.GetHash();
        BOOST_CHECK_EQUAL(spend.built.vin[0].scriptWitness.stack.back().size(), BUILT);

        for (const size_t length : OTHER_LENGTHS) {
            const CMutableTransaction other = WithTrailer(spend.built, TrailerOf(length));
            BOOST_CHECK_MESSAGE(other.GetHash() == txid, "the transaction id does not cover the trailer");
            BOOST_CHECK(CTransaction(other).GetWitnessHash() != CTransaction(spend.built).GetWitnessHash());

            // Relay refuses the form, as a witness that may have been changed
            // in flight: no score, and the id stays out of the mempool.
            const RelayVerdict v = Relay(other);
            BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find(NONSTANDARD) != std::string::npos,
                "the " << spend.name << " with a trailer of " << length
                << " bytes must be refused at relay as non-standard; got: " << v.reason);
            BOOST_CHECK_EQUAL(v.code, (unsigned int)REJECT_NONSTANDARD);
            BOOST_CHECK_MESSAGE(v.corruptionPossible,
                "the refusal must be marked as one a changed witness can cause, which keeps the id out of the filter of refused ids");
            BOOST_CHECK_EQUAL(v.score, 0);
            BOOST_CHECK(!mempool.exists(txid));

            // Consensus holds no length: a block with the form connects.
            BOOST_CHECK_MESSAGE(ValidInABlock(other),
                "a block holding the " << spend.name << " with a trailer of " << length << " bytes must connect");

            // The spend as built, of the same id, right after the refusal.
            const RelayVerdict asBuilt = Relay(spend.built);
            BOOST_CHECK_MESSAGE(asBuilt.accepted,
                "the " << spend.name << " as built must be accepted at relay after the refusal of a form of "
                << length << " bytes; got: " << asBuilt.reason);
            BOOST_CHECK(mempool.exists(txid));
            mempool.clear();
        }
    }

    // Both spends as built enter the mempool and are mined from it.
    for (const auto& spend : spends) {
        const RelayVerdict v = Relay(spend.built);
        BOOST_CHECK_MESSAGE(v.accepted, "the " << spend.name << " as built must be accepted at relay; got: " << v.reason);
    }
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
    BOOST_CHECK(Unspent(0) && Unspent(1));
    const CBlock block = CreateAndProcessBlock({spends[0].built, spends[1].built}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the two spends as built must connect");
    BOOST_CHECK(!Unspent(0) && !Unspent(1));
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// The rule is relay's. Without the standardness requirement, as regtest and
// testnet run by default, the mempool takes each form; and a block that holds
// the longest one connects and spends the output.
BOOST_AUTO_TEST_CASE(a_trailer_of_another_length_is_taken_where_standardness_is_not_required_and_in_a_block)
{
    Fund(1);
    const CMutableTransaction built = Claim(0);
    {
        ScopedRequireStandard notRequired(false);
        for (const size_t length : OTHER_LENGTHS) {
            const RelayVerdict v = Relay(WithTrailer(built, TrailerOf(length)));
            BOOST_CHECK_MESSAGE(v.accepted,
                "a trailer of " << length << " bytes must be accepted where standardness is not required; got: " << v.reason);
            mempool.clear();
        }
    }

    const CMutableTransaction longest = WithTrailer(built, TrailerOf(STANDARD_V6_SIGNATURE_SIZE + 1));
    BOOST_CHECK(!Relay(longest).accepted);
    const CBlock block = CreateAndProcessBlock({longest}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the longest form must connect");
    BOOST_CHECK(!Unspent(0));
}

// A block that carried a form of another length is disconnected. The mempool
// takes back the block's transactions under the relay rules, so the spend as
// built returns and the other form does not: its output is unspent again, its
// transaction id is free, and the spend as built under that id is accepted.
BOOST_AUTO_TEST_CASE(a_form_of_another_length_does_not_return_to_the_mempool_when_its_block_is_disconnected)
{
    BOOST_REQUIRE_MESSAGE(fRequireStandard,
        "unit tests must run with fRequireStandard set, as mainnet and stagenet do");
    Fund(2);
    const CMutableTransaction built = Claim(0);
    const CMutableTransaction longest = WithTrailer(built, TrailerOf(STANDARD_V6_SIGNATURE_SIZE + 1));
    const CMutableTransaction control = Claim(1);

    const CBlock block = CreateAndProcessBlock({longest, control}, coinbaseSpk);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the two spends must connect");
    BOOST_CHECK(!Unspent(0) && !Unspent(1));
    BOOST_CHECK_EQUAL(mempool.size(), 0u);

    {
        LOCK(cs_main);
        CValidationState st;
        BOOST_REQUIRE(InvalidateBlock(st, Params(), chainActive.Tip()));
    }
    BOOST_CHECK(Unspent(0) && Unspent(1));
    BOOST_CHECK_MESSAGE(mempool.exists(control.GetHash()), "the spend as built must return to the mempool");
    BOOST_CHECK_MESSAGE(!mempool.exists(built.GetHash()), "the form of another length must not return to the mempool");

    const RelayVerdict v = Relay(built);
    BOOST_CHECK_MESSAGE(v.accepted, "the spend as built must be accepted after the block is disconnected; got: " << v.reason);
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
    mempool.clear();
}

// The first byte is consensus's: a trailer of the standard length that begins
// with another byte is refused by CheckTransaction at relay and in a block.
// The bytes after the first are nobody's: the spend with another 1,312 bytes
// there is accepted at relay under the same transaction id.
BOOST_AUTO_TEST_CASE(the_first_byte_is_held_by_consensus_and_the_bytes_after_it_by_no_rule)
{
    Fund(1);
    const CMutableTransaction built = Claim(0);

    valtype otherFirstByte = TrailerOf(BUILT);
    otherFirstByte[0] = 0x01;
    const CMutableTransaction refused = WithTrailer(built, otherFirstByte);
    const RelayVerdict v = Relay(refused);
    BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("bad-txns-requires-dilithium") != std::string::npos,
        "a trailer that begins 0x01 must be refused by the transaction check; got: " << v.reason);
    BOOST_CHECK_EQUAL(RejectReasonFor({refused}), "bad-txns-requires-dilithium");

    const CMutableTransaction otherBytes = WithTrailer(built, TrailerOf(BUILT));
    BOOST_CHECK(otherBytes.GetHash() == built.GetHash());
    BOOST_CHECK(CTransaction(otherBytes).GetWitnessHash() != CTransaction(built).GetWitnessHash());
    const RelayVerdict same = Relay(otherBytes);
    BOOST_CHECK_MESSAGE(same.accepted, "a trailer of the standard length with other bytes after 0x00 is standard; got: " << same.reason);
    mempool.clear();
}

// The rule follows the v6 deployment. With it not active, as on mainnet below
// block 131,000, relay refuses the spend as built and every other form for one
// reason, as spends of an output of a dormant version, and a block holds no v6
// rule.
BOOST_AUTO_TEST_CASE(no_trailer_rule_applies_while_the_v6_deployment_is_not_active)
{
    BOOST_REQUIRE_MESSAGE(fRequireStandard,
        "unit tests must run with fRequireStandard set, as mainnet and stagenet do");
    Fund(1);
    const CMutableTransaction built = Claim(0);
    const CMutableTransaction oneByte = WithTrailer(built, TrailerOf(1));

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    for (const CMutableTransaction& S : {built, oneByte}) {
        const RelayVerdict v = Relay(S);
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("dormant-witness-version") != std::string::npos,
            "a v6 spend must be refused at relay as a dormant spend while v6 is dormant; got: " << v.reason);
        BOOST_CHECK(v.reason.find(NONSTANDARD) == std::string::npos);
    }
    BOOST_CHECK_MESSAGE(ValidInABlock(oneByte), "a block holding a one-byte trailer must connect while v6 is dormant");
}

BOOST_AUTO_TEST_SUITE_END()
