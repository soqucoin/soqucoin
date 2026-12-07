// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// witness_less_copy_tests.cpp — the mark on the verdict of CheckTransaction's
// rule that every input names an ML-DSA-44 key
// (CTransaction::HasDilithiumSignatures).
//
// The rule reads the witness, which the transaction id does not cover, so its
// verdict is marked as possible corruption and a node that records refused
// transaction ids does not record this one. The mark is the mempool's alone:
// CheckBlock gives the same verdict for a block that holds such a
// transaction, unmarked, so the block is judged as it was before the mark.
// The verdicts of CheckTransaction that read only what the id covers stay
// unmarked.
//
// A second suite sends a transaction through the mempool on a mined regtest
// chain: a script refusal with no score, of a transaction with no witness,
// stays unmarked. With no witness the one such refusal is the relay flag that
// discourages a version 11 program whose rules do not run. Regtest runs
// version 11 from genesis and no startup option moves its three deployments,
// so the case unschedules them for its own scope.
//
// The cases that run a node (the copy from one peer, the transaction from
// another, the orphan path, witness version 6 and the scripts' own refusal)
// are in qa/rpc-tests/p2p-witness-stripped-copy.py.

#include "consensus/params.h"
#include "consensus/validation.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "test/dilithium_chain_setup.h"
#include "test/test_bitcoin.h"
#include "test/testutil.h"
#include "txmempool.h"
#include "uint256.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

//! A witness v1 output.
CTxOut PlainOutput()
{
    return CTxOut(1 * COIN, CScript() << OP_1 << valtype(32, 0x11));
}

//! One input, one output, an empty scriptSig and no witness.
CMutableTransaction SpendWithNoWitness()
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(uint256S("11"), 0);
    tx.vout.push_back(PlainOutput());
    return tx;
}

CMutableTransaction Coinbase()
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vin[0].scriptSig = CScript() << 1 << OP_0;
    tx.vout.push_back(PlainOutput());
    return tx;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(witness_less_copy_tests, BasicTestingSetup)

// With no witness the rule fails for want of the witness, and the verdict is
// marked. The score is the one the rule had.
BOOST_AUTO_TEST_CASE(the_verdict_for_a_transaction_with_no_witness_is_marked)
{
    const CTransaction tx(SpendWithNoWitness());
    BOOST_REQUIRE(!tx.HasWitness());

    CValidationState state;
    BOOST_CHECK(!CheckTransaction(tx, state));
    int nDoS = 0;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), (unsigned int)REJECT_INVALID);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-requires-dilithium");
    BOOST_CHECK(state.CorruptionPossible());
}

// The same transaction id passes the rule with a witness whose last item
// begins 0x00, and fails it with one whose last item begins another byte:
// the verdict follows the witness and not the id.
BOOST_AUTO_TEST_CASE(the_verdict_follows_the_witness_under_one_transaction_id)
{
    const CMutableTransaction bare = SpendWithNoWitness();

    CMutableTransaction keyed = bare;
    keyed.vin[0].scriptWitness.stack.push_back(valtype(2421, 0x22));
    keyed.vin[0].scriptWitness.stack.push_back(valtype(1313, 0x00));
    BOOST_CHECK(keyed.GetHash() == bare.GetHash());
    CValidationState passes;
    BOOST_CHECK(CheckTransaction(CTransaction(keyed), passes));
    BOOST_CHECK(passes.IsValid());
    BOOST_CHECK(!passes.CorruptionPossible());

    CMutableTransaction otherByte = keyed;
    otherByte.vin[0].scriptWitness.stack.back()[0] = 0x01;
    BOOST_CHECK(otherByte.GetHash() == bare.GetHash());
    CValidationState fails;
    BOOST_CHECK(!CheckTransaction(CTransaction(otherByte), fails));
    BOOST_CHECK_EQUAL(fails.GetRejectReason(), "bad-txns-requires-dilithium");
    BOOST_CHECK(fails.CorruptionPossible());
}

// A verdict that reads only what the id covers is not marked: the same
// transaction with its one input named twice.
BOOST_AUTO_TEST_CASE(a_verdict_that_reads_what_the_id_covers_is_not_marked)
{
    CMutableTransaction tx = SpendWithNoWitness();
    tx.vin.push_back(tx.vin[0]);

    CValidationState state;
    BOOST_CHECK(!CheckTransaction(CTransaction(tx), state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-inputs-duplicate");
    BOOST_CHECK(!state.CorruptionPossible());
}

// A block that holds the transaction with no witness is refused with the
// same reason and score, and its verdict is not marked: a marked verdict
// would keep the block from being recorded as invalid.
BOOST_AUTO_TEST_CASE(a_block_that_holds_the_transaction_is_refused_unmarked)
{
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(Coinbase()));
    block.vtx.push_back(MakeTransactionRef(SpendWithNoWitness()));

    CValidationState state;
    BOOST_CHECK(!CheckBlock(block, state, false, false));
    int nDoS = 0;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), (unsigned int)REJECT_INVALID);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-requires-dilithium");
    BOOST_CHECK(!state.CorruptionPossible());

    // The coinbase alone passes, so the verdict above is of the second transaction.
    CBlock coinbaseOnly;
    coinbaseOnly.vtx.push_back(MakeTransactionRef(Coinbase()));
    CValidationState passes;
    BOOST_CHECK_MESSAGE(CheckBlock(coinbaseOnly, passes, false, false), passes.GetRejectReason());
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

//! Sets fRequireStandard for the life of the object and puts back what it found.
struct ScopedRequireStandard {
    const bool previous;
    explicit ScopedRequireStandard(bool value) : previous(fRequireStandard) { fRequireStandard = value; }
    ~ScopedRequireStandard() { fRequireStandard = previous; }
};

//! The three deployments of witness version 11, unscheduled for the life of
//! the object.
struct V11Dormant {
    ScopedRegtestActivation ctv, apo, csfs;
    V11Dormant()
        : ctv(Consensus::DEPLOYMENT_CTV, Consensus::BIP9Deployment::NOT_SCHEDULED),
          apo(Consensus::DEPLOYMENT_APO, Consensus::BIP9Deployment::NOT_SCHEDULED),
          csfs(Consensus::DEPLOYMENT_CSFS, Consensus::BIP9Deployment::NOT_SCHEDULED) {}
};

struct WitnessLessCopyChainSetup : public DilithiumChainSetup {
    ~WitnessLessCopyChainSetup() { mempool.clear(); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(witness_less_copy_mempool_tests, WitnessLessCopyChainSetup)

// A confirmed version 11 output while the version's rules do not run, spent
// by a transaction with no witness and a scriptSig that ends in a 0x00-led
// push, on a node that relays transactions that are not standard. The scripts
// refuse it under the relay flag that discourages the version, with no score,
// and the same check with that flag cleared passes. No witness changes that
// verdict, so it stays unmarked and the id is recorded.
BOOST_AUTO_TEST_CASE(an_unscored_script_refusal_of_a_transaction_with_no_witness_is_not_marked)
{
    const V11Dormant dormant;
    CreateAndProcessBlock({}, coinbaseSpk); // the first coinbase is then mature

    const CTransaction& coinbase = coinbaseTxns[0];
    CMutableTransaction funding;
    funding.nVersion = 2;
    funding.vin.push_back(CTxIn(COutPoint(coinbase.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
    funding.vout.push_back(CTxOut(coinbase.vout[0].nValue - COIN, CScript() << OP_11 << valtype(32, 0x33)));
    SignInput(funding, 0, coinbaseSpk, coinbase.vout[0].nValue);
    const CBlock block = CreateAndProcessBlock({funding}, coinbaseSpk);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    }

    CMutableTransaction spend;
    spend.nVersion = 2;
    spend.vin.push_back(CTxIn(COutPoint(funding.GetHash(), 0), CScript() << valtype(1, 0x00), CTxIn::SEQUENCE_FINAL));
    spend.vout.push_back(CTxOut(funding.vout[0].nValue - COIN, coinbaseSpk));
    const CTransactionRef tx = MakeTransactionRef(spend);
    BOOST_REQUIRE(!tx->HasWitness());

    const ScopedRequireStandard loose(false);
    CValidationState state;
    bool fMissingInputs = false;
    {
        LOCK(cs_main);
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, tx, false, &fMissingInputs, nullptr, true, 0));
    }
    BOOST_CHECK(!fMissingInputs);
    int nDoS = -1;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(nDoS, 0);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), (unsigned int)REJECT_NONSTANDARD);
    BOOST_CHECK_MESSAGE(state.GetRejectReason().find("non-mandatory-script-verify-flag") == 0, state.GetRejectReason());
    BOOST_CHECK(!state.CorruptionPossible());
}

BOOST_AUTO_TEST_SUITE_END()
