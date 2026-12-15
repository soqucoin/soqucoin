// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// policy_fee_sum_tests.cpp — the sums of amounts outside block validation: the
// miner's template, mempool accept, the mempool's package sums and
// getblockstats.
//
// MAX_MONEY bounds one transaction and the supply has no cap. The coinbase is
// one transaction, so a template whose fees with the subsidy pass MAX_MONEY
// fails its own validity check. The other sums have no bound but the range of
// CAmount. Every case spends coins seeded into the UTXO set, since no regtest
// chain can mine them.

#include "test/dilithium_chain_setup.h"

#include "amount.h"
#include "chainparams.h"
#include "hash.h"
#include "miner.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "soqucoin.h"
#include "txmempool.h"
#include "util.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <limits>
#include <map>
#include <set>
#include <string>

extern std::map<std::string, std::string> mapArgs; // util.cpp

namespace {

const CAmount AMOUNT_MAX = std::numeric_limits<CAmount>::max();
const CAmount AMOUNT_MIN = std::numeric_limits<CAmount>::min();

//! What each spend pays back to the fixture's key; above the output cost floor.
const CAmount OUT_VALUE = COIN;

//! Turns the mempool log category on for its scope, so LogPrint("mempool", ...)
//! evaluates its arguments; puts the arguments and fDebug back after.
struct MempoolLogOn {
    const std::map<std::string, std::string> savedArgs = mapArgs;
    const bool fSavedDebug = fDebug;
    MempoolLogOn()
    {
        const char* argv[] = {"test_soqucoin", "-debug=mempool"};
        ParseParameters(2, argv);
        mapArgs = savedArgs;
        fDebug = true;
    }
    ~MempoolLogOn()
    {
        fDebug = fSavedDebug;
        const char* argv[] = {"test_soqucoin"};
        ParseParameters(1, argv);
        mapArgs = savedArgs;
    }
};

struct Coin {
    COutPoint out;
    CAmount value;
};

//! Arms the regtest migration rule for one scope and disarms it on exit.
struct MigrationArming {
    MigrationArming(const std::vector<CTxOut>& vOutputs, CAmount nTotal, int nHeight)
    {
        CHashWriter hasher(SER_GETHASH, PROTOCOL_VERSION);
        hasher << vOutputs;
        UpdateRegtestMigrationParams(hasher.GetHash(), nTotal, nHeight, vOutputs);
    }
    ~MigrationArming()
    {
        UpdateRegtestMigrationParams(uint256(), 0, 0, std::vector<CTxOut>());
    }
};

} // namespace

struct PolicyFeeSumSetup : public DilithiumChainSetup {
    uint8_t nextTag = 1;

    PolicyFeeSumSetup() { mempool.setSanityCheck(1.0); }
    ~PolicyFeeSumSetup()
    {
        ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
        mempool.clear();
        LOCK(mempool.cs);
        mempool.mapDeltas.clear();
    }

    Coin Seed(CAmount value) { return {SeedCoin(coinbaseSpk, value, nextTag++), value}; }

    //! A signed spend of `ins` that pays OUT_VALUE back in one output.
    CMutableTransaction Spend(const std::vector<Coin>& ins, uint32_t nSequence = CTxIn::SEQUENCE_FINAL)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        for (const Coin& in : ins)
            tx.vin.push_back(CTxIn(in.out, CScript(), nSequence));
        tx.vout.push_back(CTxOut(OUT_VALUE, coinbaseSpk));
        for (unsigned int i = 0; i < ins.size(); i++)
            SignInput(tx, i, coinbaseSpk, ins[i].value);
        return tx;
    }

    //! A spend of one seeded coin that pays `fee`.
    CMutableTransaction Paying(CAmount fee) { return Spend({Seed(fee + OUT_VALUE)}); }

    //! The first output of a transaction of this fixture.
    static Coin Output(const CMutableTransaction& tx) { return {COutPoint(tx.GetHash(), 0), OUT_VALUE}; }

    //! Sends the transaction to the mempool and returns the refusal, or "".
    std::string Send(const CMutableTransaction& tx, int* pnDoS = nullptr)
    {
        LOCK(cs_main);
        CValidationState state;
        bool fMissingInputs = false;
        if (AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, &fMissingInputs, nullptr, true, 0))
            return std::string();
        int nDoS = 0;
        state.IsInvalid(nDoS);
        if (pnDoS)
            *pnDoS = nDoS;
        return fMissingInputs ? "missing-inputs" : state.GetRejectReason();
    }

    static bool InMempool(const CMutableTransaction& tx) { return mempool.exists(tx.GetHash()); }

    static void Prioritise(const CMutableTransaction& tx, CAmount nDelta)
    {
        mempool.PrioritiseTransaction(tx.GetHash(), tx.GetHash().ToString(), 0, nDelta);
    }

    static CAmount StoredDelta(const CMutableTransaction& tx)
    {
        double dPriority = 0;
        CAmount nDelta = 0;
        mempool.ApplyDeltas(tx.GetHash(), dPriority, nDelta);
        return nDelta;
    }

    static CAmount AncestorFees(const CMutableTransaction& tx)
    {
        LOCK(mempool.cs);
        CTxMemPool::txiter it = mempool.mapTx.find(tx.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        return it->GetModFeesWithAncestors();
    }

    static CAmount DescendantFees(const CMutableTransaction& tx)
    {
        LOCK(mempool.cs);
        CTxMemPool::txiter it = mempool.mapTx.find(tx.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        return it->GetModFeesWithDescendants();
    }

    void CheckMempool()
    {
        LOCK(cs_main);
        mempool.check(pcoinsTip);
    }

    CAmount NextSubsidy()
    {
        LOCK(cs_main);
        const int nHeight = chainActive.Height() + 1;
        return GetSoqucoinBlockSubsidy(nHeight, Params().GetConsensus(nHeight),
                                       chainActive.Tip()->GetBlockHash());
    }

    //! The most fees a template of the next block can hold.
    CAmount FeeCeiling() { return MAX_MONEY - NextSubsidy(); }

    struct Mined {
        std::set<uint256> ids;
        CAmount nFees;
        CAmount nCoinbaseOut;
        bool Holds(const CMutableTransaction& tx) const { return ids.count(tx.GetHash()) != 0; }
    };

    //! Builds the template of the next block from the mempool, solves it and
    //! connects it. The block must become the tip.
    Mined MineTemplate()
    {
        std::unique_ptr<CBlockTemplate> tmpl = BlockAssembler(Params()).CreateNewBlock(coinbaseSpk, true);
        BOOST_REQUIRE(tmpl != nullptr);
        Mined mined;
        mined.nFees = -tmpl->vTxFees[0];
        mined.nCoinbaseOut = tmpl->block.vtx[0]->vout[0].nValue;
        CBlock block = tmpl->block;
        for (size_t i = 1; i < block.vtx.size(); ++i)
            mined.ids.insert(block.vtx[i]->GetHash());
        unsigned int nExtraNonce = 0;
        IncrementExtraNonce(&block, chainActive.Tip(), nExtraNonce);
        while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus(0)))
            ++block.nNonce;
        bool fNewBlock = false;
        ProcessNewBlock(Params(), std::make_shared<const CBlock>(block), true, &fNewBlock);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(),
            "the block built from the template did not connect");
        return mined;
    }

    static UniValue BlockStats(const uint256& hash)
    {
        JSONRPCRequest request;
        request.strMethod = "getblockstats";
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(hash.GetHex());
        request.fHelp = false;
        const CRPCCommand* command = tableRPC["getblockstats"];
        BOOST_REQUIRE(command != nullptr);
        try {
            return (*command->actor)(request);
        } catch (const UniValue& error) {
            BOOST_FAIL("getblockstats: " << find_value(error, "message").get_str());
        }
        return UniValue();
    }
};

BOOST_FIXTURE_TEST_SUITE(policy_fee_sum_tests, PolicyFeeSumSetup)

BOOST_AUTO_TEST_CASE(amount_sum_saturated)
{
    BOOST_CHECK_EQUAL(AmountSumSaturated(0, 0), 0);
    BOOST_CHECK_EQUAL(AmountSumSaturated(2, -5), -3);
    BOOST_CHECK_EQUAL(AmountSumSaturated(4 * MAX_MONEY, -4 * MAX_MONEY), 0);
    // The last sum that fits is exact; it is also an end.
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MAX - 1, 1), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MAX - 2, 1), AMOUNT_MAX - 1);
    BOOST_CHECK(!AmountSumAtEnd(AMOUNT_MAX - 1));
    BOOST_CHECK(AmountSumAtEnd(AMOUNT_MAX));
    // A sum that does not fit is the end on its side.
    BOOST_CHECK_EQUAL(AmountSumSaturated(4 * MAX_MONEY, MAX_MONEY), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(-4 * MAX_MONEY, -MAX_MONEY), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MAX, AMOUNT_MAX), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MIN, AMOUNT_MIN), -AMOUNT_MAX);
    // The lowest CAmount is never a result, so every result can be negated.
    BOOST_CHECK_EQUAL(AmountSumSaturated(-AMOUNT_MAX + 1, -2), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MIN, 0), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(0, AMOUNT_MIN), -AMOUNT_MAX);
    BOOST_CHECK(AmountSumAtEnd(-AMOUNT_MAX));
    BOOST_CHECK(AmountSumAtEnd(AMOUNT_MIN));
    BOOST_CHECK(!AmountSumAtEnd(-AMOUNT_MAX + 1));
    // An end is kept, whichever operand holds it and whatever the other is.
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MAX, -MAX_MONEY), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(-MAX_MONEY, AMOUNT_MAX), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(-AMOUNT_MAX, MAX_MONEY), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(MAX_MONEY, -AMOUNT_MAX), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(AmountSumSaturated(AMOUNT_MAX, -AMOUNT_MAX), AMOUNT_MAX);
}

// Four transactions in the mempool pay more together than a coinbase can
// carry. The template takes the first by fee rate, passes over the second,
// which does not fit, takes the third, which brings the fees to the bound
// exactly, and leaves the fourth. The block connects and the two left out are
// in the next template.
BOOST_AUTO_TEST_CASE(the_template_takes_fees_up_to_the_coinbase_bound)
{
    const CAmount nCeiling = FeeCeiling();
    const CMutableTransaction a = Paying(nCeiling - 5 * COIN);
    const CMutableTransaction b = Paying(10 * COIN);
    const CMutableTransaction c = Paying(5 * COIN);
    const CMutableTransaction d = Paying(COIN);
    for (const CMutableTransaction& tx : {a, b, c, d})
        BOOST_REQUIRE_EQUAL(Send(tx), "");

    const Mined first = MineTemplate();
    BOOST_CHECK(first.Holds(a));
    BOOST_CHECK(!first.Holds(b));
    BOOST_CHECK(first.Holds(c));
    BOOST_CHECK(!first.Holds(d));
    BOOST_CHECK_EQUAL(first.nFees, nCeiling);
    BOOST_CHECK_EQUAL(first.nCoinbaseOut, MAX_MONEY);
    BOOST_CHECK(InMempool(b));
    BOOST_CHECK(InMempool(d));

    const Mined second = MineTemplate();
    BOOST_CHECK(second.Holds(b));
    BOOST_CHECK(second.Holds(d));
    BOOST_CHECK_EQUAL(second.nFees, 11 * COIN);
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// The first transaction leaves one koinu less room than the second pays, so
// the second is left out.
BOOST_AUTO_TEST_CASE(the_template_leaves_out_one_koinu_past_the_bound)
{
    const CAmount nCeiling = FeeCeiling();
    const CMutableTransaction a = Paying(nCeiling - 5 * COIN + 1);
    const CMutableTransaction c = Paying(5 * COIN);
    BOOST_REQUIRE_EQUAL(Send(a), "");
    BOOST_REQUIRE_EQUAL(Send(c), "");

    const Mined mined = MineTemplate();
    BOOST_CHECK(mined.Holds(a));
    BOOST_CHECK(!mined.Holds(c));
    BOOST_CHECK_EQUAL(mined.nFees, nCeiling - 5 * COIN + 1);
    BOOST_CHECK(InMempool(c));
}

// One transaction pays more than any coinbase of this height can carry. It is
// first by fee rate, and the template passes over it and takes the other.
BOOST_AUTO_TEST_CASE(a_fee_above_the_bound_does_not_empty_the_template)
{
    const CMutableTransaction over = Paying(FeeCeiling() + 1);
    const CMutableTransaction b = Paying(10 * COIN);
    BOOST_REQUIRE_EQUAL(Send(over), "");
    BOOST_REQUIRE_EQUAL(Send(b), "");

    const Mined mined = MineTemplate();
    BOOST_CHECK(!mined.Holds(over));
    BOOST_CHECK(mined.Holds(b));
    BOOST_CHECK_EQUAL(mined.nFees, 10 * COIN);
    BOOST_CHECK(InMempool(over));
}

// With the space for priority off, every transaction enters as a package. A
// child brings its parent with it, and the fees of both count against the
// bound: the two leave room for 2 SOQ of fees, so the transaction paying 3 is
// passed over and the one paying 2 is taken.
BOOST_AUTO_TEST_CASE(a_package_is_weighed_whole_against_the_bound)
{
    ForceSetArg("-blockprioritysize", "0");
    const CAmount nCeiling = FeeCeiling();
    const CMutableTransaction parent = Paying(COIN);
    const CMutableTransaction child = Spend({Output(parent), Seed(nCeiling - 3 * COIN)});
    const CMutableTransaction r = Paying(3 * COIN);
    const CMutableTransaction s = Paying(2 * COIN);
    for (const CMutableTransaction& tx : {parent, child, r, s})
        BOOST_REQUIRE_EQUAL(Send(tx), "");

    const Mined mined = MineTemplate();
    BOOST_CHECK(mined.Holds(parent));
    BOOST_CHECK(mined.Holds(child));
    BOOST_CHECK(!mined.Holds(r));
    BOOST_CHECK(mined.Holds(s));
    BOOST_CHECK_EQUAL(mined.nFees, nCeiling);
    BOOST_CHECK_EQUAL(mined.nCoinbaseOut, MAX_MONEY);
    BOOST_CHECK(InMempool(r));
}

// A child that would fit alone does not fit with the parent it brings: the
// package is passed over whole. The parent is then taken on its own fee, and
// the child no longer fits.
BOOST_AUTO_TEST_CASE(a_package_counts_the_fee_of_every_transaction_in_it)
{
    ForceSetArg("-blockprioritysize", "0");
    const CAmount nCeiling = FeeCeiling();
    const CMutableTransaction a = Paying(nCeiling - 3 * COIN);
    const CMutableTransaction parent = Paying(COIN / 2);
    const CMutableTransaction child = Spend({Output(parent), Seed(3 * COIN)});
    for (const CMutableTransaction& tx : {a, parent, child})
        BOOST_REQUIRE_EQUAL(Send(tx), "");

    const Mined mined = MineTemplate();
    BOOST_CHECK(mined.Holds(a));
    BOOST_CHECK(mined.Holds(parent));
    BOOST_CHECK(!mined.Holds(child));
    BOOST_CHECK_EQUAL(mined.nFees, nCeiling - 3 * COIN + COIN / 2);
    BOOST_CHECK(InMempool(child));
}

// At the migration height the coinbase also pays the committed outputs, so
// the room for fees is less by their total.
BOOST_AUTO_TEST_CASE(the_bound_counts_the_migration_total_at_its_height)
{
    std::vector<CTxOut> committed;
    committed.push_back(CTxOut(10 * COIN, CScript() << OP_1 << std::vector<unsigned char>(32, 0xA1)));
    committed.push_back(CTxOut(20 * COIN, CScript() << OP_1 << std::vector<unsigned char>(32, 0xA2)));
    const CAmount nTotal = 30 * COIN;
    int nHeight;
    {
        LOCK(cs_main);
        nHeight = chainActive.Height() + 1;
    }
    MigrationArming arming(committed, nTotal, nHeight);

    const CAmount nCeiling = FeeCeiling() - nTotal;
    const CMutableTransaction a = Paying(nCeiling - 5 * COIN);
    const CMutableTransaction c = Paying(5 * COIN);
    const CMutableTransaction d = Paying(COIN);
    for (const CMutableTransaction& tx : {a, c, d})
        BOOST_REQUIRE_EQUAL(Send(tx), "");

    const Mined mined = MineTemplate();
    BOOST_CHECK(mined.Holds(a));
    BOOST_CHECK(mined.Holds(c));
    BOOST_CHECK(!mined.Holds(d));
    BOOST_CHECK_EQUAL(mined.nFees, nCeiling);
    BOOST_CHECK_EQUAL(mined.nCoinbaseOut, MAX_MONEY - nTotal);
    BOOST_CHECK(InMempool(d));
}

// Five inputs at MAX_MONEY: their sum does not fit a CAmount. The mempool
// refuses the transaction with the reason and the score a block would.
BOOST_AUTO_TEST_CASE(the_mempool_refuses_inputs_past_the_largest_amount)
{
    std::vector<Coin> coins;
    for (int i = 0; i < 5; i++)
        coins.push_back(Seed(MAX_MONEY));
    int nDoS = 0;
    BOOST_CHECK_EQUAL(Send(Spend(coins), &nDoS), "bad-txns-inputvalues-outofrange");
    BOOST_CHECK_EQUAL(nDoS, 100);
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// The refusal comes before the first sum of the inputs is made. The same
// transaction with a relative lock that is not yet met is refused for its
// input values: the lock is read after the first sum.
BOOST_AUTO_TEST_CASE(the_mempool_refuses_the_inputs_before_it_sums_them)
{
    std::vector<Coin> coins;
    for (int i = 0; i < 5; i++)
        coins.push_back(Seed(MAX_MONEY));
    // A relative lock of 1,000 blocks on coins one block deep in a chain of 240.
    BOOST_CHECK_EQUAL(Send(Spend(coins, 1000)), "bad-txns-inputvalues-outofrange");
    // The lock is the reason when the inputs are in range.
    BOOST_CHECK_EQUAL(Send(Spend({Seed(MAX_MONEY)}, 1000)), "non-BIP68-final");
}

// Ten transactions in one chain, each paying 10 billion SOQ. The package sums
// that fit are exact and those that do not read as the largest amount. A fee
// delta is held to MAX_MONEY either way. A saturated sum stays where it is when
// a delta or a block takes a term away, and the mempool's own check passes
// throughout.
BOOST_AUTO_TEST_CASE(the_package_sums_saturate_and_a_fee_delta_is_held)
{
    const CAmount nFee = MAX_MONEY / 2;
    std::vector<CMutableTransaction> chain;
    for (int i = 0; i < 10; i++) {
        std::vector<Coin> ins = {Seed(nFee + (i == 0 ? OUT_VALUE : 0))};
        if (i > 0)
            ins.push_back(Output(chain.back()));
        chain.push_back(Spend(ins));
        BOOST_REQUIRE_EQUAL(Send(chain.back()), "");
    }
    BOOST_CHECK_EQUAL(AncestorFees(chain[8]), 9 * nFee);
    BOOST_CHECK_EQUAL(AncestorFees(chain[9]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[0]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[1]), 9 * nFee);
    CheckMempool();

    // The stored delta stops at MAX_MONEY, then at its negation.
    Prioritise(chain[9], AMOUNT_MAX);
    BOOST_CHECK_EQUAL(StoredDelta(chain[9]), MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[9]), nFee + MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[8]), 2 * nFee + MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[3]), 7 * nFee + MAX_MONEY);
    // Nine fees and the delta do not fit: this sum reaches the end here.
    BOOST_CHECK_EQUAL(DescendantFees(chain[1]), AMOUNT_MAX);
    Prioritise(chain[9], AMOUNT_MAX);
    BOOST_CHECK_EQUAL(StoredDelta(chain[9]), MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[8]), 2 * nFee + MAX_MONEY);
    Prioritise(chain[9], AMOUNT_MIN);
    BOOST_CHECK_EQUAL(StoredDelta(chain[9]), -MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[9]), nFee - MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[8]), 2 * nFee - MAX_MONEY);
    BOOST_CHECK_EQUAL(DescendantFees(chain[3]), 7 * nFee - MAX_MONEY);
    // The sums that were at the end are still there, the one the delta
    // carried there included.
    BOOST_CHECK_EQUAL(AncestorFees(chain[9]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[0]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[1]), AMOUNT_MAX);
    CheckMempool();

    // A delta on a transaction the mempool does not hold is held the same way.
    const CMutableTransaction absent = Paying(COIN);
    Prioritise(absent, AMOUNT_MIN);
    Prioritise(absent, AMOUNT_MIN);
    BOOST_CHECK_EQUAL(StoredDelta(absent), -MAX_MONEY);

    // One fee of the chain fits under the coinbase bound and two do not: the
    // template takes the first transaction alone.
    const Mined mined = MineTemplate();
    BOOST_CHECK_EQUAL(mined.ids.size(), 1u);
    BOOST_CHECK(mined.Holds(chain[0]));
    BOOST_CHECK_EQUAL(mined.nFees, nFee);
    BOOST_CHECK_EQUAL(AncestorFees(chain[8]), 8 * nFee);
    BOOST_CHECK_EQUAL(AncestorFees(chain[9]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[1]), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(DescendantFees(chain[3]), 7 * nFee - MAX_MONEY);
    CheckMempool();
}

// Five transactions are moved to the low end of the order by a fee delta, and
// a child spends them with a parent that pays its own way. The child's ancestor
// sum does not fit and reads as the lowest amount the sums keep. The template
// takes the parent; the child stays last and is not taken, where a sum that
// wrapped on losing the parent's fee would put it first.
BOOST_AUTO_TEST_CASE(a_sum_at_the_low_end_stays_last_when_a_parent_is_mined)
{
    ForceSetArg("-blockprioritysize", "0");
    std::vector<Coin> outs;
    std::vector<CMutableTransaction> lowered;
    for (int i = 0; i < 5; i++) {
        lowered.push_back(Paying(COIN));
        BOOST_REQUIRE_EQUAL(Send(lowered.back()), "");
        Prioritise(lowered.back(), -MAX_MONEY);
        outs.push_back(Output(lowered.back()));
    }
    const CMutableTransaction parent = Paying(10 * COIN);
    BOOST_REQUIRE_EQUAL(Send(parent), "");
    outs.push_back(Output(parent));
    const CMutableTransaction child = Spend(outs);
    BOOST_REQUIRE_EQUAL(Send(child), "");
    BOOST_CHECK_EQUAL(AncestorFees(child), -AMOUNT_MAX);
    CheckMempool();

    const Mined mined = MineTemplate();
    BOOST_CHECK_EQUAL(mined.ids.size(), 1u);
    BOOST_CHECK(mined.Holds(parent));
    BOOST_CHECK(InMempool(child));
    BOOST_CHECK_EQUAL(AncestorFees(child), -AMOUNT_MAX);
    BOOST_CHECK_EQUAL(mempool.size(), 6u);
    CheckMempool();
}

// A replacement must pay more than everything it evicts. The transaction it
// conflicts with has five descendants whose modified fees do not fit a CAmount
// together; the sum reads as the largest amount and the replacement is refused.
BOOST_AUTO_TEST_CASE(a_replacement_is_weighed_against_a_saturated_sum)
{
    const Coin coin = Seed(20 * COIN);
    // Signals replacement; pays 1 SOQ and leaves six outputs to spend.
    CMutableTransaction parent;
    parent.nVersion = 2;
    parent.vin.push_back(CTxIn(coin.out, CScript(), 0));
    for (int i = 0; i < 6; i++)
        parent.vout.push_back(CTxOut(3 * COIN, coinbaseSpk));
    parent.vout[5].nValue = 4 * COIN;
    SignInput(parent, 0, coinbaseSpk, coin.value);
    BOOST_REQUIRE_EQUAL(Send(parent), "");
    for (unsigned int i = 0; i < 5; i++) {
        const CMutableTransaction child = Spend({{COutPoint(parent.GetHash(), i), 3 * COIN}});
        BOOST_REQUIRE_EQUAL(Send(child), "");
        Prioritise(child, MAX_MONEY);
    }
    BOOST_CHECK_EQUAL(DescendantFees(parent), AMOUNT_MAX);

    // Pays 10 SOQ, ten times the fee of the transaction it conflicts with.
    CMutableTransaction replacement;
    replacement.nVersion = 2;
    replacement.vin.push_back(CTxIn(coin.out, CScript(), 0));
    replacement.vout.push_back(CTxOut(10 * COIN, coinbaseSpk));
    SignInput(replacement, 0, coinbaseSpk, coin.value);
    BOOST_CHECK_EQUAL(Send(replacement), "insufficient fee");
    BOOST_CHECK(InMempool(parent));
    BOOST_CHECK_EQUAL(mempool.size(), 6u);
    CheckMempool();
}

// The same shape with the five descendants prioritised down: the conflicts'
// sum reads as the lowest end, the replacement pays more and is accepted, and
// the mempool log line that states the additional fees is formatted.
BOOST_AUTO_TEST_CASE(a_replacement_over_a_sum_at_the_low_end_is_logged)
{
    MempoolLogOn logOn;
    BOOST_REQUIRE(LogAcceptCategory("mempool"));

    const Coin coin = Seed(20 * COIN);
    CMutableTransaction parent;
    parent.nVersion = 2;
    parent.vin.push_back(CTxIn(coin.out, CScript(), 0));
    for (int i = 0; i < 6; i++)
        parent.vout.push_back(CTxOut(3 * COIN, coinbaseSpk));
    parent.vout[5].nValue = 4 * COIN;
    SignInput(parent, 0, coinbaseSpk, coin.value);
    BOOST_REQUIRE_EQUAL(Send(parent), "");
    for (unsigned int i = 0; i < 5; i++) {
        const CMutableTransaction child = Spend({{COutPoint(parent.GetHash(), i), 3 * COIN}});
        BOOST_REQUIRE_EQUAL(Send(child), "");
        Prioritise(child, -MAX_MONEY);
    }
    BOOST_CHECK_EQUAL(DescendantFees(parent), -AMOUNT_MAX);

    CMutableTransaction replacement;
    replacement.nVersion = 2;
    replacement.vin.push_back(CTxIn(coin.out, CScript(), 0));
    replacement.vout.push_back(CTxOut(10 * COIN, coinbaseSpk));
    SignInput(replacement, 0, coinbaseSpk, coin.value);
    BOOST_CHECK_EQUAL(Send(replacement), "");
    BOOST_CHECK(InMempool(replacement));
    BOOST_CHECK(!InMempool(parent));
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
    CheckMempool();
}

// Five transactions in one block, each spending the one before: the outputs of
// the block sum to almost five times MAX_MONEY while the coins are 20 billion
// SOQ. getblockstats reports the largest amount for total_out and the true
// figure for the fees.
//
// The RPC's fee total cannot be driven past the range in a test: a block whose
// fees do not fit is refused by ConnectBlock (block_fee_sum_tests), and the RPC
// reads connected blocks only.
BOOST_AUTO_TEST_CASE(getblockstats_total_out_past_the_largest_amount)
{
    std::vector<CMutableTransaction> txns;
    Coin coin = Seed(MAX_MONEY);
    CAmount nExpectedOut = 0;
    for (int i = 0; i < 5; i++) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.push_back(CTxIn(coin.out, CScript(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(coin.value - COIN, coinbaseSpk));
        SignInput(tx, 0, coinbaseSpk, coin.value);
        coin = {COutPoint(tx.GetHash(), 0), coin.value - COIN};
        if (i < 4)
            nExpectedOut += tx.vout[0].nValue;
        txns.push_back(tx);
    }
    // Four of the five fit; the fifth does not.
    BOOST_REQUIRE(AmountSumOverflows(nExpectedOut, txns[4].vout[0].nValue));

    const CBlock block = CreateAndProcessBlock(txns, coinbaseSpk);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    const UniValue stats = BlockStats(block.GetHash());
    BOOST_CHECK_EQUAL(find_value(stats, "txs").get_int64(), 6);
    BOOST_CHECK_EQUAL(find_value(stats, "total_out").get_int64(), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(find_value(stats, "totalfee").get_int64(), 5 * COIN);
}

BOOST_AUTO_TEST_SUITE_END()
