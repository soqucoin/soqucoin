// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// block_fee_sum_tests.cpp — ConnectBlock refuses a block whose fees, or whose
// fees plus the subsidy and the migration total, do not fit a CAmount.
//
// ConnectBlock adds each transaction's SOQ fee into one sum, adds the subsidy
// to it, and at the migration height adds the migration total. MAX_MONEY bounds
// one transaction, not the supply, so nothing but the coins in existence bounds
// those sums. Every case drives a block through ConnectBlock (TestBlockValidity)
// over coins seeded into the UTXO set, since no regtest chain can mine them.
//
// The rule adds no limit below the largest CAmount: the boundary cases accept a
// block whose fees are more than four times MAX_MONEY.

#include "test/dilithium_chain_setup.h"

#include "amount.h"
#include "hash.h"
#include "soqucoin.h"

#include <boost/test/unit_test.hpp>

#include <limits>

namespace {

const CAmount AMOUNT_MAX = std::numeric_limits<CAmount>::max();
const CAmount AMOUNT_MIN = std::numeric_limits<CAmount>::min();

//! What each spend pays back to the fixture's key; above the output cost floor.
const CAmount OUT_VALUE = COIN;
//! The largest fee one transaction with one output can pay.
const CAmount MAX_FEE = MAX_MONEY - OUT_VALUE;
//! What is left below the largest CAmount after four fees of MAX_FEE.
const CAmount REST = AMOUNT_MAX - 4 * MAX_FEE;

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

struct BlockFeeSumSetup : public DilithiumChainSetup {
    uint8_t nextTag = 1;

    //! One signed transaction that spends `values` and pays OUT_VALUE back.
    CMutableTransaction SpendCoins(const std::vector<CAmount>& values)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        for (const CAmount value : values) {
            CTxIn in;
            in.prevout = SeedCoin(coinbaseSpk, value, nextTag++);
            in.nSequence = CTxIn::SEQUENCE_FINAL;
            tx.vin.push_back(in);
        }
        tx.vout.push_back(CTxOut(OUT_VALUE, coinbaseSpk));
        for (unsigned int i = 0; i < values.size(); i++)
            SignInput(tx, i, coinbaseSpk, values[i]);
        return tx;
    }

    //! One transaction for each fee, each spending one seeded coin.
    std::vector<CMutableTransaction> SpendsPaying(const std::vector<CAmount>& fees)
    {
        std::vector<CMutableTransaction> txns;
        for (const CAmount fee : fees) {
            BOOST_REQUIRE(fee >= 0 && fee <= MAX_FEE);
            txns.push_back(SpendCoins({fee + OUT_VALUE}));
        }
        return txns;
    }

    //! The subsidy of the block after the tip.
    CAmount NextSubsidy()
    {
        LOCK(cs_main);
        const int nHeight = chainActive.Height() + 1;
        return GetSoqucoinBlockSubsidy(nHeight, Params().GetConsensus(nHeight),
                                       chainActive.Tip()->GetBlockHash());
    }
};

BOOST_FIXTURE_TEST_SUITE(block_fee_sum_tests, BlockFeeSumSetup)

BOOST_AUTO_TEST_CASE(amount_sum_overflows)
{
    BOOST_CHECK(!AmountSumOverflows(0, 0));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MAX, 0));
    BOOST_CHECK(!AmountSumOverflows(0, AMOUNT_MAX));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MAX - 1, 1));
    BOOST_CHECK(AmountSumOverflows(AMOUNT_MAX, 1));
    BOOST_CHECK(AmountSumOverflows(1, AMOUNT_MAX));
    BOOST_CHECK(AmountSumOverflows(AMOUNT_MAX, AMOUNT_MAX));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MAX, AMOUNT_MIN));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MIN, AMOUNT_MAX));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MIN, 0));
    BOOST_CHECK(!AmountSumOverflows(AMOUNT_MIN + 1, -1));
    BOOST_CHECK(AmountSumOverflows(AMOUNT_MIN, -1));
    BOOST_CHECK(AmountSumOverflows(-1, AMOUNT_MIN));
    // Twice MAX_MONEY is representable; five times is not.
    BOOST_CHECK(!AmountSumOverflows(MAX_MONEY, MAX_MONEY));
    BOOST_CHECK(!AmountSumOverflows(4 * MAX_MONEY, AMOUNT_MAX - 4 * MAX_MONEY));
    BOOST_CHECK(AmountSumOverflows(4 * MAX_MONEY, AMOUNT_MAX - 4 * MAX_MONEY + 1));
    BOOST_CHECK(AmountSumOverflows(4 * MAX_MONEY, MAX_MONEY));
}

// Five transactions whose fees sum to one more than the largest CAmount.
BOOST_AUTO_TEST_CASE(fees_one_past_the_largest_amount)
{
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST + 1})),
        "bad-blk-fees-overflow");
}

// Ten transactions at MAX_FEE: the sum is past 2^64, so a sum that wraps comes
// back to a positive amount.
BOOST_AUTO_TEST_CASE(fees_past_two_to_the_64)
{
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying(std::vector<CAmount>(10, MAX_FEE))),
        "bad-blk-fees-overflow");
}

// The fees fit and are the largest CAmount; the subsidy then does not fit.
BOOST_AUTO_TEST_CASE(fees_fit_and_the_subsidy_does_not)
{
    BOOST_REQUIRE(NextSubsidy() > 0);
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST})),
        "bad-blk-reward-overflow");
}

// Fees plus the subsidy equal to the largest CAmount connect; one more does not.
BOOST_AUTO_TEST_CASE(reward_at_the_largest_amount)
{
    const CAmount nSubsidy = NextSubsidy();
    BOOST_REQUIRE(nSubsidy > 0 && nSubsidy < REST);
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST - nSubsidy})),
        "");
    BOOST_CHECK(BlockIsValid(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST - nSubsidy})));
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST - nSubsidy + 1})),
        "bad-blk-reward-overflow");
}

// At the migration height the migration total joins the sum.
BOOST_AUTO_TEST_CASE(reward_with_the_migration_total)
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

    const CAmount nSubsidy = NextSubsidy();
    BOOST_REQUIRE(nSubsidy > 0 && nSubsidy + nTotal < REST);
    BOOST_CHECK(BlockIsValid(
        SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST - nSubsidy - nTotal})));
    BOOST_CHECK_EQUAL(
        RejectReasonFor(SpendsPaying({MAX_FEE, MAX_FEE, MAX_FEE, MAX_FEE, REST - nSubsidy - nTotal + 1})),
        "bad-blk-reward-overflow");
}

// One transaction whose inputs sum past the largest CAmount is refused by the
// input range check, as before.
BOOST_AUTO_TEST_CASE(one_transaction_with_inputs_past_the_largest_amount)
{
    BOOST_CHECK_EQUAL(
        RejectReasonFor({SpendCoins(std::vector<CAmount>(5, MAX_MONEY))}),
        "bad-txns-inputvalues-outofrange");
}

BOOST_AUTO_TEST_SUITE_END()
