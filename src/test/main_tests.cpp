// Copyright (c) 2014-2016 The Bitcoin Core developers
// Copyright (c) 2021-2022 The Soqucoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "validation.h"
#include "net.h"

#include "test/test_bitcoin.h"

#include <boost/signals2/signal.hpp>
#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(main_tests, TestingSetup)

bool ReturnFalse() { return false; }
bool ReturnTrue() { return true; }

BOOST_AUTO_TEST_CASE(test_combiner_all)
{
    boost::signals2::signal<bool (), CombinerAll> Test;
    BOOST_CHECK(Test());
    Test.connect(&ReturnFalse);
    BOOST_CHECK(!Test());
    Test.connect(&ReturnTrue);
    BOOST_CHECK(!Test());
    Test.disconnect(&ReturnFalse);
    BOOST_CHECK(Test());
    Test.disconnect(&ReturnTrue);
    BOOST_CHECK(Test());
}

// Mainnet's chain transaction data is pinned, so verificationprogress reads
// below 1 while a node holds an old tip. Below the pinned count the total is
// the pinned count grown at the pinned rate since the pinned time; past it,
// the tip's own count grown at that rate since the tip's time. A tip with
// the current time reads 1.
BOOST_AUTO_TEST_CASE(mainnet_verification_progress_is_below_one_for_an_old_tip)
{
    const ChainTxData& data = Params(CBaseChainParams::MAIN).TxData();
    BOOST_REQUIRE(data.nTime > 0);
    BOOST_REQUIRE(data.nTxCount > 0);
    BOOST_REQUIRE(data.dTxRate > 0);

    CBlockIndex index;
    index.nChainTx = data.nTxCount / 2;
    index.nTime = data.nTime / 2;
    BOOST_CHECK(GuessVerificationProgress(data, &index) < 0.5);

    index.nChainTx = data.nTxCount;
    index.nTime = data.nTime;
    BOOST_CHECK(GuessVerificationProgress(data, &index) < 1.0);

    index.nChainTx = data.nTxCount + 1;
    index.nTime = GetTime() - 24 * 60 * 60;
    BOOST_CHECK(GuessVerificationProgress(data, &index) < 1.0);

    // A synced node whose last block is ten minutes old still reads 1 to
    // three places.
    index.nTime = GetTime() - 10 * 60;
    BOOST_CHECK(GuessVerificationProgress(data, &index) >= 0.9995);

    // GuessVerificationProgress reads the clock again, which may have moved
    // on by a second.
    index.nTime = GetTime();
    const double progress = GuessVerificationProgress(data, &index);
    BOOST_CHECK(progress > 0.99999 && progress <= 1.0);

    // A tip dated ahead of the clock, which the future-time allowance lets
    // in, reads 1 and no more.
    index.nTime = GetTime() + 60 * 60;
    BOOST_CHECK_EQUAL(GuessVerificationProgress(data, &index), 1.0);
}

BOOST_AUTO_TEST_SUITE_END()
