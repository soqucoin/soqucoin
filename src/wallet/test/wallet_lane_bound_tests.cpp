// Copyright (c) 2026 The Soqucoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/wallet.h"
#include "wallet/test/wallet_test_fixture.h"

#include <memory>
#include <set>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

// The wallet's bound on the lane weight of a transaction it builds, and the
// largest-first selection it falls back to over the bound.

namespace {

typedef std::set<std::pair<const CWalletTx*, unsigned int> > CoinSet;

const CWallet laneWallet;
std::vector<COutput> laneCoins;
std::vector<std::unique_ptr<CWalletTx> > laneTxs;

void AddCoin(const CAmount& nValue, int nDepth = 6 * 24)
{
    static int nextLockTime = 0;
    CMutableTransaction tx;
    tx.nLockTime = nextLockTime++; // so every transaction has its own hash
    tx.vout.resize(1);
    tx.vout[0].nValue = nValue;
    std::unique_ptr<CWalletTx> wtx(new CWalletTx(&laneWallet, MakeTransactionRef(std::move(tx))));
    laneCoins.push_back(COutput(wtx.get(), 0, nDepth, true, true));
    laneTxs.push_back(std::move(wtx));
}

void EmptyWallet()
{
    laneCoins.clear();
    laneTxs.clear();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(wallet_lane_bound_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(bound_edges)
{
    BOOST_CHECK_EQUAL(MAX_WALLET_TX_LANE_WEIGHT, 100000U);
    BOOST_CHECK(WithinWalletLaneBound(99999));
    BOOST_CHECK(WithinWalletLaneBound(100000));
    BOOST_CHECK(!WithinWalletLaneBound(100001));
}

BOOST_AUTO_TEST_CASE(largest_first_takes_the_fewest_coins)
{
    CoinSet setCoinsRet;
    CAmount nValueRet;

    LOCK(laneWallet.cs_wallet);

    EmptyWallet();
    for (int i = 0; i < 30; i++)
        AddCoin(10 * COIN);
    AddCoin(1000 * COIN);

    // The usual selection covers 255 with small coins; largest-first with the one large coin.
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(255 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet));
    BOOST_CHECK_GE(setCoinsRet.size(), 26U);
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(255 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);
    BOOST_CHECK_EQUAL(nValueRet, 1000 * COIN);

    EmptyWallet();
    for (int i = 0; i < 10; i++)
        AddCoin(10 * COIN);
    for (int i = 0; i < 5; i++)
        AddCoin(100 * COIN);

    BOOST_CHECK(laneWallet.SelectCoinsMinConf(250 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);
    BOOST_CHECK_EQUAL(nValueRet, 300 * COIN);
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(300 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(510 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 6U);
    BOOST_CHECK_EQUAL(nValueRet, 510 * COIN);

    // Short of the target: nothing is returned.
    BOOST_CHECK(!laneWallet.SelectCoinsMinConf(601 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK(setCoinsRet.empty());
    BOOST_CHECK_EQUAL(nValueRet, 0);

    // A coin below the depth asked for is not taken.
    AddCoin(1000 * COIN, 1);
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(250 * COIN, 1, 6, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(nValueRet, 300 * COIN);
    BOOST_CHECK(laneWallet.SelectCoinsMinConf(250 * COIN, 1, 1, 0, laneCoins, setCoinsRet, nValueRet, true));
    BOOST_CHECK_EQUAL(nValueRet, 1000 * COIN);

    EmptyWallet();
}

BOOST_AUTO_TEST_SUITE_END()
