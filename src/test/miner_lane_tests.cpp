// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// miner_lane_tests.cpp — the two lanes of block assembly, on a mined regtest
// chain with signed ML-DSA-44 spends sent through the mempool.
//
//   The standard lane. A template holds at most -blocklaneweight of
//   transactions that pay less than -blockbulktxfee, counted as four times
//   their virtual size. The lane is strict: a transaction or package enters
//   only while the lane has room for the whole of it.
//
//   The bulk rate. A transaction or package that pays -blockbulktxfee for its
//   virtual size is outside the lane and is bound by the block limits alone.
//
//   The lane's rate. When the lane has no room left for a swap claim of
//   10,476 weight with no unconfirmed parent, estimatefee and
//   estimatesmartfee answer one step above the lowest rate that claim must
//   pass to enter the next template. When the block has no room left for
//   it, they answer one step above the lowest rate taken while the block
//   still had room, and never less than the bulk rate.
//
//   The mempool's rule. The mempool refuses a transaction heavier than the
//   lane that pays less than the bulk rate, which no template takes alone,
//   with the same two settings and the modified fee. A parent so refused is
//   refused though its child would pay the bulk rate for the two.
//
// Neither lane is a rule on blocks. The cases read the template
// CreateNewBlock returns, which TestBlockValidity has checked. Each case
// states, from what it built, the transactions the template must hold; none
// reads the lane's weight from the miner.

#include "amount.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "miner.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "sync.h"
#include "test/dilithium_chain_setup.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validation.h"
#include "version.h"

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

// The option map of util.cpp, which util.h does not declare. A case that
// reads an option's default removes the option, which ForceSetArg cannot.
extern std::map<std::string, std::string> mapArgs;
extern CCriticalSection cs_args;

namespace {

//! The value of each output of the fan the cases spend from.
const CAmount FAN_VALUE = 100 * COIN;
//! The value of each output a case adds to make a transaction heavier.
const CAmount EXTRA_VALUE = COIN;
//! The weight of a swap claim, 2,619 virtual bytes: the sender the lane's
//! rate answers for.
const uint64_t CLAIM_WEIGHT = 10476;

//! An output a case spends, with its value.
struct Prevout {
    COutPoint out;
    CAmount value;
};

struct LaneSetup : public DilithiumChainSetup {
    CMutableTransaction fan;
    const CFeeRate floorRate;
    const CFeeRate bulkRate;

    LaneSetup() : floorRate(DEFAULT_BLOCK_MIN_TX_FEE), bulkRate(DEFAULT_BLOCK_BULK_TX_FEE)
    {
        // Eight more blocks, so that the first eight coinbases are mature.
        for (int i = 0; i < 8; ++i)
            Mine({});
        // The space for priority is off except in the cases that are about it.
        ForceSetArg("-blockprioritysize", "0");

        // Coinbase 0 paid into 70 outputs, confirmed.
        const CTransaction& cb = coinbaseTxns[0];
        fan.nVersion = 2;
        fan.vin.push_back(CTxIn(COutPoint(cb.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        for (int i = 0; i < 70; ++i)
            fan.vout.push_back(CTxOut(FAN_VALUE, coinbaseSpk));
        fan.vout.push_back(CTxOut(cb.vout[0].nValue - 70 * FAN_VALUE - COIN, coinbaseSpk));
        SignInput(fan, 0, coinbaseSpk, cb.vout[0].nValue);
        Mine({fan});
    }

    ~LaneSetup()
    {
        mempool.clear();
        ClearDeltas();
        ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_LANE_WEIGHT));
        ForceSetArg("-blockbulktxfee", FormatMoney(DEFAULT_BLOCK_BULK_TX_FEE));
        ForceSetArg("-blockmintxfee", FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE));
        UnsetArg("-blockmaxweight");
        UnsetArg("-blockmaxsize");
    }

    //! A block on the tip with the given transactions, which must be the new tip.
    void Mine(const std::vector<CMutableTransaction>& txns)
    {
        mempool.clear();
        const CBlock block = CreateAndProcessBlock(txns, coinbaseSpk);
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    }

    static uint64_t VSize(const CMutableTransaction& tx) { return GetVirtualTransactionSize(CTransaction(tx)); }
    //! The weight the lane counts for a transaction: four times its virtual size.
    static uint64_t LaneWeight(const CMutableTransaction& tx) { return WITNESS_SCALE_FACTOR * VSize(tx); }
    //! The weight the block counts for a transaction it holds.
    static uint64_t Weight(const CMutableTransaction& tx) { return GetTransactionWeight(CTransaction(tx)); }

    //! One step of the default -incrementalrelayfee above or below a rate.
    static CFeeRate Above(const CFeeRate& rate) { return CFeeRate(rate.GetFeePerK() + DEFAULT_INCREMENTAL_RELAY_FEE); }
    static CFeeRate Below(const CFeeRate& rate) { return CFeeRate(rate.GetFeePerK() - DEFAULT_INCREMENTAL_RELAY_FEE); }

    //! A signed spend of one output to coinbaseSpk, with `extra` more outputs,
    //! paying `fee`.
    CMutableTransaction SpendWithFee(const COutPoint& out, CAmount value, CAmount fee, unsigned int extra = 0)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.push_back(CTxIn(out, CScript(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(value - extra * EXTRA_VALUE - fee, coinbaseSpk));
        for (unsigned int i = 0; i < extra; ++i)
            tx.vout.push_back(CTxOut(EXTRA_VALUE, coinbaseSpk));
        SignInput(tx, 0, coinbaseSpk, value);
        return tx;
    }

    //! The same, paying `rate` for its virtual size and `adjust` on top.
    CMutableTransaction Spend(const COutPoint& out, CAmount value, const CFeeRate& rate, unsigned int extra = 0, CAmount adjust = 0)
    {
        const uint64_t nSize = VSize(SpendWithFee(out, value, 0, extra));
        return SpendWithFee(out, value, rate.GetFee(nSize) + adjust, extra);
    }

    //! A spend of output n of the fan.
    CMutableTransaction SpendFan(unsigned int n, const CFeeRate& rate, unsigned int extra = 0, CAmount adjust = 0)
    {
        return Spend(COutPoint(fan.GetHash(), n), FAN_VALUE, rate, extra, adjust);
    }

    //! A spend of output n of the fan as heavy as a claim allows, to the
    //! output: the claim a case sends at a rate.
    CMutableTransaction ClaimFan(unsigned int n, const CFeeRate& rate)
    {
        const uint64_t nBase = LaneWeight(SpendFan(n, rate));
        const uint64_t nPerOutput = LaneWeight(SpendFan(n, rate, 1)) - nBase;
        const CMutableTransaction tx = SpendFan(n, rate, (CLAIM_WEIGHT - nBase) / nPerOutput);
        BOOST_REQUIRE(LaneWeight(tx) <= CLAIM_WEIGHT && LaneWeight(tx) + nPerOutput > CLAIM_WEIGHT);
        return tx;
    }

    //! The count of extra outputs that makes a spend of output n of the fan
    //! at `rate` weigh at least nWeight to the lane.
    unsigned int ExtraFor(unsigned int n, const CFeeRate& rate, uint64_t nWeight)
    {
        const uint64_t nBase = LaneWeight(SpendFan(n, rate));
        const uint64_t nPerOutput = LaneWeight(SpendFan(n, rate, 1)) - nBase;
        return nWeight <= nBase ? 0 : (nWeight - nBase + nPerOutput - 1) / nPerOutput;
    }

    //! Sets -blockmaxweight to the 4,000 the coinbase holds, the weight of
    //! `held` and `left`. With `left` at 4 or more the block takes all of
    //! `held`, since four times a virtual size is at most 3 over the weight.
    //! It then has no room for a package of lane weight `left` or more:
    //! TestPackage refuses one that reaches the limit.
    static void CutBlock(const std::vector<CMutableTransaction>& held, uint64_t left)
    {
        BOOST_REQUIRE(left >= 4);
        uint64_t nWeight = 4000 + left;
        for (const CMutableTransaction& tx : held)
            nWeight += Weight(tx);
        ForceSetArg("-blockmaxweight", strprintf("%u", nWeight));
    }

    //! A signed transaction spending `ins` into one output to coinbaseSpk for
    //! each value of `outs`.
    CMutableTransaction MakeTx(const std::vector<Prevout>& ins, const std::vector<CAmount>& outs)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        for (const Prevout& in : ins)
            tx.vin.push_back(CTxIn(in.out, CScript(), CTxIn::SEQUENCE_FINAL));
        for (const CAmount value : outs)
            tx.vout.push_back(CTxOut(value, coinbaseSpk));
        for (size_t i = 0; i < ins.size(); ++i)
            SignInput(tx, i, coinbaseSpk, ins[i].value);
        return tx;
    }

    //! A spend of `in` into nOut outputs, the first the change and the others
    //! `each`, paying `rate`.
    CMutableTransaction Fanned(const Prevout& in, unsigned int nOut, CAmount each, const CFeeRate& rate)
    {
        std::vector<CAmount> outs(nOut, each);
        outs[0] = in.value;
        const uint64_t nSize = VSize(MakeTx({in}, outs));
        outs[0] = in.value - (nOut - 1) * each - rate.GetFee(nSize);
        BOOST_REQUIRE(outs[0] > CENT);
        return MakeTx({in}, outs);
    }

    //! A payment of two inputs, outputs a and b of the fan, paying `rate`.
    CMutableTransaction PayTwo(unsigned int a, unsigned int b, const CFeeRate& rate)
    {
        const std::vector<Prevout> ins = {{COutPoint(fan.GetHash(), a), FAN_VALUE}, {COutPoint(fan.GetHash(), b), FAN_VALUE}};
        const uint64_t nSize = VSize(MakeTx(ins, {2 * FAN_VALUE}));
        return MakeTx(ins, {2 * FAN_VALUE - rate.GetFee(nSize)});
    }

    //! Offers the transaction to the mempool under the settings the case
    //! set. True when the mempool accepts it.
    bool Offer(const CMutableTransaction& tx, CValidationState& state, bool* pfMissingInputs = nullptr)
    {
        LOCK(cs_main);
        bool fMissingInputs = false;
        const bool fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, &fMissingInputs, nullptr, true, 0);
        if (pfMissingInputs)
            *pfMissingInputs = fMissingInputs;
        return fAccepted;
    }
    bool Offer(const CMutableTransaction& tx)
    {
        CValidationState state;
        return Offer(tx, state);
    }

    static void SetLane(uint64_t nWeight) { ForceSetArg("-blocklaneweight", strprintf("%u", nWeight)); }

    //! Sends the transaction to the mempool, which must accept it and hold it
    //! at the virtual size the cases compute. The cases are about block
    //! assembly, so the lane is opened for the acceptance alone: the mempool
    //! refuses a transaction heavier than the lane under the bulk rate, and
    //! still holds one whose fee delta was lowered after it was accepted.
    void Send(const CMutableTransaction& tx)
    {
        const bool fLaneSet = IsArgSet("-blocklaneweight");
        const std::string strLane = GetArg("-blocklaneweight", "");
        SetLane(MAX_BLOCK_WEIGHT);
        CValidationState state;
        const bool fAccepted = Offer(tx, state);
        if (fLaneSet)
            ForceSetArg("-blocklaneweight", strLane);
        else
            UnsetArg("-blocklaneweight");
        BOOST_REQUIRE_MESSAGE(fAccepted, "the mempool refused a transaction of the case: " << state.GetRejectReason());
        LOCK(mempool.cs);
        CTxMemPool::txiter it = mempool.mapTx.find(tx.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        BOOST_REQUIRE_EQUAL(it->GetTxSize(), VSize(tx));
    }

    //! Removes the transaction and its descendants from the mempool.
    static void Remove(const CMutableTransaction& tx) { mempool.removeRecursive(CTransaction(tx)); }

    //! A fee delta on a transaction in the mempool, as prioritisetransaction sets it.
    static void Prioritise(const CMutableTransaction& tx, CAmount nDelta)
    {
        mempool.PrioritiseTransaction(tx.GetHash(), tx.GetHash().ToString(), 0, nDelta);
    }

    //! clear() keeps the fee deltas, so a case that sets one removes it.
    static void ClearDeltas()
    {
        LOCK(mempool.cs);
        mempool.mapDeltas.clear();
    }

    static void UnsetArg(const std::string& name)
    {
        LOCK(cs_args);
        mapArgs.erase(name);
    }

    //! The lane's rate, as the fee RPCs read it.
    static CFeeRate LaneEstimate() { return EstimateLaneFeeRate(); }

    //! The answer of a fee RPC for a target of nBlocks.
    static UniValue CallRpc(const std::string& method, int nBlocks)
    {
        JSONRPCRequest request;
        request.strMethod = method;
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(nBlocks);
        request.fHelp = false;
        const CRPCCommand* command = tableRPC[method];
        BOOST_REQUIRE(command != nullptr);
        return (*command->actor)(request);
    }

    //! A rate an RPC answers, per kB, or -1 where it answers -1.
    static CAmount RpcFeePerK(const UniValue& value) { return value.get_real() < 0 ? -1 : AmountFromValue(value); }

    struct Template {
        std::set<uint256> ids;
        bool Holds(const CMutableTransaction& tx) const { return ids.count(tx.GetHash()) != 0; }
        size_t Count() const { return ids.size(); }
    };

    //! The template of the next block from the mempool as it stands.
    Template Build()
    {
        std::unique_ptr<CBlockTemplate> tmpl = BlockAssembler(Params()).CreateNewBlock(coinbaseSpk, true);
        BOOST_REQUIRE(tmpl != nullptr);
        Template t;
        for (size_t i = 1; i < tmpl->block.vtx.size(); ++i)
            t.ids.insert(tmpl->block.vtx[i]->GetHash());
        return t;
    }

    //! The lane weight of those of `txs` the template holds. A case passes the
    //! transactions it built to sit inside the lane.
    static uint64_t HeldWeight(const Template& t, const std::vector<CMutableTransaction>& txs)
    {
        uint64_t nWeight = 0;
        for (const CMutableTransaction& tx : txs)
            if (t.Holds(tx))
                nWeight += LaneWeight(tx);
        return nWeight;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(miner_lane_tests, LaneSetup)

// Sixty transactions of one input at one low rate are more than the lane
// holds. The template takes the lane's weight of them and no more, at the
// relay minimum under a lowered -blockmintxfee, at five times the default
// floor, and at twice the floor under a lowered -blockmintxfee with
// -blockbulktxfee unset, which keeps the bulk rate's default. With the lane as
// wide as the block, or the bulk rate at the floor, the template takes all
// sixty.
BOOST_AUTO_TEST_CASE(a_flood_below_the_bulk_rate_fills_the_lane_and_no_more)
{
    struct Config {
        const char* blockMinTxFee;
        CFeeRate rate;
        bool fUnsetBulk;
    };
    const Config configs[] = {
        {"0.00001", ::minRelayTxFeeRate, false},
        {"0.01", CFeeRate(5 * DEFAULT_BLOCK_MIN_TX_FEE), false},
        {"0.00001", CFeeRate(2 * DEFAULT_BLOCK_MIN_TX_FEE), true},
    };
    for (const Config& config : configs) {
        mempool.clear();
        ForceSetArg("-blockmintxfee", config.blockMinTxFee);
        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_LANE_WEIGHT));
        if (config.fUnsetBulk)
            UnsetArg("-blockbulktxfee");
        else
            ForceSetArg("-blockbulktxfee", FormatMoney(DEFAULT_BLOCK_BULK_TX_FEE));

        const uint64_t nEach = LaneWeight(SpendFan(0, config.rate));
        for (unsigned int i = 0; i < 60; ++i) {
            const CMutableTransaction tx = SpendFan(i, config.rate);
            BOOST_REQUIRE_EQUAL(LaneWeight(tx), nEach);
            Send(tx);
        }
        const uint64_t nFit = DEFAULT_BLOCK_LANE_WEIGHT / nEach;
        BOOST_REQUIRE(nFit > 0 && nFit < 60);

        BOOST_CHECK_EQUAL(Build().Count(), nFit);

        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_MAX_WEIGHT));
        BOOST_CHECK_EQUAL(Build().Count(), 60u);

        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_LANE_WEIGHT));
        ForceSetArg("-blockbulktxfee", config.blockMinTxFee);
        BOOST_CHECK_EQUAL(Build().Count(), 60u);
    }
}

// Beside a flood, six transactions that pay the bulk rate to the atom are all
// in the template, and the lane still holds its weight of the rest. One atom
// under the bulk rate is in the lane.
BOOST_AUTO_TEST_CASE(the_bulk_rate_is_outside_the_lane)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    std::vector<CMutableTransaction> bulk;
    for (unsigned int i = 0; i < 6; ++i) {
        bulk.push_back(SpendFan(i, bulkRate));
        Send(bulk.back());
    }
    const CMutableTransaction under = SpendFan(6, bulkRate, 0, -1);
    Send(under);
    const uint64_t nEach = LaneWeight(under);
    std::vector<CMutableTransaction> lows;
    for (unsigned int i = 7; i < 62; ++i) {
        lows.push_back(SpendFan(i, low));
        BOOST_REQUIRE_EQUAL(LaneWeight(lows.back()), nEach);
        Send(lows.back());
    }
    const uint64_t nFit = DEFAULT_BLOCK_LANE_WEIGHT / nEach;
    BOOST_REQUIRE(nFit < 56);

    const Template t = Build();
    for (const CMutableTransaction& tx : bulk)
        BOOST_CHECK(t.Holds(tx));
    BOOST_CHECK(t.Holds(under));
    BOOST_CHECK_EQUAL(t.Count(), 6 + nFit);
    BOOST_CHECK_EQUAL(HeldWeight(t, lows) + LaneWeight(under), nFit * nEach);
}

// The lane is strict. Four transactions in the order of their rates: A, a
// heavier one, C and D. The lane has room for A, C and half of D. The heavier
// one does not fit the room A leaves and is passed over, C below it in rate
// is taken, and D is left out. A transaction heavier than the whole lane is
// left out at any rate below the bulk rate and taken at the bulk rate.
BOOST_AUTO_TEST_CASE(the_lane_is_strict)
{
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const CMutableTransaction a = SpendFan(0, CFeeRate(5 * f));
    const CMutableTransaction heavy = SpendFan(1, CFeeRate(4 * f), 30);
    const CMutableTransaction c = SpendFan(2, CFeeRate(3 * f));
    const CMutableTransaction d = SpendFan(3, CFeeRate(2 * f));
    const uint64_t nLane = LaneWeight(a) + LaneWeight(c) + LaneWeight(d) / 2;
    BOOST_REQUIRE(LaneWeight(heavy) > nLane - LaneWeight(a));
    BOOST_REQUIRE(LaneWeight(heavy) <= nLane);
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
    Send(a);
    Send(heavy);
    Send(c);
    Send(d);

    Template t = Build();
    BOOST_CHECK(t.Holds(a));
    BOOST_CHECK(!t.Holds(heavy));
    BOOST_CHECK(t.Holds(c));
    BOOST_CHECK(!t.Holds(d));
    BOOST_CHECK_EQUAL(t.Count(), 2u);

    // Heavier than the lane: one atom under the bulk rate, then at it.
    const CMutableTransaction overUnder = SpendFan(4, bulkRate, 40, -1);
    const CMutableTransaction overAt = SpendFan(5, bulkRate, 40);
    BOOST_REQUIRE(LaneWeight(overUnder) > nLane);
    Send(overUnder);
    Send(overAt);
    t = Build();
    BOOST_CHECK(!t.Holds(overUnder));
    BOOST_CHECK(t.Holds(overAt));
    BOOST_CHECK(t.Holds(a));
    BOOST_CHECK(t.Holds(c));
    BOOST_CHECK_EQUAL(t.Count(), 3u);
}

// A package is counted whole. With a lane too small for any transaction of
// the case, a parent at a low rate and its child are both left out while the
// child pays the bulk rate for itself alone, and both are taken when the
// child pays the bulk rate for the two.
BOOST_AUTO_TEST_CASE(a_package_pays_the_bulk_rate_for_the_whole_of_it)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const CMutableTransaction parent = SpendFan(0, low);
    const CAmount parentFee = FAN_VALUE - parent.vout[0].nValue;
    const COutPoint parentOut(parent.GetHash(), 0);
    ForceSetArg("-blocklaneweight", strprintf("%u", LaneWeight(parent) / 2));
    Send(parent);

    const CMutableTransaction alone = Spend(parentOut, parent.vout[0].nValue, bulkRate);
    Send(alone);
    Template t = Build();
    BOOST_CHECK_EQUAL(t.Count(), 0u);

    mempool.clear();
    Send(parent);
    const uint64_t nBoth = VSize(parent) + VSize(alone);
    const CMutableTransaction child = SpendWithFee(parentOut, parent.vout[0].nValue, bulkRate.GetFee(nBoth) - parentFee);
    BOOST_REQUIRE_EQUAL(VSize(child), VSize(alone));
    Send(child);
    t = Build();
    BOOST_CHECK(t.Holds(parent));
    BOOST_CHECK(t.Holds(child));
    BOOST_CHECK_EQUAL(t.Count(), 2u);
}

// A child of two parents, one that pays the bulk rate for itself and the
// child, one small at a low rate. The lane has room for the small parent and
// not for it with the child. The first parent is taken outside the lane, the
// child with the small parent is passed over, and the small parent is taken
// alone. The child stays out: the fee of the first parent is in the block and
// is not counted for the child again. It stays out too under a fee delta on
// the small parent that would carry it past the bulk rate: the delta is in
// the block with the small parent.
BOOST_AUTO_TEST_CASE(a_fee_already_in_the_block_is_not_counted_again)
{
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const CMutableTransaction small = SpendFan(1, CFeeRate(2 * f));

    // The child's size does not depend on its values, so a first build measures it.
    CMutableTransaction child;
    child.nVersion = 2;
    child.vin.push_back(CTxIn(COutPoint(uint256(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
    child.vin.push_back(CTxIn(COutPoint(small.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
    child.vout.push_back(CTxOut(COIN, coinbaseSpk));
    SignInput(child, 0, coinbaseSpk, COIN);
    SignInput(child, 1, coinbaseSpk, small.vout[0].nValue);
    const uint64_t nChild = VSize(child);

    const uint64_t nPaying = VSize(SpendFan(0, bulkRate));
    const CMutableTransaction paying = SpendWithFee(COutPoint(fan.GetHash(), 0), FAN_VALUE, bulkRate.GetFee(nPaying + nChild));
    const CAmount in = paying.vout[0].nValue + small.vout[0].nValue;
    child.vin[0].prevout = COutPoint(paying.GetHash(), 0);
    child.vout[0].nValue = in - CFeeRate(5 * f).GetFee(nChild);
    SignInput(child, 0, coinbaseSpk, paying.vout[0].nValue);
    SignInput(child, 1, coinbaseSpk, small.vout[0].nValue);
    BOOST_REQUIRE_EQUAL(VSize(child), nChild);

    const uint64_t nLane = LaneWeight(small) + LaneWeight(small) / 2;
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
    Send(paying);
    Send(small);
    Send(child);

    Template t = Build();
    BOOST_CHECK(t.Holds(paying));
    BOOST_CHECK(t.Holds(small));
    BOOST_CHECK(!t.Holds(child));
    BOOST_CHECK_EQUAL(t.Count(), 2u);

    // The delta is the bulk rate's fee for the child. The paying parent is
    // still ahead of the small one, the two being of one size, so the child
    // waits on the small parent when it enters.
    BOOST_REQUIRE_EQUAL(VSize(small), nPaying);
    BOOST_REQUIRE(LaneWeight(child) > nLane);
    Prioritise(small, bulkRate.GetFee(nChild));
    t = Build();
    BOOST_CHECK(t.Holds(paying));
    BOOST_CHECK(t.Holds(small));
    BOOST_CHECK(!t.Holds(child));
    BOOST_CHECK_EQUAL(t.Count(), 2u);
}

// A fee delta on a parent counts for its descendants until the parent is in
// the block, and no longer. A parent at five times the bulk rate and one at
// twice the floor with a raised delta share a child at twice the floor, and
// a chain of 20 spends at twice the floor descends from the child. The first
// parent enters, then the raised one. The child and the chain then pay
// twice the floor, the lane has no room for them, and they are left out. In
// the second form the space for priority is on, and the first parent is one
// of the seven spends of mature coinbases it takes.
BOOST_AUTO_TEST_CASE(a_fee_delta_is_in_the_block_with_its_parent)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    for (int form = 0; form < 2; ++form) {
        mempool.clear();
        ClearDeltas();
        std::vector<CMutableTransaction> aged;
        CMutableTransaction first;
        if (form == 0) {
            ForceSetArg("-blockprioritysize", "0");
            first = SpendFan(0, CFeeRate(5 * DEFAULT_BLOCK_BULK_TX_FEE));
        } else {
            ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
            for (unsigned int k = 1; k <= 7; ++k) {
                const CTransaction& cb = coinbaseTxns[k];
                aged.push_back(Spend(COutPoint(cb.GetHash(), 0), cb.vout[0].nValue, ::minRelayTxFeeRate));
            }
            first = aged[0];
        }
        const CMutableTransaction boosted = SpendFan(1, low);
        const std::vector<Prevout> ins = {{COutPoint(first.GetHash(), 0), first.vout[0].nValue}, {COutPoint(boosted.GetHash(), 0), boosted.vout[0].nValue}};
        const CAmount in = first.vout[0].nValue + boosted.vout[0].nValue;
        const CMutableTransaction child = MakeTx(ins, {in - low.GetFee(VSize(MakeTx(ins, {in})))});
        std::vector<CMutableTransaction> chain;
        Prevout prev = {COutPoint(child.GetHash(), 0), child.vout[0].nValue};
        for (int i = 0; i < 20; ++i) {
            chain.push_back(Fanned(prev, 30, 2 * CENT, low));
            prev = {COutPoint(chain.back().GetHash(), 0), chain.back().vout[0].nValue};
        }
        const uint64_t nLane = (form == 0 ? 0 : 7 * LaneWeight(first)) + LaneWeight(boosted) / 2;
        const CAmount nDelta = form == 0 ? 3 * bulkRate.GetFee(VSize(boosted)) : 1000 * COIN;
        ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
        if (form == 0)
            Send(first);
        for (const CMutableTransaction& tx : aged)
            Send(tx);
        Send(boosted);
        Send(child);
        for (const CMutableTransaction& tx : chain)
            Send(tx);
        Prioritise(boosted, nDelta);

        const Template t = Build();
        BOOST_CHECK(t.Holds(first));
        BOOST_CHECK(t.Holds(boosted));
        BOOST_CHECK(!t.Holds(child));
        size_t nChain = 0;
        for (const CMutableTransaction& tx : chain)
            nChain += t.Holds(tx);
        BOOST_CHECK_EQUAL(nChain, 0u);
        BOOST_CHECK_EQUAL(HeldWeight(t, aged), aged.size() * LaneWeight(first));
        BOOST_CHECK_EQUAL(t.Count(), form == 0 ? 2u : 8u);
    }
}

// A lowered delta is in the block with its parent too. A parent with its fee
// lowered to none by a delta enters with a child that pays the bulk rate for
// the two. Its other child, of a parent at five times the bulk rate as well,
// pays the bulk rate for itself and is heavier than the lane. Once both
// parents are in the block, that child pays the bulk rate on its own fee and
// is taken outside the lane.
BOOST_AUTO_TEST_CASE(a_lowered_fee_delta_is_in_the_block_with_its_parent)
{
    const CMutableTransaction first = SpendFan(0, CFeeRate(5 * DEFAULT_BLOCK_BULK_TX_FEE));
    const CMutableTransaction lowered = SpendFan(1, CFeeRate(2 * DEFAULT_BLOCK_MIN_TX_FEE), 1);
    const COutPoint loweredOut(lowered.GetHash(), 0);
    const uint64_t nPayer = VSize(SpendWithFee(loweredOut, lowered.vout[0].nValue, 0));
    const CMutableTransaction payer = SpendWithFee(loweredOut, lowered.vout[0].nValue, bulkRate.GetFee(VSize(lowered) + nPayer));
    const std::vector<Prevout> ins = {{COutPoint(first.GetHash(), 0), first.vout[0].nValue}, {COutPoint(lowered.GetHash(), 1), EXTRA_VALUE}};
    const CAmount in = first.vout[0].nValue + EXTRA_VALUE;
    const CMutableTransaction child = MakeTx(ins, {in - bulkRate.GetFee(VSize(MakeTx(ins, {in})))});
    ForceSetArg("-blocklaneweight", strprintf("%u", LaneWeight(child) - 1));
    Send(first);
    Send(lowered);
    Send(payer);
    Send(child);
    Prioritise(lowered, -(FAN_VALUE - lowered.vout[0].nValue - lowered.vout[1].nValue));

    const Template t = Build();
    BOOST_CHECK(t.Holds(first));
    BOOST_CHECK(t.Holds(lowered));
    BOOST_CHECK(t.Holds(payer));
    BOOST_CHECK(t.Holds(child));
    BOOST_CHECK_EQUAL(t.Count(), 4u);
}

// The space for priority is inside the lane. Two spends of mature coinbases
// pay the relay minimum, which is below the block floor, so only the space
// for priority admits them. The one heavier than the lane is left out. The
// other is taken and takes room in the lane: of the transactions at twice the
// floor, the lane then holds one where it held two.
BOOST_AUTO_TEST_CASE(the_space_for_priority_is_inside_the_lane)
{
    ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const CAmount coinbaseValue = coinbaseTxns[1].vout[0].nValue;
    const CMutableTransaction aged = Spend(COutPoint(coinbaseTxns[1].GetHash(), 0), coinbaseValue, ::minRelayTxFeeRate);
    const CMutableTransaction agedHeavy = Spend(COutPoint(coinbaseTxns[2].GetHash(), 0), coinbaseValue, ::minRelayTxFeeRate, 70);
    const std::vector<CMutableTransaction> plain = {SpendFan(0, low), SpendFan(1, low), SpendFan(2, low)};
    const uint64_t nLane = 2 * LaneWeight(plain[0]) + LaneWeight(plain[0]) / 2;
    BOOST_REQUIRE_EQUAL(LaneWeight(aged), LaneWeight(plain[0]));
    BOOST_REQUIRE(LaneWeight(agedHeavy) > nLane);
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));

    for (const CMutableTransaction& tx : plain)
        Send(tx);
    BOOST_CHECK_EQUAL(Build().Count(), 2u);

    Send(aged);
    Send(agedHeavy);
    const Template t = Build();
    BOOST_CHECK(t.Holds(aged));
    BOOST_CHECK(!t.Holds(agedHeavy));
    BOOST_CHECK_EQUAL(t.Count(), 2u);
    BOOST_CHECK_EQUAL(HeldWeight(t, plain), LaneWeight(plain[0]));
    BOOST_CHECK(HeldWeight(t, plain) + LaneWeight(aged) <= nLane);
}

// The lane's rate for the fee estimate. Zero while the lane has room for a
// claim after what the mempool holds. Once it has not, the rate is one step
// above the lowest rate a claim must pass, a claim that pays it is in the
// next template, and estimatesmartfee answers it for the target asked. The
// step is the default's when -incrementalrelayfee is lower. A child whose
// parent pays the bulk rate for the two counts at its own rate once the
// parent is in the block. A lane full one atom under the bulk rate answers
// the bulk rate.
BOOST_AUTO_TEST_CASE(the_estimate_is_the_rate_that_enters_the_lane)
{
    const CFeeRate flood(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const CFeeRate lane = Above(flood);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);

    for (unsigned int i = 0; i < 40; ++i)
        Send(SpendFan(i, flood));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);

    for (unsigned int i = 40; i < 60; ++i)
        Send(SpendFan(i, flood));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), lane.GetFeePerK());

    const CMutableTransaction atFlood = SpendFan(60, flood);
    const CMutableTransaction atLane = ClaimFan(61, lane);
    Send(atFlood);
    Send(atLane);
    BOOST_CHECK(Build().Holds(atLane));

    const UniValue smart = CallRpc("estimatesmartfee", 6);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(smart, "feerate")), lane.GetFeePerK());
    BOOST_CHECK_EQUAL(find_value(smart, "blocks").get_int(), 6);

    {
        const CFeeRate previous = ::incrementalRelayFee;
        ::incrementalRelayFee = CFeeRate(0);
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), lane.GetFeePerK());
        ::incrementalRelayFee = previous;
    }

    mempool.clear();
    std::vector<CMutableTransaction> children;
    for (unsigned int i = 0; i < 55; ++i) {
        const uint64_t nSize = VSize(SpendFan(i, flood));
        const CMutableTransaction parent = SpendWithFee(COutPoint(fan.GetHash(), i), FAN_VALUE, bulkRate.GetFee(2 * nSize));
        Send(parent);
        children.push_back(Spend(COutPoint(parent.GetHash(), 0), parent.vout[0].nValue, flood));
        Send(children.back());
    }
    const uint64_t nFit = DEFAULT_BLOCK_LANE_WEIGHT / LaneWeight(children[0]);
    BOOST_REQUIRE(nFit < 55 && nFit * LaneWeight(children[0]) + CLAIM_WEIGHT > DEFAULT_BLOCK_LANE_WEIGHT);
    const Template t = Build();
    BOOST_CHECK_EQUAL(t.Count(), 55 + nFit);
    BOOST_CHECK_EQUAL(HeldWeight(t, children), nFit * LaneWeight(children[0]));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), lane.GetFeePerK());
    const CMutableTransaction claim = ClaimFan(60, lane);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));

    mempool.clear();
    for (unsigned int i = 0; i < 60; ++i)
        Send(SpendFan(i, bulkRate, 0, -1));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), bulkRate.GetFeePerK());
}

// The lowest rate a claim must pass, not the last the lane takes. Sixty
// spends at falling rates, 61 to 2 times the floor, and a lane with room for
// forty of them and a claim. The template takes 42; a claim enters only
// ahead of the 41st, at 21 times the floor. A claim at the answer is in, and
// so is a payment of two inputs; a claim one step below the 41st is out.
BOOST_AUTO_TEST_CASE(the_estimate_answers_for_a_claim)
{
    BOOST_CHECK_EQUAL(LANE_ESTIMATE_WEIGHT, CLAIM_WEIGHT);
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const uint64_t nEach = LaneWeight(SpendFan(0, floorRate));
    const uint64_t nLane = 40 * nEach + CLAIM_WEIGHT;
    BOOST_REQUIRE_EQUAL(nLane / nEach, 42u);
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
    std::vector<CMutableTransaction> pays;
    for (unsigned int i = 0; i < 60; ++i) {
        pays.push_back(SpendFan(i, CFeeRate((61 - i) * f)));
        BOOST_REQUIRE_EQUAL(LaneWeight(pays.back()), nEach);
        Send(pays.back());
    }
    const Template t = Build();
    BOOST_CHECK(t.Holds(pays[41]));
    BOOST_CHECK(!t.Holds(pays[42]));
    BOOST_CHECK_EQUAL(t.Count(), 42u);
    BOOST_CHECK_EQUAL(HeldWeight(t, pays), 42 * nEach);

    const CFeeRate expected = Above(CFeeRate(21 * f));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());

    const CMutableTransaction claim = ClaimFan(60, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
    Remove(claim);

    const CMutableTransaction payment = PayTwo(61, 62, expected);
    Send(payment);
    BOOST_CHECK(Build().Holds(payment));
    Remove(payment);

    const CMutableTransaction below = ClaimFan(63, Below(CFeeRate(21 * f)));
    Send(below);
    BOOST_CHECK(!Build().Holds(below));
}

// The space for priority comes first in the template and the lane's rate
// counts what it takes. Seven spends of mature coinbases at the relay
// minimum fill the space for priority and take seven spends' weight of the
// lane. The sixty spends of the case above then enter up to the 35th, and a
// claim enters only ahead of the 34th, at 28 times the floor.
BOOST_AUTO_TEST_CASE(the_estimate_counts_the_space_for_priority)
{
    ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const uint64_t nEach = LaneWeight(SpendFan(0, floorRate));
    const uint64_t nLane = 40 * nEach + CLAIM_WEIGHT;
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
    std::vector<CMutableTransaction> aged;
    for (unsigned int k = 1; k <= 7; ++k) {
        const CTransaction& cb = coinbaseTxns[k];
        aged.push_back(Spend(COutPoint(cb.GetHash(), 0), cb.vout[0].nValue, ::minRelayTxFeeRate));
        BOOST_REQUIRE_EQUAL(LaneWeight(aged.back()), nEach);
        Send(aged.back());
    }
    std::vector<CMutableTransaction> pays;
    for (unsigned int i = 0; i < 60; ++i) {
        pays.push_back(SpendFan(i, CFeeRate((61 - i) * f)));
        BOOST_REQUIRE_EQUAL(LaneWeight(pays.back()), nEach);
        Send(pays.back());
    }
    const Template t = Build();
    BOOST_CHECK_EQUAL(HeldWeight(t, aged), 7 * nEach);
    BOOST_CHECK(t.Holds(pays[34]));
    BOOST_CHECK(!t.Holds(pays[35]));
    BOOST_CHECK_EQUAL(t.Count(), 42u);

    const CFeeRate expected = Above(CFeeRate(28 * f));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());

    const CMutableTransaction claim = ClaimFan(60, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
    Remove(claim);

    const CMutableTransaction below = ClaimFan(61, Below(CFeeRate(28 * f)));
    Send(below);
    BOOST_CHECK(!Build().Holds(below));
}

// The lowest rate, where a later step pays more. A parent at twice the floor
// with two children: the first pays for the two at a rate the second child
// does not reach with the parent, and the second then enters alone at its
// own higher rate. A claim has room only ahead of the second child, so the
// first package's rate is the one it must pass. A claim one step above it is
// in, and one step below it is out.
BOOST_AUTO_TEST_CASE(the_estimate_is_the_lowest_rate_not_the_last)
{
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const CMutableTransaction a = SpendFan(0, CFeeRate(2 * f), 1);
    const CMutableTransaction c2 = Spend(COutPoint(a.GetHash(), 1), EXTRA_VALUE, CFeeRate(30 * f));
    const CMutableTransaction c1 = Spend(COutPoint(a.GetHash(), 0), a.vout[0].nValue, CFeeRate(20 * f));
    const CAmount feeA = FAN_VALUE - a.vout[0].nValue - a.vout[1].nValue;
    const CAmount feeC2 = EXTRA_VALUE - c2.vout[0].nValue;
    const CFeeRate first(feeA + feeC2, VSize(a) + VSize(c2));
    const CMutableTransaction low = ClaimFan(2, Below(first));
    const uint64_t nLane = LaneWeight(a) + LaneWeight(c2) + LaneWeight(c1) + LaneWeight(low) - 1;
    BOOST_REQUIRE(LaneWeight(a) + LaneWeight(c2) + CLAIM_WEIGHT <= nLane);
    BOOST_REQUIRE(LaneWeight(a) + LaneWeight(c2) + LaneWeight(c1) + CLAIM_WEIGHT > nLane);
    BOOST_REQUIRE(first < CFeeRate(20 * f));
    ForceSetArg("-blocklaneweight", strprintf("%u", nLane));
    Send(a);
    Send(c2);
    Send(c1);
    Send(low);

    Template t = Build();
    BOOST_CHECK(t.Holds(a));
    BOOST_CHECK(t.Holds(c2));
    BOOST_CHECK(t.Holds(c1));
    BOOST_CHECK(!t.Holds(low));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(first).GetFeePerK());

    const CMutableTransaction claim = ClaimFan(1, Above(first));
    Send(claim);
    t = Build();
    BOOST_CHECK(t.Holds(claim));
    BOOST_CHECK(!t.Holds(low));
}

// Pairs fill the lane though each child pays the bulk rate for itself: a
// package is counted whole. Twenty-four pairs of a parent at twice the floor
// and a child at the bulk rate leave no room for a claim. The lane's rate is
// one step above the pairs', estimatefee and estimatesmartfee answer it, a
// claim at it is in, and a claim one step below the pairs' rate is out.
BOOST_AUTO_TEST_CASE(the_estimate_counts_a_package_whole)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    CAmount pairFees = 0;
    uint64_t nPairSize = 0;
    std::vector<CMutableTransaction> pairs;
    for (unsigned int i = 0; i < 24; ++i) {
        const CMutableTransaction parent = SpendFan(i, low);
        const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), parent.vout[0].nValue, bulkRate);
        pairFees = FAN_VALUE - child.vout[0].nValue;
        nPairSize = VSize(parent) + VSize(child);
        pairs.push_back(parent);
        pairs.push_back(child);
        Send(parent);
        Send(child);
    }
    const CFeeRate pairRate(pairFees, nPairSize);
    const uint64_t nPairs = 24 * WITNESS_SCALE_FACTOR * nPairSize;
    BOOST_REQUIRE(nPairs <= DEFAULT_BLOCK_LANE_WEIGHT && nPairs + CLAIM_WEIGHT > DEFAULT_BLOCK_LANE_WEIGHT);
    BOOST_REQUIRE(pairRate < bulkRate);

    const Template t = Build();
    BOOST_CHECK_EQUAL(t.Count(), 48u);
    BOOST_CHECK_EQUAL(HeldWeight(t, pairs), nPairs);

    const CFeeRate expected = Above(pairRate);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), expected.GetFeePerK());
    const UniValue smart = CallRpc("estimatesmartfee", 6);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(smart, "feerate")), expected.GetFeePerK());
    BOOST_CHECK_EQUAL(find_value(smart, "blocks").get_int(), 6);

    const CMutableTransaction claim = ClaimFan(24, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
    Remove(claim);

    const CMutableTransaction below = ClaimFan(25, Below(pairRate));
    Send(below);
    BOOST_CHECK(!Build().Holds(below));
}

// A transaction whose parent is already in the template adds only its own
// weight to the lane. A parent at three times the floor enters alone, and its
// child at twice the floor enters after it. The lane holds the two and a
// claim and no more, so the rate is zero, and a claim at the floor is in.
BOOST_AUTO_TEST_CASE(the_estimate_counts_each_transaction_once)
{
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const CMutableTransaction parent = SpendFan(0, CFeeRate(3 * f));
    const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), parent.vout[0].nValue, CFeeRate(2 * f));
    ForceSetArg("-blocklaneweight", strprintf("%u", LaneWeight(parent) + LaneWeight(child) + CLAIM_WEIGHT));
    Send(parent);
    Send(child);

    Template t = Build();
    BOOST_CHECK(t.Holds(parent));
    BOOST_CHECK(t.Holds(child));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);

    const CMutableTransaction claim = ClaimFan(1, floorRate);
    Send(claim);
    t = Build();
    BOOST_CHECK(t.Holds(claim));
    BOOST_CHECK_EQUAL(t.Count(), 3u);
}

// What no template takes does not move the lane's rate. Three parents one
// atom under the bulk rate, each heavier than the lane, with 24 children each
// at twice the floor: every package holds a parent, the template takes none
// of the 75, and the lane has room, so the rate is zero. A spend at the floor
// is then taken, and the rate stays zero.
BOOST_AUTO_TEST_CASE(what_no_template_takes_does_not_move_the_estimate)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    for (unsigned int p = 1; p <= 3; ++p) {
        const CTransaction& cb = coinbaseTxns[p];
        const CMutableTransaction parent = Spend(COutPoint(cb.GetHash(), 0), cb.vout[0].nValue, bulkRate, 1200, -1);
        BOOST_REQUIRE(LaneWeight(parent) > DEFAULT_BLOCK_LANE_WEIGHT);
        Send(parent);
        for (unsigned int k = 1; k <= 24; ++k)
            Send(Spend(COutPoint(parent.GetHash(), k), EXTRA_VALUE, low));
    }
    BOOST_CHECK_EQUAL(Build().Count(), 0u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);

    const CMutableTransaction plain = SpendFan(0, floorRate);
    Send(plain);
    const Template t = Build();
    BOOST_CHECK(t.Holds(plain));
    BOOST_CHECK_EQUAL(t.Count(), 1u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);
}

// The floor. With no estimate and room in the lane, estimatefee and
// estimatesmartfee answer -blockmintxfee, the lowest rate a template takes,
// for every target, and estimatesmartfee answers it for the target asked. A
// floor set higher is answered as set. Only a floor of zero leaves -1, and
// then the relay fee a client falls back to is taken by the template.
BOOST_AUTO_TEST_CASE(with_no_estimate_the_answer_is_the_block_floor)
{
    for (const int nBlocks : {1, 2, 6, 25}) {
        BOOST_REQUIRE_EQUAL(mempool.estimateFee(nBlocks).GetFeePerK(), 0);
        BOOST_REQUIRE_EQUAL(mempool.estimateSmartFee(nBlocks).GetFeePerK(), 0);
    }
    BOOST_REQUIRE_EQUAL(LaneEstimate().GetFeePerK(), 0);

    for (const int nBlocks : {1, 2, 6, 25}) {
        BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", nBlocks)), floorRate.GetFeePerK());
        const UniValue smart = CallRpc("estimatesmartfee", nBlocks);
        BOOST_CHECK_EQUAL(RpcFeePerK(find_value(smart, "feerate")), floorRate.GetFeePerK());
        BOOST_CHECK_EQUAL(find_value(smart, "blocks").get_int(), nBlocks);
    }

    const CFeeRate higher(5 * DEFAULT_BLOCK_MIN_TX_FEE);
    ForceSetArg("-blockmintxfee", FormatMoney(higher.GetFeePerK()));
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), higher.GetFeePerK());
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(CallRpc("estimatesmartfee", 6), "feerate")), higher.GetFeePerK());

    ForceSetArg("-blockmintxfee", "0");
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), -1);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(CallRpc("estimatesmartfee", 6), "feerate")), -1);
}

// An estimate below the floor. A spend at a fifth of the floor is evicted
// when the mempool is trimmed, which sets the mempool's reject fee one step
// above its rate, and estimatesmartfee's estimate is that fee, below the
// floor. The RPC answers the floor in its place, for the target asked; under
// a floor below the estimate it answers the estimate.
BOOST_AUTO_TEST_CASE(an_estimate_below_the_block_floor_is_answered_with_the_floor)
{
    const CFeeRate low(DEFAULT_BLOCK_MIN_TX_FEE / 5);
    Send(SpendFan(0, low));
    mempool.TrimToSize(0);
    BOOST_REQUIRE_EQUAL(mempool.size(), 0u);
    const CFeeRate estimate = mempool.estimateSmartFee(6);
    BOOST_REQUIRE(estimate > low && estimate < floorRate);
    BOOST_REQUIRE_EQUAL(LaneEstimate().GetFeePerK(), 0);

    const UniValue smart = CallRpc("estimatesmartfee", 6);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(smart, "feerate")), floorRate.GetFeePerK());
    BOOST_CHECK_EQUAL(find_value(smart, "blocks").get_int(), 6);

    ForceSetArg("-blockmintxfee", FormatMoney(DEFAULT_MIN_RELAY_TX_FEE));
    BOOST_REQUIRE(CFeeRate(DEFAULT_MIN_RELAY_TX_FEE) < estimate);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(CallRpc("estimatesmartfee", 6), "feerate")), estimate.GetFeePerK());
}

// An estimate equal to the floor. A spend one step of -incrementalrelayfee
// under the floor is evicted, which sets the mempool's reject fee to the
// floor itself. With no history the estimator answers that fee for its
// longest target; estimatesmartfee answers the floor for the target asked.
BOOST_AUTO_TEST_CASE(an_estimate_at_the_block_floor_answers_for_the_target_asked)
{
    const CFeeRate below = Below(floorRate);
    BOOST_REQUIRE_EQUAL(::incrementalRelayFee.GetFeePerK(), DEFAULT_INCREMENTAL_RELAY_FEE);
    // The fee rounded up, so that the evicted rate is the step under the floor exactly.
    const uint64_t nSize = VSize(SpendFan(0, below));
    Send(SpendWithFee(COutPoint(fan.GetHash(), 0), FAN_VALUE, (below.GetFeePerK() * nSize + 999) / 1000));
    mempool.TrimToSize(0);
    BOOST_REQUIRE_EQUAL(mempool.size(), 0u);
    int nFound = 0;
    BOOST_REQUIRE(mempool.estimateSmartFee(6, &nFound) == floorRate);
    BOOST_REQUIRE(nFound != 6);

    const UniValue smart = CallRpc("estimatesmartfee", 6);
    BOOST_CHECK_EQUAL(RpcFeePerK(find_value(smart, "feerate")), floorRate.GetFeePerK());
    BOOST_CHECK_EQUAL(find_value(smart, "blocks").get_int(), 6);
}

// Small cases a wrong lane or a wrong lane's rate fails, each built so that
// what the template must hold follows from the construction.
BOOST_AUTO_TEST_CASE(the_lane_by_construction)
{
    const CAmount f = DEFAULT_BLOCK_MIN_TX_FEE;
    const CFeeRate low(2 * f);
    const uint64_t nEach = LaneWeight(SpendFan(0, low));

    // Three at one rate and room for two to the unit: two are taken.
    {
        ForceSetArg("-blocklaneweight", strprintf("%u", 2 * nEach));
        std::vector<CMutableTransaction> txs;
        for (unsigned int i = 0; i < 3; ++i) {
            txs.push_back(SpendFan(i, low));
            Send(txs.back());
        }
        const Template t = Build();
        BOOST_CHECK_EQUAL(t.Count(), 2u);
        BOOST_CHECK_EQUAL(HeldWeight(t, txs), 2 * nEach);
    }

    // A child at a higher rate than its parent, and room for the parent only:
    // the parent is taken and the child is not.
    {
        mempool.clear();
        ForceSetArg("-blocklaneweight", strprintf("%u", nEach + nEach / 2));
        const CMutableTransaction parent = SpendFan(0, low);
        const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), parent.vout[0].nValue, CFeeRate(6 * f));
        Send(parent);
        Send(child);
        const Template t = Build();
        BOOST_CHECK(t.Holds(parent));
        BOOST_CHECK(!t.Holds(child));
    }

    // What pays the bulk rate takes no room in the lane: forty below it and
    // twenty at it are all taken, and the lane has room for a claim.
    {
        mempool.clear();
        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_LANE_WEIGHT));
        for (unsigned int i = 0; i < 40; ++i)
            Send(SpendFan(i, low));
        for (unsigned int i = 40; i < 60; ++i)
            Send(SpendFan(i, bulkRate));
        BOOST_CHECK_EQUAL(Build().Count(), 60u);
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);
    }

    // A refusal takes no room: a transaction heavier than the lane is passed
    // over, one at a lower rate is taken, and the claim, which has room ahead
    // of either, must pass the lower one.
    {
        mempool.clear();
        const CMutableTransaction heavy = SpendFan(0, CFeeRate(4 * f), 40);
        ForceSetArg("-blocklaneweight", strprintf("%u", LaneWeight(heavy) - 4));
        const CMutableTransaction flood = SpendFan(1, low);
        Send(heavy);
        Send(flood);
        const Template t = Build();
        BOOST_CHECK(!t.Holds(heavy));
        BOOST_CHECK(t.Holds(flood));
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(low).GetFeePerK());
    }

    // Below the floor nothing enters, and the rate is zero.
    {
        mempool.clear();
        ForceSetArg("-blocklaneweight", strprintf("%u", DEFAULT_BLOCK_LANE_WEIGHT));
        for (unsigned int i = 0; i < 60; ++i)
            Send(SpendFan(i, ::minRelayTxFeeRate));
        BOOST_CHECK_EQUAL(Build().Count(), 0u);
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);
    }

    // A parent in the block takes no more room: 24 pairs at one rate take 48
    // spends' weight of the lane, and the rate is one step above theirs.
    {
        mempool.clear();
        std::vector<CMutableTransaction> txs;
        for (unsigned int i = 0; i < 24; ++i) {
            const CMutableTransaction parent = SpendFan(i, low);
            const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), parent.vout[0].nValue, low);
            txs.push_back(parent);
            txs.push_back(child);
            Send(parent);
            Send(child);
        }
        BOOST_REQUIRE(48 * nEach <= DEFAULT_BLOCK_LANE_WEIGHT && 48 * nEach + CLAIM_WEIGHT > DEFAULT_BLOCK_LANE_WEIGHT);
        const Template t = Build();
        BOOST_CHECK_EQUAL(t.Count(), 48u);
        BOOST_CHECK_EQUAL(HeldWeight(t, txs), 48 * nEach);
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(low).GetFeePerK());
    }

    // Refusals do not end the selection: thirty transactions heavier than the
    // lane at higher rates are passed over and the last is taken.
    {
        mempool.clear();
        const CMutableTransaction last = SpendFan(40, low);
        ForceSetArg("-blocklaneweight", strprintf("%u", LaneWeight(last)));
        for (unsigned int i = 0; i < 30; ++i)
            Send(SpendFan(i, CFeeRate((40 - i) * f), 3));
        Send(last);
        const Template t = Build();
        BOOST_CHECK(t.Holds(last));
        BOOST_CHECK_EQUAL(t.Count(), 1u);
    }

    // The space for priority keeps to the lane: of two spends of mature
    // coinbases at the relay minimum, it takes the one the lane has room for.
    {
        mempool.clear();
        ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
        ForceSetArg("-blocklaneweight", strprintf("%u", nEach + nEach / 2));
        for (unsigned int k = 1; k <= 2; ++k) {
            const CTransaction& cb = coinbaseTxns[k];
            Send(Spend(COutPoint(cb.GetHash(), 0), cb.vout[0].nValue, ::minRelayTxFeeRate));
        }
        BOOST_CHECK_EQUAL(Build().Count(), 1u);
    }
}

// A full block. Six payers above the bulk rate, each heavier than a claim,
// fill a block cut to their weight and 4 more, so the block has no room for
// a claim while the lane is empty. The answer is one step above the lowest
// payer's rate. The lowest payer's fee is set so that a claim at one koinu
// per kB above that rate pays less for its size than the payer does: that
// claim is out, and a claim at the answer is in.
BOOST_AUTO_TEST_CASE(a_full_block_answers_one_step_above_its_lowest_rate)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    const CFeeRate lowRate(b + b / 100);
    const unsigned int nExtra = ExtraFor(0, lowRate, CLAIM_WEIGHT + 1500);
    const uint64_t nSize = VSize(SpendFan(5, lowRate, nExtra));
    const uint64_t nClaim = VSize(ClaimFan(6, lowRate));
    CAmount lowFee = -1;
    for (CAmount adjust = 0; adjust < 1000 && lowFee < 0; ++adjust) {
        const CAmount fee = lowRate.GetFee(nSize) + adjust;
        const CAmount claimFee = CFeeRate(CFeeRate(fee, nSize).GetFeePerK() + 1).GetFee(nClaim);
        if (claimFee * (CAmount)nSize < fee * (CAmount)nClaim)
            lowFee = fee;
    }
    BOOST_REQUIRE(lowFee >= 0);
    const CFeeRate lowest(lowFee, nSize);

    std::vector<CMutableTransaction> payers;
    for (unsigned int i = 0; i < 5; ++i)
        payers.push_back(SpendFan(i, CFeeRate(b + (6 - i) * b / 100), nExtra));
    payers.push_back(SpendWithFee(COutPoint(fan.GetHash(), 5), FAN_VALUE, lowFee, nExtra));
    BOOST_REQUIRE_EQUAL(VSize(payers.back()), nSize);
    for (const CMutableTransaction& tx : payers) {
        BOOST_REQUIRE(LaneWeight(tx) > CLAIM_WEIGHT);
        Send(tx);
    }
    CutBlock(payers, 4);

    const Template t = Build();
    for (const CMutableTransaction& tx : payers)
        BOOST_CHECK(t.Holds(tx));
    BOOST_CHECK_EQUAL(t.Count(), 6u);

    const CFeeRate expected = Above(lowest);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), expected.GetFeePerK());

    const CMutableTransaction byOne = ClaimFan(6, CFeeRate(lowest.GetFeePerK() + 1));
    BOOST_REQUIRE_EQUAL(VSize(byOne), nClaim);
    Send(byOne);
    BOOST_CHECK(!Build().Holds(byOne));
    Remove(byOne);

    const CMutableTransaction claim = ClaimFan(7, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
}

// Payers at the bulk rate fill the block: the answer is one step above it,
// and a claim at that rate is in.
BOOST_AUTO_TEST_CASE(a_block_full_at_the_bulk_rate_answers_one_step_above_it)
{
    const unsigned int nExtra = ExtraFor(0, bulkRate, CLAIM_WEIGHT + 1500);
    std::vector<CMutableTransaction> payers;
    for (unsigned int i = 0; i < 6; ++i) {
        payers.push_back(SpendFan(i, bulkRate, nExtra));
        BOOST_REQUIRE_EQUAL(CFeeRate(bulkRate.GetFee(VSize(payers.back())), VSize(payers.back())).GetFeePerK(), bulkRate.GetFeePerK());
        Send(payers.back());
    }
    CutBlock(payers, 4);
    BOOST_CHECK_EQUAL(Build().Count(), 6u);

    const CFeeRate expected = Above(bulkRate);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());
    const CMutableTransaction claim = ClaimFan(6, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
}

// Payers below the bulk rate fill the block through a lane as wide as the
// block. The lane had room for a claim wherever the block had, so the answer
// is one step above the payers' rate, not the bulk rate. The payers pay one
// koinu over their rate: a claim at that rate, one step under the answer,
// sorts below them and is out, and a claim at the answer is in.
BOOST_AUTO_TEST_CASE(a_full_block_through_a_wide_lane_answers_one_step_above_its_lowest_rate)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const unsigned int nExtra = ExtraFor(0, low, CLAIM_WEIGHT + 1500);
    std::vector<CMutableTransaction> payers;
    for (unsigned int i = 0; i < 6; ++i) {
        payers.push_back(SpendFan(i, low, nExtra, 1));
        Send(payers.back());
    }
    CutBlock(payers, 4);
    ForceSetArg("-blocklaneweight", GetArg("-blockmaxweight", ""));
    BOOST_CHECK_EQUAL(Build().Count(), 6u);

    const CFeeRate expected = Above(low);
    BOOST_CHECK_EQUAL(Below(expected).GetFeePerK(), CFeeRate(low.GetFee(VSize(payers[0])) + 1, VSize(payers[0])).GetFeePerK());
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), expected.GetFeePerK());

    const CMutableTransaction under = ClaimFan(6, low);
    Send(under);
    BOOST_CHECK(!Build().Holds(under));
    Remove(under);

    const CMutableTransaction claim = ClaimFan(7, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
}

// The default lane. Five payers above the bulk rate, each heavier than a
// claim, and four payments at twice the floor and one koinu fill a block cut
// to them. The lane was empty when the walk reached the payments, and the
// block had room for a claim at the first of them: the answer is one step
// above the payments' rate. A claim at twice the floor is out, and a claim at
// the answer is in.
BOOST_AUTO_TEST_CASE(a_full_block_with_room_in_the_lane_answers_one_step_above_its_lowest_rate)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    std::vector<CMutableTransaction> held;
    for (unsigned int k = 0; k < 5; ++k) {
        const CFeeRate rate(b + (10 - k) * b / 50);
        held.push_back(SpendFan(k, rate, ExtraFor(k, rate, CLAIM_WEIGHT + 1500)));
    }
    CAmount nLowest = std::numeric_limits<CAmount>::max();
    for (unsigned int k = 5; k < 9; ++k) {
        held.push_back(SpendFan(k, low, 0, 1));
        const uint64_t nSize = VSize(held.back());
        nLowest = std::min(nLowest, CFeeRate(low.GetFee(nSize) + 1, nSize).GetFeePerK());
    }
    for (const CMutableTransaction& tx : held)
        Send(tx);
    CutBlock(held, 4);
    BOOST_CHECK_EQUAL(Build().Count(), 9u);

    const CFeeRate expected = Above(CFeeRate(nLowest));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());

    const CMutableTransaction under = ClaimFan(9, low);
    Send(under);
    BOOST_CHECK(!Build().Holds(under));
    Remove(under);

    const CMutableTransaction claim = ClaimFan(10, expected);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
}

// The lane loses its room for a claim before the block does. A payment at
// twice the floor, heavier than a claim, then a lighter spend at the floor
// fill a lane cut to the two of them and a block cut to them and a claim's
// weight. The spend takes the lane's last room and the block's last room for
// a claim, and the lane had no room for a claim when the walk reached it. A
// claim one step above the payment's rate is placed before the payment,
// where the lane and the block had room, and is in; a claim at twice the
// floor is out. With the lane cut to the payment and a claim's weight, the
// lane had room at the spend, and the answer is one step above the spend's
// rate. Both pay one koinu over their rate.
BOOST_AUTO_TEST_CASE(a_full_block_reads_the_lane_room_at_the_step_it_answers_from)
{
    const CFeeRate payRate(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const CMutableTransaction pay = SpendFan(0, payRate, ExtraFor(0, payRate, CLAIM_WEIGHT + 1500), 1);
    const CMutableTransaction spend = SpendFan(1, floorRate, 0, 1);
    BOOST_REQUIRE(LaneWeight(spend) < LANE_ESTIMATE_WEIGHT);
    const CFeeRate payPaid(payRate.GetFee(VSize(pay)) + 1, VSize(pay));
    const CFeeRate spendPaid(floorRate.GetFee(VSize(spend)) + 1, VSize(spend));

    struct Width {
        uint64_t nLane;
        CFeeRate expected;
        CFeeRate under;
    };
    const Width widths[] = {
        {LaneWeight(pay) + LaneWeight(spend), Above(payPaid), payRate},
        {LaneWeight(pay) + LANE_ESTIMATE_WEIGHT, Above(spendPaid), floorRate},
    };
    unsigned int n = 2;
    for (const Width& width : widths) {
        mempool.clear();
        Send(pay);
        Send(spend);
        CutBlock({pay, spend}, LANE_ESTIMATE_WEIGHT);
        ForceSetArg("-blocklaneweight", strprintf("%u", width.nLane));
        BOOST_CHECK_EQUAL(Build().Count(), 2u);

        BOOST_CHECK_EQUAL(Below(width.expected).GetFeePerK(), width.under.GetFeePerK());
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), width.expected.GetFeePerK());
        BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), width.expected.GetFeePerK());

        const CMutableTransaction under = ClaimFan(n++, width.under);
        Send(under);
        BOOST_CHECK(!Build().Holds(under));
        Remove(under);

        const CMutableTransaction claim = ClaimFan(n++, width.expected);
        Send(claim);
        BOOST_CHECK(Build().Holds(claim));
    }
}

// A lane lighter than a claim. Five payers above the bulk rate, each heavier
// than a claim, and two payments at twice the floor fill a block cut to them.
// The lane never had room for a claim, so the bulk rate bounds the answer,
// which is one step above the lowest payer's rate taken while the block had
// room. With the block cut to them and a claim's weight, the block had room
// at the payments, and the answer is the bulk rate. In both, a claim one step
// under the bulk rate is out, and a claim at the answer is in.
BOOST_AUTO_TEST_CASE(a_full_block_with_a_lane_lighter_than_a_claim_answers_at_least_the_bulk_rate)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    std::vector<CMutableTransaction> held;
    for (unsigned int k = 0; k < 5; ++k) {
        const CFeeRate rate(b + (10 - k) * b / 50);
        held.push_back(SpendFan(k, rate, ExtraFor(k, rate, CLAIM_WEIGHT + 1500)));
    }
    const CFeeRate fifth(b + 6 * b / 50);
    const uint64_t nFifth = VSize(held.back());
    held.push_back(SpendFan(5, low));
    held.push_back(SpendFan(6, low));
    BOOST_REQUIRE(2 * LaneWeight(held.back()) < LANE_ESTIMATE_WEIGHT);

    const CFeeRate abovePayers = Above(CFeeRate(fifth.GetFee(nFifth), nFifth));
    BOOST_REQUIRE(bulkRate < abovePayers);
    const std::pair<uint64_t, CFeeRate> cuts[] = {{4, abovePayers}, {LANE_ESTIMATE_WEIGHT, bulkRate}};
    unsigned int n = 7;
    for (const std::pair<uint64_t, CFeeRate>& cut : cuts) {
        mempool.clear();
        for (const CMutableTransaction& tx : held)
            Send(tx);
        CutBlock(held, cut.first);
        ForceSetArg("-blocklaneweight", strprintf("%u", 2 * LaneWeight(held.back())));
        BOOST_CHECK_EQUAL(Build().Count(), 7u);
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), cut.second.GetFeePerK());

        const CMutableTransaction under = ClaimFan(n++, Below(bulkRate));
        Send(under);
        BOOST_CHECK(!Build().Holds(under));
        Remove(under);

        const CMutableTransaction claim = ClaimFan(n++, cut.second);
        Send(claim);
        BOOST_CHECK(Build().Holds(claim));
    }
}

// The estimate's dry run leaves the counters getmininginfo reads as the last
// template set them. A template takes three payments; three more are sent,
// and the estimate and both fee RPCs run.
BOOST_AUTO_TEST_CASE(the_estimate_leaves_the_counters_of_the_last_template)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    for (unsigned int i = 0; i < 3; ++i)
        Send(SpendFan(i, low));
    BOOST_CHECK_EQUAL(Build().Count(), 3u);
    const uint64_t nTx = nLastBlockTx, nSize = nLastBlockSize, nWeight = nLastBlockWeight;
    BOOST_REQUIRE_EQUAL(nTx, 3u);

    for (unsigned int i = 3; i < 6; ++i)
        Send(SpendFan(i, low));
    LaneEstimate();
    CallRpc("estimatefee", 6);
    CallRpc("estimatesmartfee", 6);
    BOOST_CHECK_EQUAL(nLastBlockTx, nTx);
    BOOST_CHECK_EQUAL(nLastBlockSize, nSize);
    BOOST_CHECK_EQUAL(nLastBlockWeight, nWeight);
}

// The block's last room goes to a spend lighter than a claim. Four payers
// above the bulk rate, each heavier than a claim, and the light spend below
// them in rate fill the block, which then has no room for a claim. The answer
// is one step above the fourth payer's rate, the lowest taken while the block
// had room for a claim. A claim one step above the light spend is out, and a
// claim at the answer is in. The light spend pays more than the bulk rate,
// then less, inside the lane.
BOOST_AUTO_TEST_CASE(the_last_room_of_a_full_block_does_not_lower_the_estimate)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    const CFeeRate tails[] = {CFeeRate(b + b / 20), CFeeRate(2 * DEFAULT_BLOCK_MIN_TX_FEE)};
    for (const CFeeRate& tail : tails) {
        mempool.clear();
        UnsetArg("-blockmaxweight");
        std::vector<CMutableTransaction> held;
        for (unsigned int k = 0; k < 4; ++k) {
            const CFeeRate rate(b + (10 - k) * b / 50);
            held.push_back(SpendFan(k, rate, ExtraFor(k, rate, CLAIM_WEIGHT + 1500)));
            BOOST_REQUIRE(LaneWeight(held.back()) > CLAIM_WEIGHT);
        }
        const CFeeRate fourth(b + 7 * b / 50);
        const uint64_t nFourth = VSize(held.back());
        const CMutableTransaction light = SpendFan(4, tail);
        held.push_back(light);
        for (const CMutableTransaction& tx : held)
            Send(tx);
        CutBlock(held, 4);

        const Template t = Build();
        for (const CMutableTransaction& tx : held)
            BOOST_CHECK(t.Holds(tx));
        BOOST_CHECK_EQUAL(t.Count(), 5u);

        const CFeeRate expected = Above(CFeeRate(fourth.GetFee(nFourth), nFourth));
        BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());

        const CMutableTransaction past = ClaimFan(5, Above(tail));
        BOOST_REQUIRE(LaneWeight(past) >= Weight(light) + 4);
        Send(past);
        BOOST_CHECK(!Build().Holds(past));
        Remove(past);

        const CMutableTransaction claim = ClaimFan(6, expected);
        Send(claim);
        BOOST_CHECK(Build().Holds(claim));
    }
}

// A block with room for a claim keeps the lane's answer. Six payers above
// the bulk rate fill a block cut to them and a claim's weight: TestPackage
// refuses what reaches the limit, so the block has no room for a claim, and
// the answer is one step above the lowest payer's rate. With one more unit
// the block has room, the lane is empty, and the answer is zero.
BOOST_AUTO_TEST_CASE(a_block_with_room_for_a_claim_keeps_the_lane_answer)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    std::vector<CMutableTransaction> payers;
    for (unsigned int i = 0; i < 6; ++i) {
        payers.push_back(SpendFan(i, CFeeRate(b + (6 - i) * b / 100)));
        Send(payers.back());
    }
    const CFeeRate lowRate(b + b / 100);
    const uint64_t nLow = VSize(payers.back());

    CutBlock(payers, LANE_ESTIMATE_WEIGHT);
    BOOST_CHECK_EQUAL(Build().Count(), 6u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(CFeeRate(lowRate.GetFee(nLow), nLow)).GetFeePerK());

    CutBlock(payers, LANE_ESTIMATE_WEIGHT + 1);
    BOOST_CHECK_EQUAL(Build().Count(), 6u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), 0);
}

// The space for priority fills the block. Two spends of mature coinbases at
// the relay minimum fill a block cut to them, so no package step has room
// for a claim, and the answer is the bulk rate.
BOOST_AUTO_TEST_CASE(a_block_the_space_for_priority_fills_answers_the_bulk_rate)
{
    ForceSetArg("-blockprioritysize", strprintf("%u", DEFAULT_BLOCK_PRIORITY_SIZE));
    std::vector<CMutableTransaction> aged;
    for (unsigned int k = 1; k <= 2; ++k) {
        const CTransaction& cb = coinbaseTxns[k];
        aged.push_back(Spend(COutPoint(cb.GetHash(), 0), cb.vout[0].nValue, ::minRelayTxFeeRate));
        Send(aged.back());
    }
    CutBlock(aged, 4);
    BOOST_CHECK_EQUAL(Build().Count(), 2u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), bulkRate.GetFeePerK());
}

// A rate above a thousandth of the largest amount is read whole. Six payers
// above the bulk rate fill the block, and a fee delta raises the first to
// about 1.4e16 koinu per kB, which times 1000 overflows. The answer is one
// step above the lowest payer's rate. With the delta on every payer, the
// answer is one step above the lowest of the raised rates, and estimatefee
// answers it.
BOOST_AUTO_TEST_CASE(a_full_block_reads_a_raised_rate_whole)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    const unsigned int nExtra = ExtraFor(0, bulkRate, CLAIM_WEIGHT + 1500);
    std::vector<CMutableTransaction> payers;
    for (unsigned int i = 0; i < 6; ++i) {
        payers.push_back(SpendFan(i, CFeeRate(b + (6 - i) * b / 100), nExtra));
        Send(payers.back());
    }
    CutBlock(payers, 4);
    const uint64_t nSize = VSize(payers[0]);
    const CAmount nDelta = 3 * (std::numeric_limits<CAmount>::max() / 2000) / 1000 * (CAmount)nSize;

    Prioritise(payers[0], nDelta);
    BOOST_CHECK_EQUAL(Build().Count(), 6u);
    const uint64_t nLow = VSize(payers[5]);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(CFeeRate(CFeeRate(b + b / 100).GetFee(nLow), nLow)).GetFeePerK());

    CAmount nLowest = std::numeric_limits<CAmount>::max();
    for (unsigned int i = 1; i < 6; ++i)
        Prioritise(payers[i], nDelta);
    for (const CMutableTransaction& tx : payers) {
        const CAmount nFee = FAN_VALUE - nExtra * EXTRA_VALUE - tx.vout[0].nValue;
        const CAmount nRate = (nFee + nDelta) / (CAmount)VSize(tx) * 1000;
        BOOST_REQUIRE(nRate > std::numeric_limits<CAmount>::max() / 1000);
        nLowest = std::min(nLowest, nRate);
    }
    BOOST_CHECK_EQUAL(Build().Count(), 6u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), nLowest + DEFAULT_INCREMENTAL_RELAY_FEE);
    BOOST_CHECK_EQUAL(RpcFeePerK(CallRpc("estimatefee", 6)), nLowest + DEFAULT_INCREMENTAL_RELAY_FEE);
}

// A block full by -blockmaxsize, with weight to spare. A transaction of
// weight 10,476 is at most 10,476 bytes, so the block has no room for a claim
// once fewer bytes than that are left. Eight payers above the bulk rate fill
// a block cut to them and 10,476 bytes: it has no room for a claim, and the
// answer is one step above the lowest payer's rate. Cut to them and 4 bytes,
// the answer is one step above the lowest payer's rate taken while 10,476
// bytes were left, and a claim at it is in.
BOOST_AUTO_TEST_CASE(a_block_full_by_bytes_answers_one_step_above_its_lowest_rate)
{
    const CAmount b = DEFAULT_BLOCK_BULK_TX_FEE;
    std::vector<CMutableTransaction> payers;
    uint64_t nPayers = 1000;
    for (unsigned int i = 0; i < 8; ++i) {
        payers.push_back(SpendFan(i, CFeeRate(b + (8 - i) * b / 100)));
        nPayers += ::GetSerializeSize(payers.back(), SER_NETWORK, PROTOCOL_VERSION);
        Send(payers.back());
    }
    const uint64_t nEighth = VSize(payers[7]);
    ForceSetArg("-blockmaxsize", strprintf("%u", nPayers + LANE_ESTIMATE_WEIGHT));
    BOOST_CHECK_EQUAL(Build().Count(), 8u);
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), Above(CFeeRate(CFeeRate(b + b / 100).GetFee(nEighth), nEighth)).GetFeePerK());

    const uint64_t nBytes = nPayers + 4;
    ForceSetArg("-blockmaxsize", strprintf("%u", nBytes));
    BOOST_CHECK_EQUAL(Build().Count(), 8u);

    // The last payer taken while LANE_ESTIMATE_WEIGHT bytes were left.
    uint64_t nBefore = 1000;
    unsigned int last = 0;
    for (unsigned int i = 0; i < 8; ++i) {
        if (nBefore + LANE_ESTIMATE_WEIGHT >= nBytes)
            break;
        last = i;
        nBefore += ::GetSerializeSize(payers[i], SER_NETWORK, PROTOCOL_VERSION);
    }
    BOOST_REQUIRE(last >= 1 && last < 7);
    const CFeeRate rate(b + (8 - last) * b / 100);
    const uint64_t nLast = VSize(payers[last]);
    const CFeeRate expected = Above(CFeeRate(rate.GetFee(nLast), nLast));
    BOOST_CHECK_EQUAL(LaneEstimate().GetFeePerK(), expected.GetFeePerK());

    const CMutableTransaction claim = ClaimFan(8, expected);
    BOOST_REQUIRE(::GetSerializeSize(claim, SER_NETWORK, PROTOCOL_VERSION) <= LANE_ESTIMATE_WEIGHT);
    Send(claim);
    BOOST_CHECK(Build().Holds(claim));
}

// The rule at its edges, with the lane set about one spend of the fan: the
// lane one weight unit under the spend, at it and over it; the fee one shor
// under the bulk rate, at it and over it; a fee delta of one shor; a lane as
// wide as the block; the bulk rate lowered to the floor. The refusal is a fee
// refusal with no score.
BOOST_AUTO_TEST_CASE(the_mempool_refuses_a_transaction_heavier_than_the_lane_under_the_bulk_rate)
{
    const CMutableTransaction under = SpendFan(0, bulkRate, 0, -1);
    const CMutableTransaction at = SpendFan(0, bulkRate);
    const CMutableTransaction over = SpendFan(0, bulkRate, 0, 1);
    const uint64_t nWeight = LaneWeight(at);
    BOOST_REQUIRE_EQUAL(LaneWeight(under), nWeight);
    BOOST_REQUIRE_EQUAL(LaneWeight(over), nWeight);
    BOOST_REQUIRE_EQUAL(FAN_VALUE - at.vout[0].nValue, bulkRate.GetFee(VSize(at)));

    SetLane(nWeight - 1);
    CValidationState state;
    BOOST_CHECK(!Offer(under, state));
    int nDoS = -1;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(nDoS, 0);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), REJECT_INSUFFICIENTFEE);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bulk fee not met");
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
    BOOST_CHECK(Offer(at));
    Remove(at);
    BOOST_CHECK(Offer(over));
    Remove(over);

    SetLane(nWeight);
    BOOST_CHECK(Offer(under));
    Remove(under);
    SetLane(nWeight + 1);
    BOOST_CHECK(Offer(under));
    Remove(under);

    // The delta is set before the transaction arrives, as prioritisetransaction allows.
    SetLane(nWeight - 1);
    Prioritise(under, 1);
    BOOST_CHECK(Offer(under));
    Remove(under);
    ClearDeltas();

    const CMutableTransaction low = SpendFan(0, floorRate);
    BOOST_CHECK(!Offer(low));
    SetLane(MAX_BLOCK_WEIGHT);
    BOOST_CHECK(Offer(low));
    Remove(low);
    SetLane(nWeight - 1);
    ForceSetArg("-blockbulktxfee", FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE));
    BOOST_CHECK(Offer(low));
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// A parent heavier than the lane at a low rate is refused, and its child,
// which pays the bulk rate for the two, finds no parent: the template's path
// for that package (a_package_pays_the_bulk_rate_for_the_whole_of_it) is not
// reached through this mempool.
BOOST_AUTO_TEST_CASE(a_parent_heavier_than_the_lane_is_refused_though_its_child_would_pay_for_both)
{
    const CFeeRate low(2 * DEFAULT_BLOCK_MIN_TX_FEE);
    const CMutableTransaction parent = SpendFan(0, low);
    const CAmount parentFee = FAN_VALUE - parent.vout[0].nValue;
    const COutPoint parentOut(parent.GetHash(), 0);
    SetLane(LaneWeight(parent) / 2);
    const CMutableTransaction alone = Spend(parentOut, parent.vout[0].nValue, bulkRate);
    const uint64_t nBoth = VSize(parent) + VSize(alone);
    const CMutableTransaction child = SpendWithFee(parentOut, parent.vout[0].nValue, bulkRate.GetFee(nBoth) - parentFee);
    BOOST_REQUIRE_EQUAL(VSize(child), VSize(alone));

    CValidationState state;
    BOOST_CHECK(!Offer(parent, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bulk fee not met");
    bool fMissingInputs = false;
    CValidationState childState;
    BOOST_CHECK(!Offer(child, childState, &fMissingInputs));
    BOOST_CHECK(fMissingInputs);
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
