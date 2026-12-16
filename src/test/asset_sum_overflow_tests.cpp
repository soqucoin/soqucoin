// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// asset_sum_overflow_tests.cpp — the sums of USDSOQ and BTCSOQ minted and
// burned across a block are checked before each add, in ConnectBlock and in
// DisconnectBlock.
//
// Each of the two supply counters range-checks the total it is handed. The
// total is a sum over the block's issuer transactions, and MAX_MONEY bounds
// one transaction only, so five transactions can carry a sum past the largest
// CAmount before the counter reads it.
//
// How each sum is reached here:
//   - USDSOQ minted, at connect: five signed issuer mints in one block.
//   - USDSOQ burned, at connect: v7 coins seeded into the UTXO set, since a
//     chain whose mints were all counted never holds that much.
//   - BTCSOQ, at connect: a mint or burn is held to 21,000,000 BTC in satoshis
//     by its signed payload, and a block cannot hold enough of them, so no
//     valid block reaches the sums. The cases raise the regtest enforcement
//     height for their own scope, which takes the branch that reads no payload.
//   - All four, at disconnect: a block that connected under the connect checks
//     cannot overflow at disconnect. DisconnectBlock is handed a copy of the
//     tip's block whose transactions carry the marker. One case goes through
//     the node: its block connects while the deployment is dormant on regtest.
//
// No check adds a limit below the largest CAmount: a sum that fits is left to
// the supply counter, which refuses it as before.

#include "test/dilithium_chain_setup.h"

#include "amount.h"
#include "consensus/btcsoq.h"
#include "consensus/usdsoq.h"
#include "init.h"
#include "test/testutil.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <limits>

namespace {

const CAmount AMOUNT_MAX = std::numeric_limits<CAmount>::max();

//! The value of a marker output in the USDSOQ transactions below.
const CAmount MARKER_VALUE = 10000;
//! The largest amount one transaction below mints or burns: its outputs and
//! its inputs stay within MAX_MONEY with COIN to spare.
const CAmount UNIT = MAX_MONEY - COIN;
//! What is left below the largest CAmount after four of UNIT.
const CAmount REST = AMOUNT_MAX - 4 * UNIT;
//! The cap of consensus/btcsoq.cpp on one mint or burn.
const CAmount BTCSOQ_PAYLOAD_CAP = 2100000000000000LL;

//! Five amounts whose sum is the largest CAmount, and five one past it.
std::vector<CAmount> Fits() { return {UNIT, UNIT, UNIT, UNIT, REST}; }
std::vector<CAmount> OnePast() { return {UNIT, UNIT, UNIT, UNIT, REST + 1}; }

//! The BTCSOQ twin of UsdsoqTestAuthority: three keys, two to sign.
struct BtcsoqTestAuthority {
    std::vector<std::vector<uint8_t>> pks;
    std::vector<std::vector<uint8_t>> sks;

    BtcsoqTestAuthority()
    {
        for (int i = 0; i < 3; i++) {
            std::vector<uint8_t> pk(pqcrystals_dilithium2_PUBLICKEYBYTES);
            std::vector<uint8_t> sk(pqcrystals_dilithium2_SECRETKEYBYTES);
            BOOST_REQUIRE_EQUAL(pqcrystals_dilithium2_ref_keypair(pk.data(), sk.data()), 0);
            pks.push_back(pk);
            sks.push_back(sk);
        }
        LOCK(cs_main);
        g_btcsoq_supply.Reset();
        g_btcsoq_authority_outpoint.SetNull();
        g_btcsoq_authority.Reset();
        BOOST_REQUIRE(g_btcsoq_authority.Initialize(pks, 2));
    }

    ~BtcsoqTestAuthority()
    {
        LOCK(cs_main);
        g_btcsoq_supply.Reset();
        g_btcsoq_authority_outpoint.SetNull();
        g_btcsoq_authority.Reset();
    }

    CScript MarkerSpk() const
    {
        const uint256 kh = ComputeAuthorityKeyHash(pks);
        return CScript() << OP_9 << std::vector<unsigned char>(kh.begin(), kh.end());
    }

    void Sign(CMutableTransaction& tx, unsigned int authIdx, uint8_t tag) const
    {
        const CTransaction ctx(tx);
        const uint256 h = SignatureHash(MarkerSpk(), ctx, authIdx, SIGHASH_ALL,
                                        CAmount(0), SIGVERSION_WITNESS_V0, nullptr);
        BuildAuthorityWitnessStack(tx.vin[authIdx].scriptWitness.stack, tag,
                                   UsdsoqTestAuthority::SignWith(h, sks[0]),
                                   UsdsoqTestAuthority::SignWith(h, sks[1]));
    }
};

//! Sets the height from which BTCSOQ issuer transactions are verified above
//! every block, on each regtest tier, and restores it on exit. No network is
//! built this way: the height is 0 on all of them.
struct BtcsoqVerificationOff {
    std::vector<int32_t> saved;

    BtcsoqVerificationOff()
    {
        for (const Consensus::Params* tier : Params().ConsensusTiers()) {
            Consensus::Params& params = const_cast<Consensus::Params&>(*tier);
            saved.push_back(params.nBTCSOQAuthorityEnforcementHeight);
            params.nBTCSOQAuthorityEnforcementHeight = std::numeric_limits<int32_t>::max();
        }
    }

    ~BtcsoqVerificationOff()
    {
        size_t i = 0;
        for (const Consensus::Params* tier : Params().ConsensusTiers())
            const_cast<Consensus::Params&>(*tier).nBTCSOQAuthorityEnforcementHeight = saved[i++];
    }
};

} // namespace

struct AssetSumSetup : public DilithiumChainSetup {
    UsdsoqTestAuthority usdsoq;
    BtcsoqTestAuthority btcsoq;
    uint8_t nextTag = 1;

    COutPoint Seed(const CScript& spk, CAmount value) { return SeedCoin(spk, value, nextTag++); }

    CBlockIndex* Tip()
    {
        LOCK(cs_main);
        return chainActive.Tip();
    }

    //! Connects a block of txns on the tip and returns its index.
    CBlockIndex* Connect(const std::vector<CMutableTransaction>& txns)
    {
        const CBlock b = CreateAndProcessBlock(txns, coinbaseSpk);
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == b.GetHash(), "the block did not connect");
        return chainActive.Tip();
    }

    //! The first USDSOQ issuer transaction, connected in a block of its own;
    //! returns its marker.
    COutPoint ConnectFirstUsdsoqMarker()
    {
        const CTransaction& cb = coinbaseTxns[0];
        const CAmount fund = cb.vout[0].nValue;
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.push_back(CTxIn(COutPoint(cb.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(MARKER_VALUE, usdsoq.MarkerSpk()));
        tx.vout.push_back(CTxOut(fund - 2 * MARKER_VALUE, coinbaseSpk));
        SignInput(tx, 0, coinbaseSpk, fund);
        usdsoq.Sign(tx, 0, usdsoq.MarkerSpk());
        Connect({tx});
        return COutPoint(tx.GetHash(), 0);
    }

    //! One signed USDSOQ issuer transaction for each value, each spending the
    //! marker of the one before it. A mint creates a v7 output of the value; a
    //! burn spends a seeded v7 coin of the value.
    std::vector<CMutableTransaction> UsdsoqIssuerChain(const std::vector<CAmount>& values, COutPoint marker, bool fBurn)
    {
        std::vector<CMutableTransaction> txns;
        for (const CAmount value : values) {
            CMutableTransaction tx;
            tx.nVersion = 2;
            tx.vin.push_back(CTxIn(marker, CScript(), CTxIn::SEQUENCE_FINAL));
            if (fBurn)
                tx.vin.push_back(CTxIn(Seed(Spk(OP_7), value), CScript(), CTxIn::SEQUENCE_FINAL));
            tx.vout.push_back(CTxOut(MARKER_VALUE, usdsoq.MarkerSpk()));
            if (!fBurn)
                tx.vout.push_back(CTxOut(value, Spk(OP_7)));
            if (fBurn)
                SignInput(tx, 1, Spk(OP_7), value);
            usdsoq.Sign(tx, 0, usdsoq.MarkerSpk());
            marker = COutPoint(tx.GetHash(), 0);
            txns.push_back(tx);
        }
        return txns;
    }

    //! The first BTCSOQ mint, signed, of `sats` against one Bitcoin deposit.
    CMutableTransaction BtcsoqSignedMint(CAmount sats)
    {
        const CTransaction& cb = coinbaseTxns[1];
        const CAmount fund = cb.vout[0].nValue;
        const CScript holding = Spk(OP_8);
        uint256 deposit;
        deposit.begin()[0] = 0xb1;
        const std::vector<uint8_t> payload =
            BuildBTCSOQMintPayload(deposit, 0, sats, ComputeBTCSOQRecipientCommitment(holding));
        std::vector<unsigned char> op(1, BTCSOQ_OP_MINT);
        op.insert(op.end(), payload.begin(), payload.end());

        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.push_back(CTxIn(COutPoint(cb.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        tx.vout.push_back(CTxOut(0, btcsoq.MarkerSpk()));
        tx.vout.push_back(CTxOut(sats, holding));
        tx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << op));
        tx.vout.push_back(CTxOut(fund - MARKER_VALUE, coinbaseSpk));
        btcsoq.Sign(tx, 0, BTCSOQ_OP_MINT);
        return tx;
    }

    //! One transaction for each value that carries the BTCSOQ marker and no
    //! signed operation, which only BtcsoqVerificationOff lets through. A mint
    //! creates a v8 output of the value; a burn spends a seeded v8 coin of it.
    std::vector<CMutableTransaction> BtcsoqUnverified(const std::vector<CAmount>& values, bool fBurn)
    {
        std::vector<CMutableTransaction> txns;
        for (const CAmount value : values) {
            CMutableTransaction tx;
            tx.nVersion = 2;
            tx.vin.push_back(CTxIn(Seed(coinbaseSpk, COIN), CScript(), CTxIn::SEQUENCE_FINAL));
            if (fBurn)
                tx.vin.push_back(CTxIn(Seed(Spk(OP_8), value), CScript(), CTxIn::SEQUENCE_FINAL));
            tx.vout.push_back(CTxOut(0, btcsoq.MarkerSpk()));
            if (!fBurn)
                tx.vout.push_back(CTxOut(value, Spk(OP_8)));
            if (fBurn)
                SignInput(tx, 1, Spk(OP_8), value);
            btcsoq.Sign(tx, 0, fBurn ? BTCSOQ_OP_BURN : BTCSOQ_OP_MINT);
            txns.push_back(tx);
        }
        return txns;
    }

    //! One holder's transfer for each value: a seeded holding coin of the
    //! value in, a holding output of the value out. With a marker script it
    //! also spends a seeded SOQ coin and carries the marker, which the rules
    //! allow only while the asset's deployment is dormant.
    std::vector<CMutableTransaction> Transfers(opcodetype holding, const std::vector<CAmount>& values,
                                               const CScript& markerSpk = CScript())
    {
        std::vector<CMutableTransaction> txns;
        for (const CAmount value : values) {
            CMutableTransaction tx;
            tx.nVersion = 2;
            tx.vin.push_back(CTxIn(Seed(Spk(holding), value), CScript(), CTxIn::SEQUENCE_FINAL));
            tx.vout.push_back(CTxOut(value, Spk(holding)));
            if (!markerSpk.empty()) {
                tx.vin.push_back(CTxIn(Seed(coinbaseSpk, COIN), CScript(), CTxIn::SEQUENCE_FINAL));
                tx.vout.push_back(CTxOut(MARKER_VALUE, markerSpk));
                SignInput(tx, 1, coinbaseSpk, COIN);
            }
            SignInput(tx, 0, Spk(holding), value);
            txns.push_back(tx);
        }
        return txns;
    }

    //! Connects a block of transfers of `values` and returns it.
    CBlock ConnectTransfers(opcodetype holding, const std::vector<CAmount>& values)
    {
        const CBlock b = CreateAndProcessBlock(Transfers(holding, values), coinbaseSpk);
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == b.GetHash(), "the transfers did not connect");
        return b;
    }

    //! A copy of `block` in which every transaction after the coinbase also
    //! carries the marker, so that the disconnect sums count it. With
    //! fKeepHolding its holding outputs are counted as minted and its holding
    //! inputs as burned; without, the outputs are made SOQ and only the
    //! inputs are counted.
    CBlock WithMarkers(const CBlock& block, const CScript& markerSpk, bool fKeepHolding)
    {
        CBlock shown = block;
        for (size_t i = 1; i < shown.vtx.size(); i++) {
            CMutableTransaction tx(*shown.vtx[i]);
            if (!fKeepHolding)
                for (CTxOut& out : tx.vout)
                    out.scriptPubKey = coinbaseSpk;
            tx.vout.push_back(CTxOut(0, markerSpk));
            shown.vtx[i] = MakeTransactionRef(tx);
        }
        return shown;
    }

    //! The reason DisconnectBlock gives for the tip when it is handed `shown`
    //! in place of the tip's block, with the undo data the tip wrote. This is
    //! a real disconnect (no pfClean) on a coins view that is dropped.
    std::string DisconnectReason(const CBlock& shown)
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip);
        CValidationState state;
        BOOST_CHECK(!DisconnectBlock(shown, state, chainActive.Tip(), view, nullptr));
        return state.GetRejectReason();
    }

    void CheckUsdsoqState(CAmount minted, CAmount burned, const COutPoint& marker)
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(g_usdsoq_supply.TotalMinted(), minted);
        BOOST_CHECK_EQUAL(g_usdsoq_supply.TotalBurned(), burned);
        BOOST_CHECK(g_usdsoq_authority_outpoint == marker);
    }

    void CheckBtcsoqState(CAmount minted, CAmount burned, const COutPoint& marker)
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(g_btcsoq_supply.TotalMinted(), minted);
        BOOST_CHECK_EQUAL(g_btcsoq_supply.TotalBurned(), burned);
        BOOST_CHECK(g_btcsoq_authority_outpoint == marker);
    }

    //! A signed USDSOQ mint of 1,000 connected on the first marker, so that
    //! the counter and the tracked marker are not at their initial values.
    COutPoint ConnectAUsdsoqMint()
    {
        const std::vector<CMutableTransaction> mint =
            UsdsoqIssuerChain({1000 * COIN}, ConnectFirstUsdsoqMarker(), false);
        Connect(mint);
        const COutPoint marker(mint[0].GetHash(), 0);
        CheckUsdsoqState(1000 * COIN, 0, marker);
        return marker;
    }

    //! The same for BTCSOQ: a signed mint at the payload cap.
    COutPoint ConnectABtcsoqMint()
    {
        const CMutableTransaction mint = BtcsoqSignedMint(BTCSOQ_PAYLOAD_CAP);
        Connect({mint});
        const COutPoint marker(mint.GetHash(), 0);
        CheckBtcsoqState(BTCSOQ_PAYLOAD_CAP, 0, marker);
        return marker;
    }
};

BOOST_FIXTURE_TEST_SUITE(asset_sum_overflow_tests, AssetSumSetup)

// ---------------------------------------------------------------------------
// ConnectBlock
// ---------------------------------------------------------------------------

// Five signed issuer mints whose sum is one more than the largest CAmount.
// The sum at the largest CAmount fits and is refused by the supply counter.
BOOST_AUTO_TEST_CASE(usdsoq_mints_one_past_the_largest_amount)
{
    const COutPoint marker = ConnectFirstUsdsoqMarker();
    BOOST_CHECK_EQUAL(RejectReasonFor(UsdsoqIssuerChain(Fits(), marker, false)),
                      "bad-usdsoq-supply-overflow");
    const std::vector<CMutableTransaction> mints = UsdsoqIssuerChain(OnePast(), marker, false);
    BOOST_CHECK_EQUAL(RejectReasonFor(mints), "bad-usdsoq-mint-sum-overflow");

    // Given to the node as a block, it does not connect and the counter stays.
    CBlockIndex* tip = Tip();
    CreateAndProcessBlock(mints, coinbaseSpk);
    BOOST_CHECK(Tip() == tip);
    CheckUsdsoqState(0, 0, marker);
}

// Ten mints of UNIT: the sum is past 2^64, so a sum that wraps comes back to a
// positive amount the supply counter accepts.
BOOST_AUTO_TEST_CASE(usdsoq_mints_past_two_to_the_64)
{
    const COutPoint marker = ConnectFirstUsdsoqMarker();
    BOOST_CHECK_EQUAL(
        RejectReasonFor(UsdsoqIssuerChain(std::vector<CAmount>(10, UNIT), marker, false)),
        "bad-usdsoq-mint-sum-overflow");
}

BOOST_AUTO_TEST_CASE(usdsoq_burns_one_past_the_largest_amount)
{
    const COutPoint marker = ConnectFirstUsdsoqMarker();
    BOOST_CHECK_EQUAL(RejectReasonFor(UsdsoqIssuerChain(Fits(), marker, true)),
                      "bad-usdsoq-supply-underflow");
    BOOST_CHECK_EQUAL(RejectReasonFor(UsdsoqIssuerChain(OnePast(), marker, true)),
                      "bad-usdsoq-burn-sum-overflow");
}

// Why the BTCSOQ sums need a device: a signed mint is valid at the payload cap
// and refused one satoshi above it, before the sum reads it.
BOOST_AUTO_TEST_CASE(a_btcsoq_mint_is_held_to_the_payload_cap)
{
    BOOST_CHECK_EQUAL(RejectReasonFor({BtcsoqSignedMint(BTCSOQ_PAYLOAD_CAP)}), "");
    BOOST_CHECK_EQUAL(RejectReasonFor({BtcsoqSignedMint(BTCSOQ_PAYLOAD_CAP + 1)}),
                      "bad-btcsoq-mint-payload");
}

BOOST_AUTO_TEST_CASE(btcsoq_mints_one_past_the_largest_amount)
{
    BtcsoqVerificationOff device;
    BOOST_CHECK_EQUAL(RejectReasonFor(BtcsoqUnverified(Fits(), false)),
                      "bad-btcsoq-supply-overflow");
    BOOST_CHECK_EQUAL(RejectReasonFor(BtcsoqUnverified(OnePast(), false)),
                      "bad-btcsoq-mint-sum-overflow");
}

BOOST_AUTO_TEST_CASE(btcsoq_burns_one_past_the_largest_amount)
{
    BtcsoqVerificationOff device;
    BOOST_CHECK_EQUAL(RejectReasonFor(BtcsoqUnverified(Fits(), true)),
                      "bad-btcsoq-supply-underflow");
    BOOST_CHECK_EQUAL(RejectReasonFor(BtcsoqUnverified(OnePast(), true)),
                      "bad-btcsoq-burn-sum-overflow");
}

// ---------------------------------------------------------------------------
// DisconnectBlock. The tip is a block of holders' transfers, which move no
// supply. DisconnectBlock is handed a copy of it whose transactions carry the
// marker, so the sums count them. A sum that does not fit fails the disconnect
// with a reason of its own before the asset's counter is touched.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(usdsoq_minted_sum_one_past_at_disconnect)
{
    const COutPoint marker = ConnectAUsdsoqMint();
    const CBlock block = ConnectTransfers(OP_7, OnePast());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, usdsoq.MarkerSpk(), true)),
                      "disconnect-usdsoq-mint-sum-overflow");
    CheckUsdsoqState(1000 * COIN, 0, marker);
}

BOOST_AUTO_TEST_CASE(usdsoq_burned_sum_one_past_at_disconnect)
{
    const COutPoint marker = ConnectAUsdsoqMint();
    const CBlock block = ConnectTransfers(OP_7, OnePast());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, usdsoq.MarkerSpk(), false)),
                      "disconnect-usdsoq-burn-sum-overflow");
    CheckUsdsoqState(1000 * COIN, 0, marker);
}

BOOST_AUTO_TEST_CASE(btcsoq_minted_sum_one_past_at_disconnect)
{
    const COutPoint marker = ConnectABtcsoqMint();
    const CBlock block = ConnectTransfers(OP_8, OnePast());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, btcsoq.MarkerSpk(), true)),
                      "disconnect-btcsoq-mint-sum-overflow");
    CheckBtcsoqState(BTCSOQ_PAYLOAD_CAP, 0, marker);
}

BOOST_AUTO_TEST_CASE(btcsoq_burned_sum_one_past_at_disconnect)
{
    const COutPoint marker = ConnectABtcsoqMint();
    const CBlock block = ConnectTransfers(OP_8, OnePast());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, btcsoq.MarkerSpk(), false)),
                      "disconnect-btcsoq-burn-sum-overflow");
    CheckBtcsoqState(BTCSOQ_PAYLOAD_CAP, 0, marker);
}

// The sums at the largest CAmount fit, so the checks leave them to the supply
// counter. The disconnect still fails, as it did before, and gives no reason.
BOOST_AUTO_TEST_CASE(usdsoq_sums_at_the_largest_amount_at_disconnect)
{
    const CBlock block = ConnectTransfers(OP_7, Fits());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, usdsoq.MarkerSpk(), true)), "");
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, usdsoq.MarkerSpk(), false)), "");
}

BOOST_AUTO_TEST_CASE(btcsoq_sums_at_the_largest_amount_at_disconnect)
{
    const CBlock block = ConnectTransfers(OP_8, Fits());
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, btcsoq.MarkerSpk(), true)), "");
    BOOST_CHECK_EQUAL(DisconnectReason(WithMarkers(block, btcsoq.MarkerSpk(), false)), "");
}

// Through the node. A block of marked transfers connects while USDSOQ is
// dormant on regtest, which stands in for a block an earlier release
// connected. With USDSOQ active again the block cannot be disconnected: it
// stays the tip, the counter and the tracked marker stay as they were, and no
// shutdown is asked for.
BOOST_AUTO_TEST_CASE(a_block_whose_minted_sum_does_not_fit_stays_the_tip)
{
    const COutPoint marker = ConnectAUsdsoqMint();
    CBlockIndex* index;
    {
        ScopedRegtestActivation dormant(Consensus::DEPLOYMENT_USDSOQ, Consensus::BIP9Deployment::NOT_SCHEDULED);
        index = Connect(Transfers(OP_7, OnePast(), usdsoq.MarkerSpk()));
    }
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!InvalidateBlock(state, Params(), index));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "disconnect-usdsoq-mint-sum-overflow");
        BOOST_CHECK(chainActive.Tip() == index);
    }
    CheckUsdsoqState(1000 * COIN, 0, marker);
    BOOST_CHECK(!ShutdownRequested());
}

BOOST_AUTO_TEST_SUITE_END()
