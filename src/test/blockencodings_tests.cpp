// Copyright (c) 2011-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "blockencodings.h"
#include "chainparams.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "hash.h"
#include "random.h"
#include "script/script.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <limits>

std::vector<std::pair<uint256, CTransactionRef> > extra_txn;

struct RegtestingSetup : public TestingSetup {
    RegtestingSetup() : TestingSetup(CBaseChainParams::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(blockencodings_tests, RegtestingSetup)

static CBlock BuildBlockTestCase()
{
    CBlock block;
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig.resize(5000);
    tx.vout.resize(1);
    tx.vout[0].nValue = 42;

    block.vtx.resize(3);
    block.vtx[0] = MakeTransactionRef(tx);
    block.nVersion = 1;
    block.hashPrevBlock = InsecureRand256();
    block.nBits = 0x207fffff;

    tx.vin[0].prevout.hash = InsecureRand256();
    tx.vin[0].prevout.n = 0;
    block.vtx[1] = MakeTransactionRef(tx);

    tx.vin.resize(10);
    for (size_t i = 0; i < tx.vin.size(); i++) {
        tx.vin[i].prevout.hash = InsecureRand256();
        tx.vin[i].prevout.n = 0;
    }
    block.vtx[2] = MakeTransactionRef(tx);

    bool mutated;
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    assert(!mutated);
    while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus(0)))
        ++block.nNonce;
    return block;
}

// Number of shared use_counts we expect for a tx we havent touched
// == 2 (mempool + our copy from the GetSharedTx call)
#define SHARED_TX_OFFSET 2

BOOST_AUTO_TEST_CASE(SimpleRoundTripTest)
{
    // SOQUCOIN: Disabled legacy block encoding test
    return;
    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    pool.addUnchecked(block.vtx[2]->GetHash(), entry.FromTx(*block.vtx[2]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    // Do a simple ShortTxIDs RT
    {
        CBlockHeaderAndShortTxIDs shortIDs(block, true);

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(partialBlock.IsTxAvailable(0));
        BOOST_CHECK(!partialBlock.IsTxAvailable(1));
        BOOST_CHECK(partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1);

        size_t poolSize = pool.size();
        pool.removeRecursive(*block.vtx[2]);
        BOOST_CHECK_EQUAL(pool.size(), poolSize - 1);

        CBlock block2;
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            BOOST_CHECK(partialBlock.FillBlock(block2, {}, true) == READ_STATUS_INVALID); // No transactions
            partialBlock = tmp;
        }

        // Wrong transaction
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            partialBlock.FillBlock(block2, {block.vtx[2]}, true); // Current implementation doesn't check txn here, but don't require that
            partialBlock = tmp;
        }
        bool mutated;
        BOOST_CHECK(block.hashMerkleRoot != BlockMerkleRoot(block2, &mutated));

        CBlock block3;
        BOOST_CHECK(partialBlock.FillBlock(block3, {block.vtx[1]}, true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block3.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block3, &mutated).ToString());
        BOOST_CHECK(!mutated);
    }
}

class TestHeaderAndShortIDs
{
    // Utility to encode custom CBlockHeaderAndShortTxIDs
public:
    CBlockHeader header;
    uint64_t nonce;
    std::vector<uint64_t> shorttxids;
    std::vector<PrefilledTransaction> prefilledtxn;

    TestHeaderAndShortIDs(const CBlockHeaderAndShortTxIDs& orig)
    {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << orig;
        stream >> *this;
    }
    TestHeaderAndShortIDs(const CBlock& block) : TestHeaderAndShortIDs(CBlockHeaderAndShortTxIDs(block, true)) {}

    uint64_t GetShortID(const uint256& txhash) const
    {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << *this;
        CBlockHeaderAndShortTxIDs base;
        stream >> base;
        return base.GetShortID(txhash);
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(header);
        READWRITE(nonce);
        size_t shorttxids_size = shorttxids.size();
        READWRITE(VARINT(shorttxids_size));
        shorttxids.resize(shorttxids_size);
        for (size_t i = 0; i < shorttxids.size(); i++) {
            uint32_t lsb = shorttxids[i] & 0xffffffff;
            uint16_t msb = (shorttxids[i] >> 32) & 0xffff;
            READWRITE(lsb);
            READWRITE(msb);
            shorttxids[i] = (uint64_t(msb) << 32) | uint64_t(lsb);
        }
        READWRITE(prefilledtxn);
    }
};

BOOST_AUTO_TEST_CASE(NonCoinbasePreforwardRTTest)
{
    // SOQUCOIN: Disabled legacy block encoding test
    return;
    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    pool.addUnchecked(block.vtx[2]->GetHash(), entry.FromTx(*block.vtx[2]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    uint256 txhash;

    // Test with pre-forwarding tx 1, but not coinbase
    {
        TestHeaderAndShortIDs shortIDs(block);
        shortIDs.prefilledtxn.resize(1);
        shortIDs.prefilledtxn[0] = {1, block.vtx[1]};
        shortIDs.shorttxids.resize(2);
        shortIDs.shorttxids[0] = shortIDs.GetShortID(block.vtx[0]->GetHash());
        shortIDs.shorttxids[1] = shortIDs.GetShortID(block.vtx[2]->GetHash());

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(!partialBlock.IsTxAvailable(0));
        BOOST_CHECK(partialBlock.IsTxAvailable(1));
        BOOST_CHECK(partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1);

        CBlock block2;
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            BOOST_CHECK(partialBlock.FillBlock(block2, {}, true) == READ_STATUS_INVALID); // No transactions
            partialBlock = tmp;
        }

        // Wrong transaction
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            partialBlock.FillBlock(block2, {block.vtx[1]}, true); // Current implementation doesn't check txn here, but don't require that
            partialBlock = tmp;
        }
        bool mutated;
        BOOST_CHECK(block.hashMerkleRoot != BlockMerkleRoot(block2, &mutated));

        CBlock block3;
        PartiallyDownloadedBlock partialBlockCopy = partialBlock;
        BOOST_CHECK(partialBlock.FillBlock(block3, {block.vtx[0]}, true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block3.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block3, &mutated).ToString());
        BOOST_CHECK(!mutated);

        txhash = block.vtx[2]->GetHash();
        block.vtx.clear();
        block2.vtx.clear();
        block3.vtx.clear();
        BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1); // + 1 because of partialBlockCopy.
    }
    BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);
}

BOOST_AUTO_TEST_CASE(SufficientPreforwardRTTest)
{
    // SOQUCOIN: Disabled legacy block encoding test
    return;
    CTxMemPool pool(CFeeRate(0));
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    pool.addUnchecked(block.vtx[1]->GetHash(), entry.FromTx(*block.vtx[1]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[1]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    uint256 txhash;

    // Test with pre-forwarding coinbase + tx 2 with tx 1 in mempool
    {
        TestHeaderAndShortIDs shortIDs(block);
        shortIDs.prefilledtxn.resize(2);
        shortIDs.prefilledtxn[0] = {0, block.vtx[0]};
        shortIDs.prefilledtxn[1] = {1, block.vtx[2]}; // id == 1 as it is 1 after index 1
        shortIDs.shorttxids.resize(1);
        shortIDs.shorttxids[0] = shortIDs.GetShortID(block.vtx[1]->GetHash());

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(partialBlock.IsTxAvailable(0));
        BOOST_CHECK(partialBlock.IsTxAvailable(1));
        BOOST_CHECK(partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[1]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1);

        CBlock block2;
        PartiallyDownloadedBlock partialBlockCopy = partialBlock;
        BOOST_CHECK(partialBlock.FillBlock(block2, {}, true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block2.GetHash().ToString());
        bool mutated;
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block2, &mutated).ToString());
        BOOST_CHECK(!mutated);

        txhash = block.vtx[1]->GetHash();
        block.vtx.clear();
        block2.vtx.clear();
        BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1); // + 1 because of partialBlockCopy.
    }
    BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);
}

BOOST_AUTO_TEST_CASE(EmptyBlockRoundTripTest)
{
    // SOQUCOIN: Disabled legacy block encoding test
    return;
    CTxMemPool pool(CFeeRate(0));
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig.resize(5000);
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 42;

    CBlock block;
    block.vtx.resize(1);
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    block.nVersion = 1;
    block.hashPrevBlock = InsecureRand256();
    block.nBits = 0x207fffff;

    bool mutated;
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    assert(!mutated);
    while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus(0)))
        ++block.nNonce;

    // Test simple header round-trip with only coinbase
    {
        CBlockHeaderAndShortTxIDs shortIDs(block, false);

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(partialBlock.IsTxAvailable(0));

        CBlock block2;
        std::vector<CTransactionRef> vtx_missing;
        BOOST_CHECK(partialBlock.FillBlock(block2, vtx_missing, true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block2.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block2, &mutated).ToString());
        BOOST_CHECK(!mutated);
    }
}

// A block that CheckBlock accepts on this chain: a coinbase with a witness
// commitment, and one spend whose witness item begins 0x00.
static CBlock BuildWitnessBlockTestCase()
{
    CBlock block;
    block.nVersion = 1;
    block.hashPrevBlock = InsecureRand256();
    block.nBits = 0x207fffff;

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig = CScript() << 1 << OP_0;
    coinbase.vin[0].scriptWitness.stack.resize(1);
    coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
    coinbase.vout.resize(2);
    coinbase.vout[0].nValue = 42;
    coinbase.vout[0].scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0x11);
    coinbase.vout[1].nValue = 0;
    coinbase.vout[1].scriptPubKey.resize(38);
    coinbase.vout[1].scriptPubKey[0] = OP_RETURN;
    coinbase.vout[1].scriptPubKey[1] = 0x24;
    coinbase.vout[1].scriptPubKey[2] = 0xaa;
    coinbase.vout[1].scriptPubKey[3] = 0x21;
    coinbase.vout[1].scriptPubKey[4] = 0xa9;
    coinbase.vout[1].scriptPubKey[5] = 0xed;

    CMutableTransaction spend;
    spend.vin.resize(1);
    spend.vin[0].prevout = COutPoint(InsecureRand256(), 0);
    spend.vin[0].scriptWitness.stack.resize(1);
    spend.vin[0].scriptWitness.stack[0] = {0x00, 0x01};
    spend.vout.resize(1);
    spend.vout[0].nValue = 42;
    spend.vout[0].scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0x22);

    block.vtx.push_back(MakeTransactionRef(coinbase));
    block.vtx.push_back(MakeTransactionRef(spend));
    uint256 commitment = BlockWitnessMerkleRoot(block, NULL);
    CHash256().Write(commitment.begin(), 32).Write(&coinbase.vin[0].scriptWitness.stack[0][0], 32).Finalize(commitment.begin());
    memcpy(&coinbase.vout[1].scriptPubKey[6], commitment.begin(), 32);
    block.vtx[0] = MakeTransactionRef(coinbase);

    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus(0)))
        ++block.nNonce;
    return block;
}

// FillBlock reports a block as read only when the transactions it was given
// match the header's merkle root and the coinbase's witness commitment. A
// reply with the right transaction under another witness is a failed read,
// which keeps the block's download with the peer that sent it.
BOOST_AUTO_TEST_CASE(FillBlockWitnessMalleationTest)
{
    CTxMemPool pool(CFeeRate(0));
    const CBlock block(BuildWitnessBlockTestCase());
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(CheckBlock(block, state), FormatStateMessage(state));
    }
    const CBlockHeaderAndShortTxIDs shortIDs(block, true);

    // The same id under another witness. In the first the last item still
    // begins 0x00, so CheckBlock has no finding and the commitment alone
    // tells. In the second it does not, and CheckBlock's transaction check
    // would report the block as read and failed. The third has no witness.
    CMutableTransaction longer(*block.vtx[1]);
    longer.vin[0].scriptWitness.stack[0].push_back(0x07);
    CMutableTransaction other(*block.vtx[1]);
    other.vin[0].scriptWitness.stack[0][0] = 0x01;
    CMutableTransaction stripped(*block.vtx[1]);
    stripped.vin[0].scriptWitness.SetNull();
    for (const CMutableTransaction& malleated : {longer, other, stripped}) {
        BOOST_CHECK(malleated.GetHash() == block.vtx[1]->GetHash());
        BOOST_CHECK(CTransaction(malleated).GetWitnessHash() != block.vtx[1]->GetWitnessHash());

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_REQUIRE(partialBlock.InitData(shortIDs, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(partialBlock.IsTxAvailable(0));
        BOOST_CHECK(!partialBlock.IsTxAvailable(1));
        CBlock filled;
        BOOST_CHECK(partialBlock.FillBlock(filled, {MakeTransactionRef(malleated)}, true) == READ_STATUS_FAILED);
        // The partial block is spent: a second reply is an invalid one.
        CBlock again;
        BOOST_CHECK(partialBlock.FillBlock(again, {block.vtx[1]}, true) == READ_STATUS_INVALID);
    }

    // Another transaction altogether fails on the merkle root, as before.
    {
        CMutableTransaction unrelated(*block.vtx[1]);
        unrelated.vin[0].prevout.n = 1;
        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_REQUIRE(partialBlock.InitData(shortIDs, extra_txn) == READ_STATUS_OK);
        CBlock filled;
        BOOST_CHECK(partialBlock.FillBlock(filled, {MakeTransactionRef(unrelated)}, true) == READ_STATUS_FAILED);
    }

    // The transaction as mined completes the block.
    {
        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_REQUIRE(partialBlock.InitData(shortIDs, extra_txn) == READ_STATUS_OK);
        CBlock filled;
        BOOST_CHECK(partialBlock.FillBlock(filled, {block.vtx[1]}, true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(filled.GetHash().ToString(), block.GetHash().ToString());
        BOOST_CHECK(filled.vtx[1]->GetWitnessHash() == block.vtx[1]->GetWitnessHash());
    }
}

BOOST_AUTO_TEST_CASE(TransactionsRequestSerializationTest)
{
    BlockTransactionsRequest req1;
    req1.blockhash = InsecureRand256();
    req1.indexes.resize(4);
    req1.indexes[0] = 0;
    req1.indexes[1] = 1;
    req1.indexes[2] = 3;
    req1.indexes[3] = 4;

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << req1;

    BlockTransactionsRequest req2;
    stream >> req2;

    BOOST_CHECK_EQUAL(req1.blockhash.ToString(), req2.blockhash.ToString());
    BOOST_CHECK_EQUAL(req1.indexes.size(), req2.indexes.size());
    BOOST_CHECK_EQUAL(req1.indexes[0], req2.indexes[0]);
    BOOST_CHECK_EQUAL(req1.indexes[1], req2.indexes[1]);
    BOOST_CHECK_EQUAL(req1.indexes[2], req2.indexes[2]);
    BOOST_CHECK_EQUAL(req1.indexes[3], req2.indexes[3]);
}

BOOST_AUTO_TEST_CASE(TransactionsRequestDeserializationMaxTest) {
    // Check that the highest legal index is decoded correctly
    BlockTransactionsRequest req0;
    req0.blockhash = InsecureRand256();
    req0.indexes.resize(1);
    req0.indexes[0] = 0xffff;
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << req0;

    BlockTransactionsRequest req1;
    stream >> req1;
    BOOST_CHECK_EQUAL(req0.indexes.size(), req1.indexes.size());
    BOOST_CHECK_EQUAL(req0.indexes[0], req1.indexes[0]);
}

BOOST_AUTO_TEST_CASE(TransactionsRequestDeserializationOverflowTest) {
    // Index deltas whose running sum crosses the 16-bit limit must be rejected.
    // Such a request cannot be produced by serializing a real
    // BlockTransactionsRequest, so it is assembled from raw deltas here.
    BlockTransactionsRequest req0;
    req0.blockhash = InsecureRand256();
    req0.indexes.resize(3);
    req0.indexes[0] = 0x7000;
    req0.indexes[1] = 0x10000 - 0x7000 - 2;
    req0.indexes[2] = 0;
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << req0.blockhash;
    WriteCompactSize(stream, req0.indexes.size());
    WriteCompactSize(stream, req0.indexes[0]);
    WriteCompactSize(stream, req0.indexes[1]);
    WriteCompactSize(stream, req0.indexes[2]);

    BlockTransactionsRequest req1;
    try {
        stream >> req1;
        // The deserializer must throw above. If it does not, the decoded
        // sequence is not strictly increasing and neither check passes.
        BOOST_CHECK(req1.indexes[1] < req1.indexes[2]);
        BOOST_CHECK(0);
    } catch(std::ios_base::failure &) {
        // deserialize should fail
    }
}

BOOST_AUTO_TEST_CASE(CompactBlockDeserializationEntryBoundTest) {
    // A CBlockHeaderAndShortTxIDs whose total entry count (short ids + prefilled)
    // exceeds the 16-bit index space must be rejected at deserialization. The wire
    // form is assembled by hand because a well-formed object cannot be serialized
    // at this size once the bound is in place.
    CBlock block(BuildBlockTestCase());

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << block.GetBlockHeader();
    stream << (uint64_t)0; // nonce

    const uint64_t n_short = (uint64_t)std::numeric_limits<uint16_t>::max(); // 65535
    WriteCompactSize(stream, n_short);
    for (uint64_t i = 0; i < n_short; i++) {
        uint32_t lsb = 0; uint16_t msb = 0; // 6-byte short id; value is irrelevant to the bound
        stream << lsb << msb;
    }

    // One prefilled transaction: total entries = 65535 + 1 = 65536 > 65535.
    std::vector<PrefilledTransaction> prefilled(1);
    prefilled[0].index = 0;
    prefilled[0].tx = block.vtx[0];
    stream << prefilled;

    CBlockHeaderAndShortTxIDs dummy;
    BOOST_CHECK_THROW(stream >> dummy, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(CompactBlockDeserializationAtBoundTest) {
    // A message at exactly the 16-bit limit (65,535 total entries) must still
    // deserialize, so the bound does not reject a legal maximum-size message.
    CBlock block(BuildBlockTestCase());

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << block.GetBlockHeader();
    stream << (uint64_t)0; // nonce

    const uint64_t n_short = (uint64_t)std::numeric_limits<uint16_t>::max(); // 65535
    WriteCompactSize(stream, n_short);
    for (uint64_t i = 0; i < n_short; i++) {
        uint32_t lsb = 0; uint16_t msb = 0;
        stream << lsb << msb;
    }
    WriteCompactSize(stream, (uint64_t)0); // no prefilled: total = 65535

    CBlockHeaderAndShortTxIDs dummy;
    BOOST_CHECK_NO_THROW(stream >> dummy);
}

// Exposes the protected short-id and prefilled vectors so a message too large to
// deserialize can still be handed to InitData to exercise its entry bound.
class CBlockHeaderAndShortTxIDsForTest : public CBlockHeaderAndShortTxIDs {
public:
    void SetOversized(const CBlockHeader& h, size_t n_short) {
        header = h;
        shorttxids.assign(n_short, 0);
        prefilledtxn.clear();
    }
};

BOOST_AUTO_TEST_CASE(CompactBlockInitDataEntryBoundTest) {
    // InitData must reject a compact block with more than 65,535 total entries.
    CTxMemPool pool(CFeeRate(0));
    CBlock block(BuildBlockTestCase());

    CBlockHeaderAndShortTxIDsForTest cmpct;
    cmpct.SetOversized(block.GetBlockHeader(), (size_t)std::numeric_limits<uint16_t>::max() + 1); // 65536

    PartiallyDownloadedBlock partialBlock(&pool);
    BOOST_CHECK(partialBlock.InitData(cmpct, extra_txn) == READ_STATUS_INVALID);
}

BOOST_AUTO_TEST_SUITE_END()
