// Copyright (c) 2026 The Soqucoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Out of initial block download, headers new to the block index are stored
// only when the chain work at the last of them is at least the active tip's.
// The fixture's chain is regtest, where every header carries the same work, so
// a branch's work is its fork height plus its length.

#include "arith_uint256.h"
#include "blockencodings.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "hash.h"
#include "miner.h"
#include "net.h"
#include "net_processing.h"
#include "netmessagemaker.h"
#include "pow.h"
#include "scheduler.h"
#include "script/script.h"
#include "validation.h"
#include "validationinterface.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

namespace
{
NodeId nNextPeer = 7100;

void Solve(CBlockHeader& header)
{
    while (!CheckProofOfWork(header.GetPoWHash(), header.nBits, Params().GetConsensus(0)))
        ++header.nNonce;
}

// A header on a block of the index, at the target the retarget asks for.
CBlockHeader HeaderOn(const CBlockIndex* pindexPrev, uint32_t nSalt)
{
    CBlockHeader header;
    header.nVersion = chainActive.Tip()->nVersion;
    header.hashPrevBlock = pindexPrev->GetBlockHash();
    header.hashMerkleRoot = ArithToUint256(arith_uint256(nSalt));
    header.nTime = pindexPrev->GetBlockTime() + 1;
    header.nBits = GetNextWorkRequired(pindexPrev, &header, Params().GetConsensus(pindexPrev->nHeight + 1));
    Solve(header);
    return header;
}

// A header on a header the index may not hold.
CBlockHeader HeaderOn(const CBlockHeader& prev, uint32_t nSalt)
{
    CBlockHeader header;
    header.nVersion = prev.nVersion;
    header.hashPrevBlock = prev.GetHash();
    header.hashMerkleRoot = ArithToUint256(arith_uint256(nSalt));
    header.nTime = prev.nTime + 1;
    header.nBits = prev.nBits;
    Solve(header);
    return header;
}

std::vector<CBlockHeader> Branch(const CBlockIndex* pindexFork, size_t nLength, uint32_t nSalt)
{
    std::vector<CBlockHeader> headers;
    headers.push_back(HeaderOn(pindexFork, nSalt));
    while (headers.size() < nLength)
        headers.push_back(HeaderOn(headers.back(), nSalt + headers.size()));
    return headers;
}

// A block that passes CheckBlock on a block of the index.
CBlock BlockOn(const CBlockIndex* pindexPrev, uint32_t nSalt)
{
    std::unique_ptr<CBlockTemplate> tmpl =
        BlockAssembler(Params()).CreateNewBlock(CScript() << OP_1 << std::vector<unsigned char>(32, 0xe7), true);
    BOOST_REQUIRE(tmpl != nullptr);
    CBlock block = tmpl->block;
    CMutableTransaction coinbase(*block.vtx[0]);
    coinbase.vin[0].scriptSig = CScript() << (pindexPrev->nHeight + 1) << CScriptNum(nSalt) << OP_0;
    block.vtx[0] = MakeTransactionRef(coinbase);
    block.hashPrevBlock = pindexPrev->GetBlockHash();
    block.hashMerkleRoot = BlockMerkleRoot(block);
    block.nTime = pindexPrev->GetBlockTime() + 1;
    block.nBits = GetNextWorkRequired(pindexPrev, &block, Params().GetConsensus(pindexPrev->nHeight + 1));
    block.nNonce = 0;
    Solve(block);
    return block;
}

bool Indexed(const CBlockHeader& header)
{
    LOCK(cs_main);
    return mapBlockIndex.count(header.GetHash()) != 0;
}

size_t IndexSize()
{
    LOCK(cs_main);
    return mapBlockIndex.size();
}

size_t SourceCount()
{
    LOCK(cs_main);
    return BlockSourceCountForTests();
}

struct Offer {
    bool fAccepted;
    int nDoS;
    std::string strReason;
    unsigned int nDeclined;
    const CBlockIndex* pindexLast;
};

Offer OfferHeaders(const std::vector<CBlockHeader>& headers)
{
    Offer offer;
    offer.pindexLast = NULL;
    offer.nDeclined = 0;
    CValidationState state;
    offer.fAccepted = ProcessNewBlockHeaders(headers, state, Params(), &offer.pindexLast, &offer.nDeclined);
    offer.nDoS = -1;
    state.IsInvalid(offer.nDoS);
    offer.strReason = state.GetRejectReason();
    return offer;
}

// Puts a message in the peer's queue as the socket thread does, and processes
// it.
void Deliver(CConnman& connman, CNode& peer, const CSerializedNetMsg& msg)
{
    uint256 hash = Hash(msg.data.data(), msg.data.data() + msg.data.size());
    CMessageHeader hdr(Params().MessageStart(), msg.command.c_str(), msg.data.size());
    memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
    std::vector<unsigned char> header;
    CVectorWriter{SER_NETWORK, INIT_PROTO_VERSION, header, 0, hdr};
    {
        LOCK(peer.cs_vProcessMsg);
        peer.vProcessMsg.emplace_back(Params().MessageStart(), SER_NETWORK, INIT_PROTO_VERSION);
        CNetMessage& received = peer.vProcessMsg.back();
        BOOST_REQUIRE_EQUAL(received.readHeader((const char*)header.data(), header.size()), (int)header.size());
        BOOST_REQUIRE_EQUAL(received.readData((const char*)msg.data.data(), msg.data.size()), (int)msg.data.size());
        BOOST_REQUIRE(received.complete());
        peer.nProcessQueueSize += msg.data.size() + CMessageHeader::HEADER_SIZE;
    }
    peer.fPauseSend = false;
    std::atomic<bool> interruptDummy(false);
    ProcessMessages(&peer, connman, interruptDummy);
}

void DeliverHeaders(CConnman& connman, CNode& peer, const std::vector<CBlockHeader>& headers)
{
    std::vector<CBlock> blocks;
    for (const CBlockHeader& header : headers)
        blocks.push_back(CBlock(header));
    Deliver(connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::HEADERS, blocks));
}

CNodeStateStats StatsOf(const CNode& peer)
{
    CNodeStateStats stats;
    LOCK(cs_main);
    BOOST_REQUIRE(GetNodeStateStats(peer.GetId(), stats));
    return stats;
}

// A chain of 30 blocks whose tip is of this minute, so the node is out of
// initial block download.
struct SyncedChainSetup : public TestingSetup {
    SyncedChainSetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        Mine(30);
        BOOST_REQUIRE(!IsInitialBlockDownload());
    }

    const CBlockIndex* Below(int nDepth)
    {
        LOCK(cs_main);
        return chainActive[chainActive.Height() - nDepth];
    }

    // Mines blocks through the production miner and connects them.
    void Mine(int nBlocks)
    {
        for (int i = 0; i < nBlocks; i++) {
            const int nHeight = chainActive.Height() + 1;
            std::unique_ptr<CBlockTemplate> tmpl =
                BlockAssembler(Params()).CreateNewBlock(CScript() << OP_1 << std::vector<unsigned char>(32, 0xe7), true);
            BOOST_REQUIRE(tmpl != nullptr);
            CBlock block = tmpl->block;
            block.hashMerkleRoot = BlockMerkleRoot(block);
            Solve(block);
            BOOST_REQUIRE(ProcessNewBlock(Params(), std::make_shared<const CBlock>(block), true, nullptr));
            BOOST_REQUIRE_EQUAL(chainActive.Height(), nHeight);
        }
    }

    void Connect(CNode& peer)
    {
        peer.SetSendVersion(PROTOCOL_VERSION);
        peer.SetRecvVersion(PROTOCOL_VERSION);
        GetNodeSignals().InitializeNode(&peer, *connman);
        peer.nVersion = 1;
        peer.fSuccessfullyConnected = true;
    }

    void Disconnect(CNode& peer)
    {
        bool fUpdateConnectionTime = false;
        GetNodeSignals().FinalizeNode(peer.GetId(), fUpdateConnectionTime);
    }
};

// The unit fixture has no receiver of validation signals. This brings the
// node's own for its life, so BlockChecked answers and scores peers as on a
// running node; a signal is delivered in the caller's thread and the scheduler
// runs nothing.
struct PeerLogicListening {
    CScheduler scheduler;
    PeerLogicValidation peerLogic;

    explicit PeerLogicListening(CConnman* connman) : peerLogic(connman)
    {
        RegisterBackgroundSignalScheduler(scheduler);
        RegisterValidationInterface(&peerLogic);
    }
    ~PeerLogicListening()
    {
        UnregisterValidationInterface(&peerLogic);
        UnregisterBackgroundSignalScheduler();
    }
};

CAddress PeerAddress(unsigned char nLast)
{
    struct in_addr s;
    s.s_addr = 0x0a0b0c00 | nLast;
    return CAddress(CService(CNetAddr(s), Params().GetDefaultPort()), NODE_NONE);
}
} // namespace

BOOST_AUTO_TEST_SUITE(headers_work_bound_tests)

// The attack: 201 headers on a block five below the tip, each sent alone, and
// a run of three on the same block. Each connects and passes every header
// rule; none is stored, none is refused as invalid, and the node counts them.
BOOST_FIXTURE_TEST_CASE(side_headers_below_the_tips_work_are_not_stored, SyncedChainSetup)
{
    const size_t nIndexBefore = IndexSize();
    const uint64_t nCountBefore = GetHeadersDeclined();
    const CBlockIndex* pindexFork = Below(5);

    std::vector<CBlockHeader> sent;
    for (uint32_t i = 0; i < 201; i++)
        sent.push_back(HeaderOn(pindexFork, 1 + i));
    for (const CBlockHeader& header : sent) {
        const Offer offer = OfferHeaders({header});
        BOOST_CHECK(!offer.fAccepted);
        BOOST_CHECK_EQUAL(offer.nDoS, 0);
        BOOST_CHECK_EQUAL(offer.nDeclined, 1U);
        BOOST_CHECK(offer.pindexLast == NULL);
        BOOST_CHECK(!Indexed(header));
    }

    const std::vector<CBlockHeader> run = Branch(pindexFork, 3, 1000);
    const Offer offer = OfferHeaders(run);
    BOOST_CHECK(!offer.fAccepted);
    BOOST_CHECK_EQUAL(offer.nDoS, 0);
    BOOST_CHECK_EQUAL(offer.nDeclined, 3U);

    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);
    BOOST_CHECK_EQUAL(GetHeadersDeclined() - nCountBefore, 204U);
}

// The same headers by the three messages a peer has: a headers message, a
// compact block and a block it was not asked for. Nothing is stored, the peer
// keeps a score of 0 and its link, its count rises, and a declined block
// leaves no entry in the map of block sources.
BOOST_FIXTURE_TEST_CASE(side_headers_by_each_message_are_declined_with_no_score, SyncedChainSetup)
{
    CNode peer(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(1), 0, 0, "", true);
    Connect(peer);
    const size_t nIndexBefore = IndexSize();
    const uint64_t nCountBefore = GetHeadersDeclined();
    const size_t nSourcesBefore = SourceCount();
    const CBlockIndex* pindexFork = Below(5);

    for (uint32_t i = 0; i < 5; i++)
        DeliverHeaders(*connman, peer, {HeaderOn(pindexFork, 1 + i)});
    DeliverHeaders(*connman, peer, Branch(pindexFork, 3, 100));
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 8U);

    for (uint32_t i = 0; i < 5; i++) {
        const CBlockHeaderAndShortTxIDs cmpctblock(BlockOn(pindexFork, 200 + i), true);
        Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::CMPCTBLOCK, cmpctblock));
    }
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 13U);

    for (uint32_t i = 0; i < 5; i++)
        Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, BlockOn(pindexFork, 300 + i)));
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 18U);

    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);
    BOOST_CHECK_EQUAL(GetHeadersDeclined() - nCountBefore, 18U);
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore);
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 0);
    BOOST_CHECK(!peer.fDisconnect);
    Disconnect(peer);
}

// A whitelisted peer's block is processed whether or not it was asked for,
// as before the rule: its header is stored and nothing is counted. Its
// headers message meets the rule as any peer's does.
BOOST_FIXTURE_TEST_CASE(a_whitelisted_peers_block_is_processed, SyncedChainSetup)
{
    CNode peer(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(3), 0, 0, "", true);
    peer.fWhitelisted = true;
    Connect(peer);
    const uint64_t nCountBefore = GetHeadersDeclined();
    const CBlockIndex* pindexFork = Below(5);

    const CBlock block = BlockOn(pindexFork, 400);
    Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, block));
    BOOST_CHECK(Indexed(block));
    BOOST_CHECK_EQUAL(GetHeadersDeclined(), nCountBefore);
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 0U);

    const CBlockHeader header = HeaderOn(pindexFork, 401);
    DeliverHeaders(*connman, peer, {header});
    BOOST_CHECK(!Indexed(header));
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 1U);
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 0);
    Disconnect(peer);
}

// A block message the node passes over leaves no record of its sender as the
// block's source: the tip's own block sent again, and a block beside the tip
// that nobody asked for, whose header is stored and whose data is not. Only a
// block that block validation reports on has its record erased by
// BlockChecked, so a record left here would stay and would be charged for a
// later copy of the block from another peer.
BOOST_FIXTURE_TEST_CASE(a_block_that_is_passed_over_leaves_no_source_record, SyncedChainSetup)
{
    CNode peer(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(4), 0, 0, "", true);
    Connect(peer);
    const size_t nSourcesBefore = SourceCount();

    CBlock tip;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(ReadBlockFromDisk(tip, chainActive.Tip(), Params().GetConsensus(chainActive.Height()), true));
    }
    Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, tip));
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore);

    const CBlock rival = BlockOn(Below(1), 500);
    const uint256 hashTip = chainActive.Tip()->GetBlockHash();
    Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, rival));
    {
        LOCK(cs_main);
        BlockMap::const_iterator mi = mapBlockIndex.find(rival.GetHash());
        BOOST_REQUIRE(mi != mapBlockIndex.end());
        BOOST_CHECK(!(mi->second->nStatus & BLOCK_HAVE_DATA));
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hashTip);
    }
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore);
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 0);
    BOOST_CHECK(!peer.fDisconnect);
    Disconnect(peer);
}

// A block stored beside the tip waits for its turn to be connected, and the
// record of its source waits with it. Another peer's copy of the block is
// passed over and leaves that record as it was. When a block on top makes the
// branch the best one and the stored block fails to connect (its coinbase
// pays one unit too many), the peer it came from is scored, and neither the
// sender of the copy nor the sender of the block on top. A record is put back
// only for a block that still waits: the block on top of the failed one loses
// its record at the next copy.
BOOST_FIXTURE_TEST_CASE(a_copy_of_a_stored_block_leaves_its_source_record, SyncedChainSetup)
{
    CNode source(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(5), 0, 0, "", true);
    source.fWhitelisted = true;
    CNode copier(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(6), 0, 0, "", true);
    CNode builder(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(7), 0, 0, "", true);
    Connect(source);
    Connect(copier);
    Connect(builder);
    PeerLogicListening listening(connman);
    const size_t nSourcesBefore = SourceCount();
    const uint256 hashTip = chainActive.Tip()->GetBlockHash();

    CBlock stored = BlockOn(Below(1), 600);
    CMutableTransaction coinbase(*stored.vtx[0]);
    coinbase.vout[0].nValue += 1;
    stored.vtx[0] = MakeTransactionRef(coinbase);
    stored.hashMerkleRoot = BlockMerkleRoot(stored);
    stored.nNonce = 0;
    Solve(stored);

    Deliver(*connman, source, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, stored));
    const CBlockIndex* pindexStored = NULL;
    {
        LOCK(cs_main);
        BlockMap::const_iterator mi = mapBlockIndex.find(stored.GetHash());
        BOOST_REQUIRE(mi != mapBlockIndex.end());
        BOOST_REQUIRE(mi->second->nStatus & BLOCK_HAVE_DATA);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == hashTip);
        pindexStored = mi->second;
    }
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore + 1);

    Deliver(*connman, copier, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, stored));
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore + 1);

    const CBlock onTop = BlockOn(pindexStored, 601);
    Deliver(*connman, builder, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, onTop));
    {
        LOCK(cs_main);
        BOOST_CHECK(pindexStored->nStatus & BLOCK_FAILED_VALID);
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hashTip);
    }
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore + 1); // the block on top: stored, never connected
    BOOST_CHECK_EQUAL(StatsOf(source).nMisbehavior, 100);
    BOOST_CHECK_EQUAL(StatsOf(copier).nMisbehavior, 0);
    BOOST_CHECK_EQUAL(StatsOf(builder).nMisbehavior, 0);

    // The block on top will never be connected. A copy of it is refused as
    // a duplicate of a failed block, with no score, and the record goes.
    Deliver(*connman, copier, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, onTop));
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore);
    BOOST_CHECK_EQUAL(StatsOf(copier).nMisbehavior, 0);
    BOOST_CHECK_EQUAL(StatsOf(builder).nMisbehavior, 0);
    Disconnect(source);
    Disconnect(copier);
    Disconnect(builder);
}

// A copy that fails the check for a mutated block is refused before its
// sender is recorded as the block's source: the refusal returns at once, and
// a record made first would stay.
BOOST_FIXTURE_TEST_CASE(a_mutated_copy_leaves_no_source_record, SyncedChainSetup)
{
    CNode peer(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(8), 0, 0, "", true);
    Connect(peer);
    const size_t nSourcesBefore = SourceCount();

    CBlock mutated = BlockOn(Below(0), 700);
    CMutableTransaction coinbase(*mutated.vtx[0]);
    coinbase.nLockTime += 1;
    mutated.vtx[0] = MakeTransactionRef(coinbase);
    BOOST_REQUIRE(mutated.hashMerkleRoot != BlockMerkleRoot(mutated));

    Deliver(*connman, peer, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::BLOCK, mutated));
    BOOST_CHECK(!Indexed(mutated));
    BOOST_CHECK_EQUAL(SourceCount(), nSourcesBefore);
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 100);
    Disconnect(peer);
}

// A branch from ten below the tip: its first nine headers end below the tip's
// work and are declined; ten end at the tip's work and are stored; the whole
// branch of twelve, ten of them now known, is stored and its last header is
// the one returned.
BOOST_FIXTURE_TEST_CASE(a_branch_that_reaches_the_tips_work_is_stored_whole, SyncedChainSetup)
{
    const int nTipHeight = chainActive.Height();
    const std::vector<CBlockHeader> branch = Branch(Below(10), 12, 1);

    const Offer nine = OfferHeaders(std::vector<CBlockHeader>(branch.begin(), branch.begin() + 9));
    BOOST_CHECK(!nine.fAccepted);
    BOOST_CHECK_EQUAL(nine.nDeclined, 9U);
    BOOST_CHECK(!Indexed(branch[0]));

    const Offer ten = OfferHeaders(std::vector<CBlockHeader>(branch.begin(), branch.begin() + 10));
    BOOST_CHECK(ten.fAccepted);
    BOOST_CHECK_EQUAL(ten.nDeclined, 0U);
    BOOST_REQUIRE(ten.pindexLast != NULL);
    BOOST_CHECK_EQUAL(ten.pindexLast->nHeight, nTipHeight);
    BOOST_CHECK(ten.pindexLast->nChainWork == chainActive.Tip()->nChainWork);

    const Offer whole = OfferHeaders(branch);
    BOOST_CHECK(whole.fAccepted);
    BOOST_REQUIRE(whole.pindexLast != NULL);
    BOOST_CHECK_EQUAL(whole.pindexLast->nHeight, nTipHeight + 2);
    for (const CBlockHeader& header : branch)
        BOOST_CHECK(Indexed(header));
}

// The race: a header at the tip's height on the tip's parent has the tip's
// work and is stored, and so is a header built on it.
BOOST_FIXTURE_TEST_CASE(a_header_of_the_tips_work_is_stored, SyncedChainSetup)
{
    const CBlockHeader rival = HeaderOn(Below(1), 1);
    const Offer offer = OfferHeaders({rival});
    BOOST_CHECK(offer.fAccepted);
    BOOST_REQUIRE(offer.pindexLast != NULL);
    BOOST_CHECK(offer.pindexLast->nChainWork == chainActive.Tip()->nChainWork);

    const Offer next = OfferHeaders({HeaderOn(rival, 2)});
    BOOST_CHECK(next.fAccepted);
    BOOST_REQUIRE(next.pindexLast != NULL);
    BOOST_CHECK(next.pindexLast->nChainWork > chainActive.Tip()->nChainWork);
}

// The work of a batch starts at the last header the index already holds. A
// stored rival of an old tip followed by one new header ends below the new
// tip: the new header is declined and counted alone, and the rival keeps its
// entry with no failure mark. Followed by two, it ends at the tip's work.
BOOST_FIXTURE_TEST_CASE(a_batch_is_measured_from_its_known_headers, SyncedChainSetup)
{
    const CBlockHeader rival = HeaderOn(Below(1), 1);
    BOOST_REQUIRE(OfferHeaders({rival}).fAccepted);
    Mine(2);

    // The stored header alone, now below the tip's work: a batch with no new
    // header is accepted as before the rule and nothing is counted.
    const uint64_t nCountBefore = GetHeadersDeclined();
    const Offer known = OfferHeaders({rival});
    BOOST_CHECK(known.fAccepted);
    BOOST_CHECK_EQUAL(known.nDeclined, 0U);
    BOOST_CHECK(known.pindexLast == mapBlockIndex[rival.GetHash()]);
    BOOST_CHECK_EQUAL(GetHeadersDeclined(), nCountBefore);

    const std::vector<CBlockHeader> children = Branch(mapBlockIndex[rival.GetHash()], 2, 10);
    const Offer one = OfferHeaders({rival, children[0]});
    BOOST_CHECK(!one.fAccepted);
    BOOST_CHECK_EQUAL(one.nDoS, 0);
    BOOST_CHECK_EQUAL(one.nDeclined, 1U);
    BOOST_CHECK(!Indexed(children[0]));
    BOOST_REQUIRE(Indexed(rival));
    BOOST_CHECK(!(mapBlockIndex[rival.GetHash()]->nStatus & BLOCK_FAILED_MASK));

    const Offer two = OfferHeaders({rival, children[0], children[1]});
    BOOST_CHECK(two.fAccepted);
    BOOST_CHECK(Indexed(children[0]));
    BOOST_CHECK(Indexed(children[1]));
}

// A batch whose last header claims the missing work in its target and has a
// hash above that target: refused for that header as before the rule, and
// the three headers before it are not stored.
BOOST_FIXTURE_TEST_CASE(a_batch_that_claims_work_it_does_not_carry_stores_nothing, SyncedChainSetup)
{
    const size_t nIndexBefore = IndexSize();
    const uint64_t nCountBefore = GetHeadersDeclined();
    std::vector<CBlockHeader> batch = Branch(Below(5), 3, 1);
    CBlockHeader claim = HeaderOn(batch.back(), 9);
    claim.nBits = 0x1e0fffff;
    while (CheckProofOfWork(claim.GetPoWHash(), claim.nBits, Params().GetConsensus(0)))
        ++claim.nNonce;
    batch.push_back(claim);

    const Offer offer = OfferHeaders(batch);
    BOOST_CHECK(!offer.fAccepted);
    BOOST_CHECK_EQUAL(offer.strReason, "high-hash");
    BOOST_CHECK_EQUAL(offer.nDoS, 50);
    BOOST_CHECK_EQUAL(offer.nDeclined, 0U);
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);

    // The same with two new headers, the fewest that reach the pass.
    const CBlockHeader first = HeaderOn(Below(5), 20);
    CBlockHeader second = HeaderOn(first, 21);
    second.nBits = 0x1e0fffff;
    while (CheckProofOfWork(second.GetPoWHash(), second.nBits, Params().GetConsensus(0)))
        ++second.nNonce;
    const Offer two = OfferHeaders({first, second});
    BOOST_CHECK(!two.fAccepted);
    BOOST_CHECK_EQUAL(two.strReason, "high-hash");
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);
    BOOST_CHECK_EQUAL(GetHeadersDeclined(), nCountBefore);
}

// A batch on the tip whose first new header is refused by its context with no
// score: the proof-of-work pass is not run, so the batch costs one
// proof-of-work check however long it is. It is refused for that header as
// before the rule, ahead of the later header whose hash is above its target.
BOOST_FIXTURE_TEST_CASE(a_batch_refused_at_its_first_new_header_skips_the_pass, SyncedChainSetup)
{
    const size_t nIndexBefore = IndexSize();
    CBlockHeader early = HeaderOn(Below(0), 1);
    early.nTime = GetAdjustedTime() + 2 * 60 * 60 + 600;
    Solve(early);
    std::vector<CBlockHeader> batch{early, HeaderOn(early, 2)};
    CBlockHeader unsolved = HeaderOn(batch.back(), 3);
    unsolved.nBits = 0x1e0fffff;
    while (CheckProofOfWork(unsolved.GetPoWHash(), unsolved.nBits, Params().GetConsensus(0)))
        ++unsolved.nNonce;
    batch.push_back(unsolved);

    const Offer offer = OfferHeaders(batch);
    BOOST_CHECK(!offer.fAccepted);
    BOOST_CHECK_EQUAL(offer.strReason, "time-too-new");
    BOOST_CHECK_EQUAL(offer.nDoS, 0);
    BOOST_CHECK_EQUAL(offer.nDeclined, 0U);
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);

    // A stored header ahead of it changes nothing: the first new header is
    // still the one judged.
    const CBlockHeader tip = Below(0)->GetBlockHeader(Params().GetConsensus(Below(0)->nHeight));
    const Offer known = OfferHeaders({tip, early, batch[1], unsolved});
    BOOST_CHECK_EQUAL(known.strReason, "time-too-new");
    BOOST_CHECK_EQUAL(known.nDoS, 0);
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);
}

// The same for a first new header refused by the status of what it builds on:
// a parent marked failed draws bad-prevblk, and a stored header marked failed
// further ahead in the batch draws duplicate, each ahead of a later header
// whose hash is above its target.
BOOST_FIXTURE_TEST_CASE(a_batch_on_a_failed_header_skips_the_pass, SyncedChainSetup)
{
    CBlockIndex* pindexFailed = const_cast<CBlockIndex*>(Below(0));
    const CBlockHeader failed = pindexFailed->GetBlockHeader(Params().GetConsensus(pindexFailed->nHeight));
    // A header on the tip, stored before the tip is marked failed; it is
    // not marked itself.
    const CBlockHeader child = HeaderOn(pindexFailed, 7);
    BOOST_REQUIRE(OfferHeaders({child}).fAccepted);
    {
        LOCK(cs_main);
        CValidationState stateInvalidate;
        BOOST_REQUIRE(InvalidateBlock(stateInvalidate, Params(), pindexFailed));
    }
    BOOST_REQUIRE(pindexFailed->nStatus & BLOCK_FAILED_MASK);
    BOOST_REQUIRE(!(mapBlockIndex[child.GetHash()]->nStatus & BLOCK_FAILED_MASK));
    const size_t nIndexBefore = IndexSize();

    std::vector<CBlockHeader> batch{HeaderOn(pindexFailed, 1)};
    batch.push_back(HeaderOn(batch.back(), 2));
    CBlockHeader unsolved = HeaderOn(batch.back(), 3);
    unsolved.nBits = 0x1e0fffff;
    while (CheckProofOfWork(unsolved.GetPoWHash(), unsolved.nBits, Params().GetConsensus(0)))
        ++unsolved.nNonce;
    batch.push_back(unsolved);

    const Offer onFailed = OfferHeaders(batch);
    BOOST_CHECK(!onFailed.fAccepted);
    BOOST_CHECK_EQUAL(onFailed.strReason, "bad-prevblk");
    BOOST_CHECK_EQUAL(onFailed.nDoS, 100);
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);

    // On the stored child: only the failed header ahead of it refuses.
    std::vector<CBlockHeader> later{failed, child, HeaderOn(child, 4)};
    later.push_back(HeaderOn(later.back(), 5));
    CBlockHeader unsolvedLater = HeaderOn(later.back(), 6);
    unsolvedLater.nBits = 0x1e0fffff;
    while (CheckProofOfWork(unsolvedLater.GetPoWHash(), unsolvedLater.nBits, Params().GetConsensus(0)))
        ++unsolvedLater.nNonce;
    later.push_back(unsolvedLater);
    const Offer afterFailed = OfferHeaders(later);
    BOOST_CHECK(!afterFailed.fAccepted);
    BOOST_CHECK_EQUAL(afterFailed.strReason, "duplicate");
    BOOST_CHECK_EQUAL(afterFailed.nDoS, 0);
    BOOST_CHECK_EQUAL(IndexSize(), nIndexBefore);
}

// The cost the rule leaves: a last header that carries the missing work under
// a target the retarget did not ask for. Its hash is under its own target, so
// the batch carries the work it claims; the headers before it are stored and
// it is refused with a score of 100.
BOOST_FIXTURE_TEST_CASE(a_last_header_of_real_work_at_a_wrong_target_scores_100, SyncedChainSetup)
{
    std::vector<CBlockHeader> batch = Branch(Below(5), 3, 1);
    CBlockHeader heavy = HeaderOn(batch.back(), 9);
    arith_uint256 bnTarget = UintToArith256(Params().GetConsensus(0).powLimit);
    bnTarget >>= 4;
    heavy.nBits = bnTarget.GetCompact();
    Solve(heavy);
    batch.push_back(heavy);

    const Offer offer = OfferHeaders(batch);
    BOOST_CHECK(!offer.fAccepted);
    BOOST_CHECK_EQUAL(offer.strReason, "bad-diffbits");
    BOOST_CHECK_EQUAL(offer.nDoS, 100);
    BOOST_CHECK_EQUAL(offer.nDeclined, 0U);
    BOOST_CHECK(Indexed(batch[0]));
    BOOST_CHECK(Indexed(batch[2]));
    BOOST_CHECK(!Indexed(heavy));
}

// The handlers send one chain. A batch that is not one chain is declined
// whole, so a header on the tip cannot carry a side header into the index. A
// batch whose first new header has no parent in the index is left to
// AcceptBlockHeader, which refuses it with bad-prevblk.
BOOST_FIXTURE_TEST_CASE(a_batch_that_is_not_one_chain_is_declined, SyncedChainSetup)
{
    const CBlockHeader side = HeaderOn(Below(5), 1);
    const CBlockHeader onTip = HeaderOn(Below(0), 2);
    // The header on the tip first: the work summed over the two is above
    // the tip's, and the second is not built on the first.
    for (const std::vector<CBlockHeader>& batch : {std::vector<CBlockHeader>{onTip, side}, std::vector<CBlockHeader>{side, onTip}}) {
        const Offer offer = OfferHeaders(batch);
        BOOST_CHECK(!offer.fAccepted);
        BOOST_CHECK_EQUAL(offer.nDoS, 0);
        BOOST_CHECK_EQUAL(offer.nDeclined, 2U);
        BOOST_CHECK(!Indexed(side));
        BOOST_CHECK(!Indexed(onTip));
    }

    const Offer orphan = OfferHeaders({HeaderOn(side, 3)});
    BOOST_CHECK(!orphan.fAccepted);
    BOOST_CHECK_EQUAL(orphan.strReason, "bad-prevblk");
    BOOST_CHECK_EQUAL(orphan.nDoS, 10);
    BOOST_CHECK_EQUAL(orphan.nDeclined, 0U);
}

// A declined batch connected, so it resets the count of announcements that
// did not: nine that do not connect, a declined header, nine more, and the
// peer has no score. The tenth in a row after that scores 20.
BOOST_FIXTURE_TEST_CASE(a_declined_batch_resets_the_unconnecting_count, SyncedChainSetup)
{
    CNode peer(nNextPeer++, NODE_NETWORK, 0, INVALID_SOCKET, PeerAddress(2), 0, 0, "", true);
    Connect(peer);
    const CBlockIndex* pindexFork = Below(5);
    const CBlockHeader unknown = HeaderOn(pindexFork, 1);

    uint32_t nSalt = 10;
    for (int i = 0; i < 9; i++)
        DeliverHeaders(*connman, peer, {HeaderOn(unknown, nSalt++)});
    DeliverHeaders(*connman, peer, {HeaderOn(pindexFork, nSalt++)});
    for (int i = 0; i < 9; i++)
        DeliverHeaders(*connman, peer, {HeaderOn(unknown, nSalt++)});
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 0);
    BOOST_CHECK_EQUAL(StatsOf(peer).nHeadersDeclined, 1U);

    DeliverHeaders(*connman, peer, {HeaderOn(unknown, nSalt++)});
    BOOST_CHECK_EQUAL(StatsOf(peer).nMisbehavior, 20);
    Disconnect(peer);
}

BOOST_AUTO_TEST_SUITE_END()
