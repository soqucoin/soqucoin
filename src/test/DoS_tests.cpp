// Copyright (c) 2011-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Unit tests for denial-of-service detection/prevention code

#include "chainparams.h"
#include "consensus/merkle.h"
#include "crypto/sha256.h"
#include "hash.h"
#include "keystore.h"
#include "miner.h"
#include "net.h"
#include "net_processing.h"
#include "netmessagemaker.h"
#include "pow.h"
#include "protocol.h"
#include "script/sign.h"
#include "serialize.h"
#include "streams.h"
#include "util.h"
#include "utiltime.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <limits>
#include <stdint.h>

#include <boost/assign/list_of.hpp> // for 'map_list_of()'
#include <boost/date_time/posix_time/posix_time_types.hpp>
#include <boost/foreach.hpp>
#include <boost/test/unit_test.hpp>

// Tests these internal-to-net_processing.cpp methods:
extern bool AddOrphanTx(const CTransactionRef& tx, NodeId peer);
extern void EraseOrphansFor(NodeId peer);
extern unsigned int LimitOrphanTxSize(unsigned int nMaxOrphans);
struct COrphanTx {
    CTransactionRef tx;
    NodeId fromPeer;
    int64_t nTimeExpire;
    std::set<NodeId> announcers;
};
extern std::map<uint256, COrphanTx> mapOrphanTransactions;

CService ip(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

static NodeId id = 0;

//! Puts nodes with no socket into a CConnman's node list and runs the accept
//! path on them. Node ids come from the shared counter above.
struct CConnmanTest {
    static CNode* AddInbound(CConnman& connman, const CAddress& addr, uint64_t nKeyedNetGroup)
    {
        CNode* pnode = new CNode(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr, nKeyedNetGroup, 0, "", true);
        GetNodeSignals().InitializeNode(pnode, connman);
        LOCK(connman.cs_vNodes);
        connman.vNodes.push_back(pnode);
        return pnode;
    }
    static CNode* Accept(CConnman& connman, const CAddress& addr)
    {
        connman.nLastNodeId = id;
        CNode* pnode = connman.CreateNodeFromAcceptedSocket(INVALID_SOCKET, false, addr);
        id = connman.nLastNodeId;
        return pnode;
    }
    //! Also sets the service flags the accept and eviction paths read, which
    //! a CConnman that was never started leaves uninitialized.
    static void SetMaxInbound(CConnman& connman, int nMaxInbound)
    {
        connman.nMaxConnections = nMaxInbound;
        connman.nMaxOutbound = 0;
        connman.nMaxFeeler = 0;
        connman.nLocalServices = NODE_NONE;
        connman.nRelevantServices = NODE_NONE;
    }
    static void ClearNodes(CConnman& connman)
    {
        std::vector<CNode*> nodes;
        {
            LOCK(connman.cs_vNodes);
            nodes.swap(connman.vNodes);
        }
        for (CNode* pnode : nodes)
            connman.DeleteNode(pnode);
    }
};

BOOST_FIXTURE_TEST_SUITE(DoS_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(DoS_banning)
{
    std::atomic<bool> interruptDummy(false);

    connman->ClearBanned();
    CAddress addr1(ip(0xa0b0c001), NODE_NONE);
    CNode dummyNode1(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr1, 0, 0, "", true);
    dummyNode1.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&dummyNode1, *connman);
    dummyNode1.nVersion = 1;
    dummyNode1.fSuccessfullyConnected = true;
    Misbehaving(dummyNode1.GetId(), 100); // Should get discouraged
    SendMessages(&dummyNode1, *connman, interruptDummy);
    BOOST_CHECK(connman->IsDiscouraged(addr1));
    BOOST_CHECK(!connman->IsDiscouraged(ip(0xa0b0c001|0x0000ff00))); // Different IP, not discouraged

    CAddress addr2(ip(0xa0b0c002), NODE_NONE);
    CNode dummyNode2(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr2, 1, 1, "", true);
    dummyNode2.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&dummyNode2, *connman);
    dummyNode2.nVersion = 1;
    dummyNode2.fSuccessfullyConnected = true;
    Misbehaving(dummyNode2.GetId(), 50);
    SendMessages(&dummyNode2, *connman, interruptDummy);
    BOOST_CHECK(!connman->IsDiscouraged(addr2)); // 2 not discouraged yet...
    BOOST_CHECK(connman->IsDiscouraged(addr1));  // ... but 1 still should be
    Misbehaving(dummyNode2.GetId(), 50);
    SendMessages(&dummyNode2, *connman, interruptDummy);
    BOOST_CHECK(connman->IsDiscouraged(addr2));
}

BOOST_AUTO_TEST_CASE(DoS_banscore)
{
    std::atomic<bool> interruptDummy(false);

    connman->ClearBanned();
    ForceSetArg("-banscore", "111"); // because 11 is my favorite number
    CAddress addr1(ip(0xa0b0c001), NODE_NONE);
    CNode dummyNode1(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr1, 3, 1, "", true);
    dummyNode1.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&dummyNode1, *connman);
    dummyNode1.nVersion = 1;
    dummyNode1.fSuccessfullyConnected = true;
    Misbehaving(dummyNode1.GetId(), 100);
    SendMessages(&dummyNode1, *connman, interruptDummy);
    BOOST_CHECK(!connman->IsDiscouraged(addr1));
    Misbehaving(dummyNode1.GetId(), 10);
    SendMessages(&dummyNode1, *connman, interruptDummy);
    BOOST_CHECK(!connman->IsDiscouraged(addr1));
    Misbehaving(dummyNode1.GetId(), 1);
    SendMessages(&dummyNode1, *connman, interruptDummy);
    BOOST_CHECK(connman->IsDiscouraged(addr1));
    ForceSetArg("-banscore", std::to_string(DEFAULT_BANSCORE_THRESHOLD));
}

BOOST_AUTO_TEST_CASE(DoS_bantime)
{
    std::atomic<bool> interruptDummy(false);

    connman->ClearBanned();
    int64_t nStartTime = GetTime();
    SetMockTime(nStartTime); // Overrides future calls to GetTime()

    CAddress addr(ip(0xa0b0c001), NODE_NONE);
    CNode dummyNode(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr, 4, 4, "", true);
    dummyNode.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&dummyNode, *connman);
    dummyNode.nVersion = 1;
    dummyNode.fSuccessfullyConnected = true;

    Misbehaving(dummyNode.GetId(), 100);
    SendMessages(&dummyNode, *connman, interruptDummy);
    BOOST_CHECK(connman->IsDiscouraged(addr));
    BOOST_CHECK(!connman->IsBanned(addr));

    // Discouragement does not expire with -bantime.
    SetMockTime(nStartTime+60*60*24+1);
    BOOST_CHECK(connman->IsDiscouraged(addr));
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(misbehaviour_from_many_addresses_discourages_each_and_leaves_the_ban_map_empty)
{
    std::atomic<bool> interruptDummy(false);
    connman->ClearBanned();

    const uint32_t nAddresses = 100000;
    uint32_t nNotDiscouraged = 0;
    for (uint32_t i = 0; i < nAddresses; i++) {
        CAddress addr(ip(htonl(0x0b000000 | i)), NODE_NONE); // 11.0.0.0/8, one address each
        CNode node(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr, i, i, "", true);
        node.SetSendVersion(PROTOCOL_VERSION);
        GetNodeSignals().InitializeNode(&node, *connman);
        node.nVersion = 1;
        node.fSuccessfullyConnected = true;
        Misbehaving(node.GetId(), 100);
        SendMessages(&node, *connman, interruptDummy);
        BOOST_REQUIRE(node.fDisconnect);
        if (!connman->IsDiscouraged(addr)) nNotDiscouraged++;
        bool fUpdateConnectionTime = false;
        GetNodeSignals().FinalizeNode(node.GetId(), fUpdateConnectionTime);
    }
    BOOST_CHECK_EQUAL(nNotDiscouraged, 0U);

    banmap_t banmap;
    connman->GetBanned(banmap);
    BOOST_CHECK_EQUAL(banmap.size(), 0U);

    // The filter holds at least the 50,000 most recent discouragements, here
    // one for each address.
    for (uint32_t i = nAddresses - 50000; i < nAddresses; i++) {
        if (!connman->IsDiscouraged(ip(htonl(0x0b000000 | i)))) nNotDiscouraged++;
    }
    BOOST_CHECK_EQUAL(nNotDiscouraged, 0U);
}

BOOST_AUTO_TEST_CASE(misbehaviour_from_a_whitelisted_addnode_or_local_peer_discourages_nothing)
{
    std::atomic<bool> interruptDummy(false);

    CAddress addrWhite(ip(htonl(0x0c000001)), NODE_NONE);
    CAddress addrAdded(ip(htonl(0x0c000002)), NODE_NONE);
    CAddress addrLocal(ip(htonl(0x7f000001)), NODE_NONE); // 127.0.0.1
    CNode white(id++, NODE_NETWORK, 0, INVALID_SOCKET, addrWhite, 6, 6, "", true);
    CNode added(id++, NODE_NETWORK, 0, INVALID_SOCKET, addrAdded, 7, 7, "", false);
    CNode local(id++, NODE_NETWORK, 0, INVALID_SOCKET, addrLocal, 8, 8, "", true);
    white.fWhitelisted = true;
    added.fAddnode = true;
    for (CNode* pnode : {&white, &added, &local}) {
        pnode->SetSendVersion(PROTOCOL_VERSION);
        GetNodeSignals().InitializeNode(pnode, *connman);
        pnode->nVersion = 1;
        pnode->fSuccessfullyConnected = true;
        Misbehaving(pnode->GetId(), 100);
        SendMessages(pnode, *connman, interruptDummy);
        BOOST_CHECK(!connman->IsDiscouraged(pnode->addr));
        BOOST_CHECK(!connman->IsBanned(pnode->addr));
    }
    BOOST_CHECK(!white.fDisconnect);
    BOOST_CHECK(!added.fDisconnect);
    BOOST_CHECK(local.fDisconnect);

    bool fUpdateConnectionTime = false;
    for (CNode* pnode : {&white, &added, &local})
        GetNodeSignals().FinalizeNode(pnode->GetId(), fUpdateConnectionTime);
}

BOOST_AUTO_TEST_CASE(a_manual_ban_stays_in_the_ban_map)
{
    connman->ClearBanned();
    CNetAddr addr = ip(htonl(0x0d000001));
    connman->Ban(addr, BanReasonManuallyAdded);
    BOOST_CHECK(connman->IsBanned(addr));
    BOOST_CHECK(!connman->IsDiscouraged(addr));
    banmap_t banmap;
    connman->GetBanned(banmap);
    BOOST_REQUIRE_EQUAL(banmap.size(), 1U);
    BOOST_CHECK(banmap.begin()->first.Match(addr));
    BOOST_CHECK_EQUAL(banmap.begin()->second.banReason, BanReasonManuallyAdded);
    connman->ClearBanned();
    BOOST_CHECK(!connman->IsBanned(addr));
}

BOOST_AUTO_TEST_CASE(a_manual_ban_lasts_bantime_by_default)
{
    connman->ClearBanned();
    ForceSetArg("-bantime", "600");
    int64_t nStartTime = GetTime();
    SetMockTime(nStartTime);
    CNetAddr addr = ip(htonl(0x0d000002));
    connman->Ban(addr, BanReasonManuallyAdded);
    banmap_t banmap;
    connman->GetBanned(banmap);
    BOOST_REQUIRE_EQUAL(banmap.size(), 1U);
    BOOST_CHECK_EQUAL(banmap.begin()->second.nBanUntil, nStartTime + 600);
    SetMockTime(nStartTime + 599);
    BOOST_CHECK(connman->IsBanned(addr));
    SetMockTime(nStartTime + 600);
    BOOST_CHECK(!connman->IsBanned(addr));
    SetMockTime(0);
    ForceSetArg("-bantime", std::to_string(DEFAULT_MISBEHAVING_BANTIME));
    connman->ClearBanned();
}

BOOST_AUTO_TEST_CASE(an_inbound_connection_from_a_discouraged_address_is_refused_only_with_one_slot_left)
{
    connman->ClearBanned();
    CNetAddr plain = ip(htonl(0x0e000001));
    CNetAddr discouraged = ip(htonl(0x0e000002));
    CNetAddr banned = ip(htonl(0x0e000003));
    connman->Discourage(discouraged);
    connman->Ban(banned, BanReasonManuallyAdded);
    const int nMaxInbound = 10;
    bool fDiscouraged = false;

    // Two or more slots free: accepted and marked to be evicted first.
    BOOST_CHECK(!connman->RefuseInbound(discouraged, false, nMaxInbound - 2, nMaxInbound, fDiscouraged));
    BOOST_CHECK(fDiscouraged);
    // One slot free, or none: refused.
    BOOST_CHECK(connman->RefuseInbound(discouraged, false, nMaxInbound - 1, nMaxInbound, fDiscouraged));
    BOOST_CHECK(connman->RefuseInbound(discouraged, false, nMaxInbound, nMaxInbound, fDiscouraged));
    // A whitelisted address is never refused.
    BOOST_CHECK(!connman->RefuseInbound(discouraged, true, nMaxInbound, nMaxInbound, fDiscouraged));

    // An address not discouraged passes with the slots full; eviction decides.
    BOOST_CHECK(!connman->RefuseInbound(plain, false, nMaxInbound, nMaxInbound, fDiscouraged));
    BOOST_CHECK(!fDiscouraged);

    // A banned address is refused with every slot free.
    BOOST_CHECK(connman->RefuseInbound(banned, false, 0, nMaxInbound, fDiscouraged));
    BOOST_CHECK(!connman->RefuseInbound(banned, true, 0, nMaxInbound, fDiscouraged));
    connman->ClearBanned();
}

static std::vector<NodeEvictionCandidate> EvictionCandidates(NodeId preferred)
{
    std::vector<NodeEvictionCandidate> candidates;
    // Thirty peers in distinct net groups, each older and with a lower ping
    // than the four below. The protections cover twenty-seven of them: 26 to
    // 29 by net group, 0 to 7 by ping, 8 to 15 by connection time in the
    // transaction and block steps (none has relayed either), and 16 to 22 as
    // the older half of the rest. Peers 23, 24 and 25 stay unprotected, each
    // alone in its net group.
    for (int i = 0; i < 30; i++)
        candidates.push_back({i, i, i + 1, 0, 0, true, true, false, CAddress(), static_cast<uint64_t>(10 + i), i == preferred});
    // Three young peers sharing one net group: the largest group left, and the
    // one evicted when no unprotected peer is preferred.
    for (int i = 30; i < 33; i++)
        candidates.push_back({i, 50, 900, 0, 0, true, true, false, CAddress(), 1, i == preferred});
    // The youngest peer, alone in its net group, with the worst ping.
    candidates.push_back({33, 100, 1000, 0, 0, true, true, false, CAddress(), 0, preferred == 33});
    return candidates;
}

BOOST_AUTO_TEST_CASE(eviction_prefers_a_discouraged_peer)
{
    NodeId evicted = -1;
    BOOST_REQUIRE(SelectNodeToEvict(EvictionCandidates(-1), evicted));
    BOOST_CHECK(evicted >= 30 && evicted < 33);

    BOOST_REQUIRE(SelectNodeToEvict(EvictionCandidates(33), evicted));
    BOOST_CHECK_EQUAL(evicted, 33);
}

BOOST_AUTO_TEST_CASE(eviction_keeps_a_discouraged_peer_that_a_protection_covers)
{
    // Each of the thirty peers preferred in turn. The three that no protection
    // covers are evicted. Each of the other twenty-seven keeps its slot, and
    // the choice is the one made with no peer preferred.
    for (NodeId preferred = 0; preferred < 30; preferred++) {
        NodeId evicted = -1;
        BOOST_REQUIRE(SelectNodeToEvict(EvictionCandidates(preferred), evicted));
        if (preferred >= 23 && preferred <= 25)
            BOOST_CHECK_EQUAL(evicted, preferred);
        else
            BOOST_CHECK_MESSAGE(evicted >= 30 && evicted < 33, "preferred " << preferred << ", evicted " << evicted);
    }
}

BOOST_AUTO_TEST_CASE(discouraging_an_address_disconnects_every_peer_at_it)
{
    std::atomic<bool> interruptDummy(false);
    connman->ClearBanned();
    CAddress addr(ip(htonl(0x0f000001)), NODE_NONE);
    CAddress addrOther(ip(htonl(0x0f000002)), NODE_NONE);
    CNode* misbehaving = CConnmanTest::AddInbound(*connman, addr, 1);
    CNode* second = CConnmanTest::AddInbound(*connman, addr, 1);
    CNode* other = CConnmanTest::AddInbound(*connman, addrOther, 1);
    misbehaving->SetSendVersion(PROTOCOL_VERSION);
    misbehaving->nVersion = 1;
    misbehaving->fSuccessfullyConnected = true;

    Misbehaving(misbehaving->GetId(), 100);
    SendMessages(misbehaving, *connman, interruptDummy);
    BOOST_CHECK(connman->IsDiscouraged(addr));
    BOOST_CHECK(misbehaving->fDisconnect);
    BOOST_CHECK(second->fDisconnect);
    BOOST_CHECK(!other->fDisconnect);
    CConnmanTest::ClearNodes(*connman);
}

BOOST_AUTO_TEST_CASE(an_accepted_inbound_from_a_discouraged_address_is_marked_to_be_evicted_first)
{
    connman->ClearBanned();
    CConnmanTest::SetMaxInbound(*connman, 4);
    CAddress discouraged(ip(htonl(0x10000001)), NODE_NONE);
    CAddress plain(ip(htonl(0x10000002)), NODE_NONE);
    connman->Discourage(discouraged);
    CConnmanTest::AddInbound(*connman, CAddress(ip(htonl(0x10000003)), NODE_NONE), 1);
    CConnmanTest::AddInbound(*connman, CAddress(ip(htonl(0x10000004)), NODE_NONE), 2);

    // Two of four slots free: accepted and marked.
    CNode* pnode = CConnmanTest::Accept(*connman, discouraged);
    BOOST_REQUIRE(pnode);
    BOOST_CHECK(pnode->fPreferEvict);
    // One slot free: the same address is refused, counted against the three
    // inbound peers now in the list.
    BOOST_CHECK(!CConnmanTest::Accept(*connman, discouraged));
    // Another address takes the last slot, unmarked.
    pnode = CConnmanTest::Accept(*connman, plain);
    BOOST_REQUIRE(pnode);
    BOOST_CHECK(!pnode->fPreferEvict);
    CConnmanTest::ClearNodes(*connman);
    connman->ClearBanned();
}

BOOST_AUTO_TEST_CASE(an_inbound_connection_with_the_slots_full_evicts_the_discouraged_peer)
{
    connman->ClearBanned();
    const int nMaxInbound = 28;
    CConnmanTest::SetMaxInbound(*connman, nMaxInbound);
    CAddress discouraged(ip(htonl(0x11000001)), NODE_NONE);
    CAddress plain(ip(htonl(0x11000002)), NODE_NONE);
    connman->Discourage(discouraged);

    // Twenty-four older peers. Twenty win a protection: four by net group,
    // eight by ping, four by a transaction and four by a block. Four win none.
    std::vector<CNode*> older;
    for (int i = 0; i < 24; i++) {
        CNode* pnode = CConnmanTest::AddInbound(*connman, CAddress(ip(htonl(0x11000100 + i)), NODE_NONE),
                                                i < 4 ? std::numeric_limits<uint64_t>::max() - i : 100 + i);
        pnode->nMinPingUsecTime = (i >= 4 && i < 12) ? i : 1000;
        if (i >= 12 && i < 16) pnode->nLastTXTime = i;
        if (i >= 16 && i < 20) pnode->nLastBlockTime = i;
        older.push_back(pnode);
    }
    // The four younger peers connect at least one second later, so the older
    // half of the eight unprotected peers is the four above.
    int64_t nOlderTime = GetSystemTimeInSeconds();
    while (GetSystemTimeInSeconds() <= nOlderTime)
        MilliSleep(50);
    // The discouraged peer comes through the accept path with four slots free,
    // alone in its net group with no ping. Three peers share one net group:
    // the largest group, evicted when no peer is preferred.
    CNode* preferred = CConnmanTest::Accept(*connman, discouraged);
    BOOST_REQUIRE(preferred);
    BOOST_REQUIRE(preferred->nKeyedNetGroup < std::numeric_limits<uint64_t>::max() - 3);
    BOOST_REQUIRE(preferred->nKeyedNetGroup != 1);
    std::vector<CNode*> group;
    for (int i = 0; i < 3; i++) {
        CNode* pnode = CConnmanTest::AddInbound(*connman, CAddress(ip(htonl(0x11000200 + i)), NODE_NONE), 1);
        pnode->nMinPingUsecTime = 1000;
        group.push_back(pnode);
    }

    // The slots are full: a connection from another address evicts the
    // discouraged peer and takes its place.
    CNode* pnode = CConnmanTest::Accept(*connman, plain);
    BOOST_REQUIRE(pnode);
    BOOST_CHECK(preferred->fDisconnect);
    for (CNode* p : older) BOOST_CHECK(!p->fDisconnect);
    for (CNode* p : group) BOOST_CHECK(!p->fDisconnect);
    CConnmanTest::ClearNodes(*connman);
    connman->ClearBanned();
}

BOOST_AUTO_TEST_CASE(unscored_script_refusals_are_the_three_that_ran_the_scripts)
{
    CValidationState valid;
    BOOST_CHECK(!IsUnscoredScriptRefusal(valid));

    CValidationState height;
    height.DoS(0, false, REJECT_INVALID, "mandatory-script-verify-flag-failed (Witness program hash mismatch)");
    BOOST_CHECK(IsUnscoredScriptRefusal(height));

    CValidationState relayFlag;
    relayFlag.Invalid(false, REJECT_NONSTANDARD, "non-mandatory-script-verify-flag (OP_IF/NOTIF argument must be minimal)");
    BOOST_CHECK(IsUnscoredScriptRefusal(relayFlag));

    CValidationState lockTime;
    lockTime.DoS(0, false, REJECT_NONSTANDARD, "v6-locktime-unchecked", false, "the script checked no lock time above zero");
    BOOST_CHECK(IsUnscoredScriptRefusal(lockTime));

    CValidationState otherRule;
    otherRule.DoS(0, false, REJECT_NONSTANDARD, "v6-locktime-parent");
    BOOST_CHECK(!IsUnscoredScriptRefusal(otherRule));

    CValidationState scored;
    scored.DoS(100, false, REJECT_INVALID, "mandatory-script-verify-flag-failed (Witness program hash mismatch)");
    BOOST_CHECK(!IsUnscoredScriptRefusal(scored));

    CValidationState fee;
    fee.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met");
    BOOST_CHECK(!IsUnscoredScriptRefusal(fee));

    CValidationState conflict;
    conflict.Invalid(false, REJECT_CONFLICT, "txn-mempool-conflict");
    BOOST_CHECK(!IsUnscoredScriptRefusal(conflict));
}

BOOST_AUTO_TEST_CASE(a_peer_past_the_unscored_script_refusal_budget_keeps_its_link_and_is_not_banned)
{
    std::atomic<bool> interruptDummy(false);
    connman->ClearBanned();

    CAddress addr(ip(0xa0b0c003), NODE_NONE);
    CNode node(id++, NODE_NETWORK, 0, INVALID_SOCKET, addr, 5, 5, "", true);
    node.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&node, *connman);
    node.nVersion = 1;
    node.fSuccessfullyConnected = true;

    LOCK(cs_main);
    for (int i = 0; i < MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        CountUnscoredScriptRefusal(&node);
    BOOST_CHECK(!node.fDisconnect);

    CountUnscoredScriptRefusal(&node);
    BOOST_CHECK(!node.fDisconnect);
    SendMessages(&node, *connman, interruptDummy);
    BOOST_CHECK(!connman->IsBanned(addr));
    BOOST_CHECK(!connman->IsDiscouraged(addr));
    CNodeStateStats stats;
    BOOST_CHECK(GetNodeStateStats(node.GetId(), stats));
    BOOST_CHECK_EQUAL(stats.nMisbehavior, 0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(node.GetId(), fUpdateConnectionTime);
}

static size_t OrphansFrom(NodeId peer)
{
    size_t n = 0;
    for (const auto& entry : mapOrphanTransactions)
        n += entry.second.fromPeer == peer;
    return n;
}

// A sender that is leaving (fDisconnect set, or out of the connection
// manager's list and not yet finalized) is not found by ForNode. Its orphans
// must not run their scripts uncounted until FinalizeNode: the first one
// refused by its scripts with no score erases the rest.
BOOST_AUTO_TEST_CASE(a_leaving_senders_orphans_stop_at_its_first_unscored_script_refusal)
{
    std::atomic<bool> interruptDummy(false);

    CAddress senderAddr(ip(0xa0b0c006), NODE_NONE);
    CNode sender(id++, NODE_NETWORK, 0, INVALID_SOCKET, senderAddr, 8, 8, "", true);
    sender.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&sender, *connman);
    sender.nVersion = 1;
    sender.fSuccessfullyConnected = true;
    sender.fDisconnect = true;

    CAddress resolverAddr(ip(0xa0b0c007), NODE_NONE);
    CNode resolver(id++, NODE_NETWORK, 0, INVALID_SOCKET, resolverAddr, 9, 9, "", true);
    resolver.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&resolver, *connman);
    resolver.nVersion = 1;
    resolver.fSuccessfullyConnected = true;

    // A witness version 6 spend of OP_IF OP_1 OP_ENDIF with 0x02 as the
    // argument of OP_IF: the mandatory flags pass it, the minimal-if rule of
    // relay refuses it, so each orphan is a non-mandatory-script-verify-flag
    // refusal, as in qa/rpc-tests/unscored-refusal-budget.py.
    typedef std::vector<unsigned char> valtype;
    const CScript script = CScript() << OP_IF << OP_1 << OP_ENDIF;
    uint256 scriptHash;
    CSHA256().Write(script.data(), script.size()).Finalize(scriptHash.begin());
    const CScript v6 = CScript() << OP_6 << valtype(scriptHash.begin(), scriptHash.end());
    valtype trailer(1313, 0x11);
    trailer[0] = 0x00;
    const int nOrphans = 20;
    std::vector<CTransactionRef> orphans;
    {
        LOCK(cs_main);
        for (int i = 0; i <= nOrphans; i++) {
            uint256 txid;
            txid.begin()[0] = 0xd0;
            txid.begin()[1] = i;
            CCoinsModifier c = pcoinsTip->ModifyCoins(txid);
            c->Clear();
            c->fCoinBase = false;
            c->nHeight = 0;
            c->nVersion = 2;
            c->vout.resize(1);
            c->vout[0].nValue = 10 * COIN;
            c->vout[0].scriptPubKey = v6;

            CMutableTransaction tx;
            tx.nVersion = 2;
            tx.vin.resize(1);
            tx.vin[0].prevout = COutPoint(txid, 0);
            tx.vin[0].scriptWitness.stack.push_back(valtype(1, 0x02));
            tx.vin[0].scriptWitness.stack.push_back(valtype(script.begin(), script.end()));
            tx.vin[0].scriptWitness.stack.push_back(trailer);
            tx.vout.resize(1);
            tx.vout[0].nValue = 9 * COIN;
            tx.vout[0].scriptPubKey = CScript() << OP_1 << valtype(32, 0x11);
            orphans.push_back(MakeTransactionRef(tx));
        }

        // The last one shows the kind of refusal; it is not an orphan.
        CValidationState state;
        bool fMissingInputs = false;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, orphans.back(), true, &fMissingInputs));
        BOOST_CHECK(!fMissingInputs);
        BOOST_CHECK_MESSAGE(IsUnscoredScriptRefusal(state), state.GetRejectReason());
        orphans.pop_back();

        for (const CTransactionRef& tx : orphans) {
            BOOST_CHECK(AddOrphanTx(tx, sender.GetId()));
            resolver.orphan_work_set.insert(tx->GetHash());
        }
    }
    BOOST_CHECK_EQUAL(OrphansFrom(sender.GetId()), (size_t)nOrphans);

    // One pass of the resolver runs one orphan; it is refused and the rest go.
    ProcessMessages(&resolver, *connman, interruptDummy);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(OrphansFrom(sender.GetId()), (size_t)0);
    }
    for (int i = 0; i < nOrphans && !resolver.orphan_work_set.empty(); i++)
        ProcessMessages(&resolver, *connman, interruptDummy);
    BOOST_CHECK(resolver.orphan_work_set.empty());
    BOOST_CHECK(!resolver.fDisconnect);
    BOOST_CHECK_EQUAL(mempool.size(), (size_t)0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(sender.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(resolver.GetId(), fUpdateConnectionTime);
}

// An orphan keeps the peers that announced its txid while it was held, to ask
// them again if it leaves the pool unaccepted. A peer that leaves is taken out
// of every orphan's set at FinalizeNode, so the sets hold connected peers only.
BOOST_AUTO_TEST_CASE(a_leaving_announcer_is_taken_out_of_every_orphan)
{
    CAddress senderAddr(ip(0xa0b0c008), NODE_NONE);
    CNode sender(id++, NODE_NETWORK, 0, INVALID_SOCKET, senderAddr, 10, 10, "", true);
    GetNodeSignals().InitializeNode(&sender, *connman);
    CAddress announcerAddr(ip(0xa0b0c009), NODE_NONE);
    CNode announcer(id++, NODE_NETWORK, 0, INVALID_SOCKET, announcerAddr, 11, 11, "", true);
    GetNodeSignals().InitializeNode(&announcer, *connman);

    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(GetRandHash(), 0);
    tx.vout.resize(1);
    tx.vout[0].nValue = COIN;
    tx.vout[0].scriptPubKey = CScript() << OP_1;
    const CTransactionRef ptx = MakeTransactionRef(tx);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(AddOrphanTx(ptx, sender.GetId()));
        mapOrphanTransactions.at(ptx->GetHash()).announcers.insert(announcer.GetId());
    }

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(announcer.GetId(), fUpdateConnectionTime);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(mapOrphanTransactions.count(ptx->GetHash()), (size_t)1);
        BOOST_CHECK(mapOrphanTransactions.at(ptx->GetHash()).announcers.empty());
    }
    GetNodeSignals().FinalizeNode(sender.GetId(), fUpdateConnectionTime);
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(mapOrphanTransactions.count(ptx->GetHash()), (size_t)0);
}

// An announcer's request is due at its next SendMessages after the orphan
// leaves. If another copy with the same txid is held by then, the announcer
// is recorded on that orphan: a request tracked while the txid is held would
// be forgotten when it came due.
BOOST_AUTO_TEST_CASE(an_announcer_due_while_another_copy_is_held_is_recorded_on_it)
{
    std::atomic<bool> interruptDummy(false);
    CAddress firstAddr(ip(0xa0b0c00a), NODE_NONE);
    CNode first(id++, NODE_NETWORK, 0, INVALID_SOCKET, firstAddr, 12, 12, "", true);
    GetNodeSignals().InitializeNode(&first, *connman);
    CAddress secondAddr(ip(0xa0b0c00b), NODE_NONE);
    CNode second(id++, NODE_NETWORK, 0, INVALID_SOCKET, secondAddr, 13, 13, "", true);
    GetNodeSignals().InitializeNode(&second, *connman);
    CAddress announcerAddr(ip(0xa0b0c00c), NODE_NONE);
    CNode announcer(id++, NODE_NETWORK, 0, INVALID_SOCKET, announcerAddr, 14, 14, "", true);
    announcer.SetSendVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&announcer, *connman);
    announcer.nVersion = 1;
    announcer.fSuccessfullyConnected = true;

    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(GetRandHash(), 0);
    tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(1, 0x01));
    tx.vout.resize(1);
    tx.vout[0].nValue = COIN;
    tx.vout[0].scriptPubKey = CScript() << OP_1;
    const CTransactionRef copy = MakeTransactionRef(tx);
    tx.vin[0].scriptWitness.stack[0][0] = 0x02;
    const CTransactionRef other = MakeTransactionRef(tx);
    BOOST_REQUIRE(copy->GetHash() == other->GetHash());
    {
        LOCK(cs_main);
        BOOST_REQUIRE(AddOrphanTx(copy, first.GetId()));
        mapOrphanTransactions.at(copy->GetHash()).announcers.insert(announcer.GetId());
    }
    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(first.GetId(), fUpdateConnectionTime);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(mapOrphanTransactions.count(copy->GetHash()), (size_t)0);
        BOOST_REQUIRE(AddOrphanTx(other, second.GetId()));
    }
    SendMessages(&announcer, *connman, interruptDummy);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(mapOrphanTransactions.at(other->GetHash()).announcers.count(announcer.GetId()), (size_t)1);
    }
    GetNodeSignals().FinalizeNode(second.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(announcer.GetId(), fUpdateConnectionTime);
}

// Puts a message in the node's queue as the socket thread does, and processes
// it.
static void DeliverMessage(CConnman& connman, CNode& node, const CSerializedNetMsg& msg)
{
    uint256 hash = Hash(msg.data.data(), msg.data.data() + msg.data.size());
    CMessageHeader hdr(Params().MessageStart(), msg.command.c_str(), msg.data.size());
    memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
    std::vector<unsigned char> header;
    CVectorWriter{SER_NETWORK, INIT_PROTO_VERSION, header, 0, hdr};
    {
        LOCK(node.cs_vProcessMsg);
        node.vProcessMsg.emplace_back(Params().MessageStart(), SER_NETWORK, INIT_PROTO_VERSION);
        CNetMessage& received = node.vProcessMsg.back();
        BOOST_REQUIRE_EQUAL(received.readHeader((const char*)header.data(), header.size()), (int)header.size());
        BOOST_REQUIRE_EQUAL(received.readData((const char*)msg.data.data(), msg.data.size()), (int)msg.data.size());
        BOOST_REQUIRE(received.complete());
        node.nProcessQueueSize += msg.data.size() + CMessageHeader::HEADER_SIZE;
    }
    // The fixture's connection manager is not started, so its send buffer
    // limit is 0 and any reject pauses the peer: the socket thread would have
    // sent it.
    node.fPauseSend = false;
    std::atomic<bool> interruptDummy(false);
    ProcessMessages(&node, connman, interruptDummy);
}

static void DeliverTx(CConnman& connman, CNode& node, const CTransactionRef& tx)
{
    DeliverMessage(connman, node, CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::TX, *tx));
}

static uint64_t SentBytes(CNode& node, const std::string& command)
{
    CNodeStats stats;
    node.copyStats(stats);
    return stats.mapSendBytesPerMsgCmd[command];
}

static uint64_t RejectBytes(CNode& node)
{
    return SentBytes(node, NetMsgType::REJECT);
}

// A coin of a witness version 6 output of OP_IF OP_1 OP_ENDIF, and its spend:
// with 0x02 as the argument of OP_IF the minimal-if rule of relay refuses it
// (non-mandatory-script-verify-flag), with 0x01 it is valid. The trailer is
// covered by no signature: a changed byte gives a new wtxid and the same txid.
static uint256 SeedMinimalIfCoin(unsigned char tag)
{
    typedef std::vector<unsigned char> valtype;
    const CScript script = CScript() << OP_IF << OP_1 << OP_ENDIF;
    uint256 scriptHash;
    CSHA256().Write(script.data(), script.size()).Finalize(scriptHash.begin());
    uint256 txid;
    txid.begin()[0] = tag;
    LOCK(cs_main);
    CCoinsModifier c = pcoinsTip->ModifyCoins(txid);
    c->Clear();
    c->fCoinBase = false;
    c->nHeight = 0;
    c->nVersion = 2;
    c->vout.resize(1);
    c->vout[0].nValue = 10 * COIN;
    c->vout[0].scriptPubKey = CScript() << OP_6 << valtype(scriptHash.begin(), scriptHash.end());
    return txid;
}

static CTransactionRef MinimalIfSpend(const COutPoint& prevout, unsigned char argument, uint32_t trailerTag)
{
    typedef std::vector<unsigned char> valtype;
    const CScript script = CScript() << OP_IF << OP_1 << OP_ENDIF;
    valtype trailer(1313, 0x11);
    trailer[0] = 0x00;
    WriteLE32(&trailer[1], trailerTag);
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.resize(1);
    tx.vin[0].prevout = prevout;
    tx.vin[0].scriptWitness.stack.push_back(valtype(1, argument));
    tx.vin[0].scriptWitness.stack.push_back(valtype(script.begin(), script.end()));
    tx.vin[0].scriptWitness.stack.push_back(trailer);
    tx.vout.resize(1);
    tx.vout[0].nValue = 9 * COIN;
    tx.vout[0].scriptPubKey = CScript() << OP_1 << valtype(32, 0x11);
    return MakeTransactionRef(tx);
}

static void ConnectDummy(CConnman& connman, CNode& node)
{
    node.SetSendVersion(PROTOCOL_VERSION);
    node.SetRecvVersion(PROTOCOL_VERSION);
    GetNodeSignals().InitializeNode(&node, connman);
    node.nVersion = 1;
    node.fSuccessfullyConnected = true;
}

// Bytes the scripts refused with no score are recorded by their wtxid until
// the tip changes. The same bytes from any peer but a whitelisted one are
// dropped before the scripts: no reject and no count. Another witness for the
// same txid is run and counted; a valid one is accepted.
BOOST_AUTO_TEST_CASE(a_copy_of_bytes_the_scripts_refused_is_dropped_before_the_scripts_and_not_counted)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    CNode first(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c008), NODE_NONE), 10, 10, "", true);
    CNode second(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c009), NODE_NONE), 11, 11, "", true);
    CNode whitelisted(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00a), NODE_NONE), 12, 12, "", true);
    ConnectDummy(*connman, first);
    ConnectDummy(*connman, second);
    ConnectDummy(*connman, whitelisted);
    whitelisted.fWhitelisted = true;

    const COutPoint coin(SeedMinimalIfCoin(0xe0), 0);
    const CTransactionRef refused = MinimalIfSpend(coin, 0x02, 0x11);
    const CTransactionRef valid = MinimalIfSpend(coin, 0x01, 0x11);
    BOOST_CHECK(refused->GetHash() == valid->GetHash());
    BOOST_CHECK(refused->GetWitnessHash() != valid->GetWitnessHash());

    DeliverTx(*connman, first, refused);
    BOOST_CHECK(RejectBytes(first) > 0);

    // More copies than the budget, none run, none counted.
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        DeliverTx(*connman, second, refused);
    BOOST_CHECK_EQUAL(RejectBytes(second), 0U);
    BOOST_CHECK(!second.fDisconnect);

    // A whitelisted peer's copy runs, as it did before the record.
    DeliverTx(*connman, whitelisted, refused);
    BOOST_CHECK(RejectBytes(whitelisted) > 0);

    // Other witnesses for the same txid run and count: past the budget the
    // peer keeps its link and the next one runs no script.
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++) {
        const uint64_t before = RejectBytes(second);
        DeliverTx(*connman, second, MinimalIfSpend(coin, 0x02, 0x12 + i));
        BOOST_CHECK(RejectBytes(second) > before);
    }
    BOOST_CHECK(!second.fDisconnect);
    const uint64_t paused = RejectBytes(second);
    DeliverTx(*connman, second, MinimalIfSpend(coin, 0x02, 0x12 + MAX_UNSCORED_SCRIPT_REFUSALS + 1));
    BOOST_CHECK_EQUAL(RejectBytes(second), paused);

    // A valid witness for the refused txid is accepted.
    DeliverTx(*connman, first, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(mempool.exists(valid->GetHash()));
    }

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(first.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(second.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(whitelisted.GetId(), fUpdateConnectionTime);
}

// An orphan whose bytes the scripts refused at this tip is erased at
// resolution before the scripts, and its sender is not counted. The sender
// here is not in the connection manager's list, so a refusal at resolution
// would erase all its orphans (as for a leaving peer); only the recorded one
// goes.
BOOST_AUTO_TEST_CASE(a_recorded_orphan_is_erased_before_its_scripts_run)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    CNode first(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00b), NODE_NONE), 13, 13, "", true);
    CNode sender(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00c), NODE_NONE), 14, 14, "", true);
    CNode resolver(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00d), NODE_NONE), 15, 15, "", true);
    ConnectDummy(*connman, first);
    ConnectDummy(*connman, sender);
    ConnectDummy(*connman, resolver);

    const CTransactionRef refused = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xe1), 0), 0x02, 0x11);
    DeliverTx(*connman, first, refused);
    BOOST_CHECK(RejectBytes(first) > 0);

    uint256 missing;
    missing.begin()[0] = 0xe2;
    const CTransactionRef waiting = MinimalIfSpend(COutPoint(missing, 0), 0x01, 0x11);
    {
        LOCK(cs_main);
        BOOST_CHECK(AddOrphanTx(waiting, sender.GetId()));
        BOOST_CHECK(AddOrphanTx(refused, sender.GetId()));
        resolver.orphan_work_set.insert(refused->GetHash());
    }
    std::atomic<bool> interruptDummy(false);
    ProcessMessages(&resolver, *connman, interruptDummy);
    {
        LOCK(cs_main);
        BOOST_CHECK(resolver.orphan_work_set.empty());
        BOOST_CHECK_EQUAL(OrphansFrom(sender.GetId()), 1U);
        BOOST_CHECK(mapOrphanTransactions.count(waiting->GetHash()));
    }

    // An orphan the scripts refuse at resolution is recorded: the same bytes
    // from another peer are not run.
    const CTransactionRef refusedOrphan = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xe3), 0), 0x02, 0x11);
    {
        LOCK(cs_main);
        BOOST_CHECK(AddOrphanTx(refusedOrphan, sender.GetId()));
        resolver.orphan_work_set.insert(refusedOrphan->GetHash());
    }
    ProcessMessages(&resolver, *connman, interruptDummy);
    {
        LOCK(cs_main);
        BOOST_CHECK(!mapOrphanTransactions.count(refusedOrphan->GetHash()));
    }
    const uint64_t before = RejectBytes(first);
    DeliverTx(*connman, first, refusedOrphan);
    BOOST_CHECK_EQUAL(RejectBytes(first), before);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(first.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(sender.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(resolver.GetId(), fUpdateConnectionTime);
}

// Only the two refusals the budget counts are recorded. A spend the scripts
// refuse with a score, and an overspend with a valid witness, refused with no
// score before its scripts run, are run again when a second peer delivers the
// same bytes, and refused again. A scored refusal bans its sender, so each
// kind has its own two peers.
BOOST_AUTO_TEST_CASE(only_the_two_refusals_the_budget_counts_are_recorded)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    const COutPoint coin(SeedMinimalIfCoin(0xe8), 0);
    CMutableTransaction overspend(*MinimalIfSpend(coin, 0x01, 0x11));
    overspend.vout[0].nValue = 11 * COIN;
    const std::vector<CTransactionRef> refused{MinimalIfSpend(coin, 0x00, 0x11), MakeTransactionRef(overspend)};
    for (size_t i = 0; i < refused.size(); i++) {
        const CTransactionRef& tx = refused[i];
        {
            LOCK(cs_main);
            CValidationState state;
            bool fMissingInputs = false;
            BOOST_CHECK(!AcceptToMemoryPool(mempool, state, tx, true, &fMissingInputs));
            BOOST_CHECK(!fMissingInputs);
            BOOST_CHECK_MESSAGE(state.IsInvalid() && !IsUnscoredScriptRefusal(state), state.GetRejectReason());
        }
        CNode first(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c011 + 2 * i), NODE_NONE), 19, 19, "", true);
        CNode second(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c012 + 2 * i), NODE_NONE), 20, 20, "", true);
        ConnectDummy(*connman, first);
        ConnectDummy(*connman, second);
        DeliverTx(*connman, first, tx);
        BOOST_CHECK_MESSAGE(RejectBytes(first) > 0, "refusal " << i << ": no reject for the first peer");
        DeliverTx(*connman, second, tx);
        BOOST_CHECK_MESSAGE(RejectBytes(second) > 0, "refusal " << i << ": no reject for the second peer");
        bool fUpdateConnectionTime = false;
        GetNodeSignals().FinalizeNode(first.GetId(), fUpdateConnectionTime);
        GetNodeSignals().FinalizeNode(second.GetId(), fUpdateConnectionTime);
    }
}

// At orphan resolution too, only the two refusals the budget counts are
// recorded. The same two kinds as above, each an orphan resolved by another
// peer's work set, are erased, and the same bytes from a third peer are run
// again and refused again.
BOOST_AUTO_TEST_CASE(only_the_two_refusals_the_budget_counts_are_recorded_at_orphan_resolution)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    std::atomic<bool> interruptDummy(false);
    const COutPoint coin(SeedMinimalIfCoin(0xea), 0);
    CMutableTransaction overspend(*MinimalIfSpend(coin, 0x01, 0x11));
    overspend.vout[0].nValue = 11 * COIN;
    const std::vector<CTransactionRef> refused{MinimalIfSpend(coin, 0x00, 0x11), MakeTransactionRef(overspend)};
    for (size_t i = 0; i < refused.size(); i++) {
        const CTransactionRef& tx = refused[i];
        CNode sender(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c016 + 3 * i), NODE_NONE), 21, 21, "", true);
        CNode resolver(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c017 + 3 * i), NODE_NONE), 22, 22, "", true);
        CNode second(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c018 + 3 * i), NODE_NONE), 23, 23, "", true);
        ConnectDummy(*connman, sender);
        ConnectDummy(*connman, resolver);
        ConnectDummy(*connman, second);
        {
            LOCK(cs_main);
            BOOST_CHECK(AddOrphanTx(tx, sender.GetId()));
            resolver.orphan_work_set.insert(tx->GetHash());
        }
        ProcessMessages(&resolver, *connman, interruptDummy);
        {
            LOCK(cs_main);
            BOOST_CHECK(resolver.orphan_work_set.empty());
            BOOST_CHECK_MESSAGE(!mapOrphanTransactions.count(tx->GetHash()), "refusal " << i << ": the orphan was not resolved");
        }
        // The first is refused with a score, the second with none.
        CNodeStateStats stats;
        BOOST_CHECK(GetNodeStateStats(sender.GetId(), stats));
        BOOST_CHECK_MESSAGE((stats.nMisbehavior > 0) == (i == 0), "refusal " << i << ": score " << stats.nMisbehavior);
        DeliverTx(*connman, second, tx);
        BOOST_CHECK_MESSAGE(RejectBytes(second) > 0, "refusal " << i << ": recorded at orphan resolution");
        bool fUpdateConnectionTime = false;
        GetNodeSignals().FinalizeNode(sender.GetId(), fUpdateConnectionTime);
        GetNodeSignals().FinalizeNode(resolver.GetId(), fUpdateConnectionTime);
        GetNodeSignals().FinalizeNode(second.GetId(), fUpdateConnectionTime);
    }
}

// Mines the next block through the production miner and connects it.
static void MineEmptyBlock()
{
    const CChainParams& cp = Params();
    const int nHeight = chainActive.Height() + 1;
    std::unique_ptr<CBlockTemplate> tmpl =
        BlockAssembler(cp).CreateNewBlock(CScript() << OP_1 << std::vector<unsigned char>(32, 0xe7), true);
    BOOST_REQUIRE(tmpl != nullptr);
    CBlock block = tmpl->block;
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, cp.GetConsensus(nHeight)))
        ++block.nNonce;
    BOOST_REQUIRE(ProcessNewBlock(cp, std::make_shared<const CBlock>(block), true, nullptr));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), nHeight);
}

// Past the budget a peer keeps its link and the node takes no transaction from
// it until the tip changes: a junk copy with a new witness runs no script and
// gets no reject, a valid spend is not accepted, an announcement made before
// or during the pause is not requested, and the peer's orphans are erased. At a
// new tip its count is zero.
BOOST_AUTO_TEST_CASE(a_peer_past_the_budget_is_paused_until_the_tip_changes)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    std::atomic<bool> interruptDummy(false);
    CNode relayer(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c015), NODE_NONE), 18, 18, "", true);
    ConnectDummy(*connman, relayer);

    const COutPoint coin(SeedMinimalIfCoin(0xe5), 0);
    const CTransactionRef valid = MinimalIfSpend(coin, 0x01, 0x11);
    const CSerializedNetMsg announce =
        CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, valid->GetHash())});
    const CTransactionRef other = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xe9), 0), 0x01, 0x11);
    const CSerializedNetMsg announceOther =
        CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, other->GetHash())});
    const int64_t now = GetTime();
    SetMockTime(now);
    // A block of this time ends initial block download, which tracks no
    // announcement.
    MineEmptyBlock();
    BOOST_REQUIRE(!IsInitialBlockDownload());
    uint256 missing;
    missing.begin()[0] = 0xe6;
    {
        LOCK(cs_main);
        BOOST_CHECK(AddOrphanTx(MinimalIfSpend(COutPoint(missing, 0), 0x01, 0x11), relayer.GetId()));
    }

    // An announcement before the pause, not yet due for a request.
    DeliverMessage(*connman, relayer, announceOther);

    // BUDGET copies with new witnesses are counted; the next one is run and
    // trips the pause.
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++) {
        const uint64_t before = RejectBytes(relayer);
        DeliverTx(*connman, relayer, MinimalIfSpend(coin, 0x02, 0x20 + i));
        BOOST_CHECK(RejectBytes(relayer) > before);
    }
    BOOST_CHECK(!relayer.fDisconnect);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(OrphansFrom(relayer.GetId()), 0U);
    }

    // Paused: a new junk copy runs no script and a valid spend is dropped.
    const uint64_t paused = RejectBytes(relayer);
    DeliverTx(*connman, relayer, MinimalIfSpend(coin, 0x02, 0x40));
    DeliverTx(*connman, relayer, valid);
    BOOST_CHECK_EQUAL(RejectBytes(relayer), paused);
    {
        LOCK(cs_main);
        BOOST_CHECK(!mempool.exists(valid->GetHash()));
    }

    // Paused: neither announcement is requested once its delay has passed.
    DeliverMessage(*connman, relayer, announce);
    SetMockTime(now + 10);
    const uint64_t getdata = SentBytes(relayer, NetMsgType::GETDATA);
    SendMessages(&relayer, *connman, interruptDummy);
    BOOST_CHECK_EQUAL(SentBytes(relayer, NetMsgType::GETDATA), getdata);

    // A new tip lifts the pause: the announcement is requested and the valid
    // spend is accepted.
    MineEmptyBlock();
    SetMockTime(now + 20);
    DeliverMessage(*connman, relayer, announce);
    SetMockTime(now + 30);
    SendMessages(&relayer, *connman, interruptDummy);
    BOOST_CHECK(SentBytes(relayer, NetMsgType::GETDATA) > getdata);
    DeliverTx(*connman, relayer, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(mempool.exists(valid->GetHash()));
    }
    BOOST_CHECK(!relayer.fDisconnect);
    SetMockTime(0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(relayer.GetId(), fUpdateConnectionTime);
}

// The pause takes a peer out as a disconnect does: it leaves every orphan's
// announcers and its txids to ask again are dropped. While paused, its
// transaction inv of a txid an orphan holds is not recorded.
BOOST_AUTO_TEST_CASE(a_paused_peer_is_no_orphans_announcer)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    std::atomic<bool> interruptDummy(false);
    CNode sender(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c030), NODE_NONE), 30, 30, "", true);
    ConnectDummy(*connman, sender);
    CNode leaver(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c031), NODE_NONE), 31, 31, "", true);
    ConnectDummy(*connman, leaver);
    CNode relayer(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c032), NODE_NONE), 32, 32, "", true);
    ConnectDummy(*connman, relayer);
    const int64_t now = GetTime();
    SetMockTime(now);
    // A block of this time ends initial block download, which takes no inv.
    MineEmptyBlock();
    BOOST_REQUIRE(!IsInitialBlockDownload());

    uint256 missing;
    missing.begin()[0] = 0xe7;
    const CTransactionRef held = MinimalIfSpend(COutPoint(missing, 0), 0x01, 0x11);
    const CTransactionRef later = MinimalIfSpend(COutPoint(missing, 1), 0x01, 0x11);
    const CTransactionRef queued = MinimalIfSpend(COutPoint(missing, 2), 0x01, 0x11);
    const CTransactionRef queuedAgain = MinimalIfSpend(COutPoint(missing, 2), 0x02, 0x11);
    BOOST_REQUIRE(queued->GetHash() == queuedAgain->GetHash());
    {
        LOCK(cs_main);
        BOOST_REQUIRE(AddOrphanTx(held, sender.GetId()));
        BOOST_REQUIRE(AddOrphanTx(queued, leaver.GetId()));
        mapOrphanTransactions.at(held->GetHash()).announcers.insert(relayer.GetId());
        mapOrphanTransactions.at(queued->GetHash()).announcers.insert(relayer.GetId());
    }
    // The leaver's orphan goes with it: its txid waits for the relayer's next
    // SendMessages.
    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(leaver.GetId(), fUpdateConnectionTime);

    // BUDGET copies with new witnesses are counted; the next one trips the pause.
    const COutPoint coin(SeedMinimalIfCoin(0xe8), 0);
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        DeliverTx(*connman, relayer, MinimalIfSpend(coin, 0x02, 0x50 + i));
    BOOST_REQUIRE(!relayer.fDisconnect);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(mapOrphanTransactions.at(held->GetHash()).announcers.count(relayer.GetId()), (size_t)0);
        BOOST_REQUIRE(AddOrphanTx(later, sender.GetId()));
        BOOST_REQUIRE(AddOrphanTx(queuedAgain, sender.GetId()));
    }

    // Paused: its inv of a held txid is not recorded, and its dropped txid is
    // not recorded on the copy that holds it again.
    DeliverMessage(*connman, relayer,
        CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, later->GetHash())}));
    SendMessages(&relayer, *connman, interruptDummy);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(mapOrphanTransactions.at(later->GetHash()).announcers.count(relayer.GetId()), (size_t)0);
        BOOST_CHECK_EQUAL(mapOrphanTransactions.at(queued->GetHash()).announcers.count(relayer.GetId()), (size_t)0);
    }
    SetMockTime(0);

    GetNodeSignals().FinalizeNode(relayer.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(sender.GetId(), fUpdateConnectionTime);
}

// A peer added with -addnode and a whitelisted peer are never paused. Past the
// budget each one's transactions still run their scripts and get a reject, its
// orphan is kept, and its announcement is requested.
BOOST_AUTO_TEST_CASE(addnode_and_whitelisted_peers_are_never_paused)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    std::atomic<bool> interruptDummy(false);
    CNode addnode(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c021), NODE_NONE), 31, 31, "", false);
    CNode whitelisted(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c022), NODE_NONE), 32, 32, "", true);
    ConnectDummy(*connman, addnode);
    ConnectDummy(*connman, whitelisted);
    addnode.fAddnode = true;
    whitelisted.fWhitelisted = true;
    const int64_t now = GetTime();
    SetMockTime(now);
    // A block of this time ends initial block download, which tracks no
    // announcement.
    MineEmptyBlock();
    BOOST_REQUIRE(!IsInitialBlockDownload());

    CNode* const peers[] = {&addnode, &whitelisted};
    for (int p = 0; p < 2; p++) {
        CNode& peer = *peers[p];
        const COutPoint coin(SeedMinimalIfCoin(0xc0 + p), 0);
        uint256 missing;
        missing.begin()[0] = 0xc4 + p;
        {
            LOCK(cs_main);
            BOOST_CHECK(AddOrphanTx(MinimalIfSpend(COutPoint(missing, 0), 0x01, 0x11), peer.GetId()));
        }
        const CTransactionRef announced = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xc8 + p), 0), 0x01, 0x11);
        DeliverMessage(*connman, peer,
            CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, announced->GetHash())}));

        for (int i = 0; i < MAX_UNSCORED_SCRIPT_REFUSALS + 3; i++) {
            const uint64_t before = RejectBytes(peer);
            DeliverTx(*connman, peer, MinimalIfSpend(coin, 0x02, 0x20 + i));
            BOOST_CHECK_MESSAGE(RejectBytes(peer) > before, "peer " << p << ", copy " << i << ": no reject");
        }
        {
            LOCK(cs_main);
            BOOST_CHECK_MESSAGE(OrphansFrom(peer.GetId()) == 1U, "peer " << p << ": its orphan was erased");
        }
        SetMockTime(now + 10 * (p + 1));
        const uint64_t getdata = SentBytes(peer, NetMsgType::GETDATA);
        SendMessages(&peer, *connman, interruptDummy);
        BOOST_CHECK_MESSAGE(SentBytes(peer, NetMsgType::GETDATA) > getdata, "peer " << p << ": its announcement was not requested");
    }
    SetMockTime(0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(addnode.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(whitelisted.GetId(), fUpdateConnectionTime);
}

// The count starts again at each block, not only when a pause ends: ten
// refusals at one tip and ten at the next pause nothing. At the block after a
// pause the count is zero: the peer takes a transaction and has the whole
// budget again.
BOOST_AUTO_TEST_CASE(the_count_of_refusals_starts_again_at_each_block)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    CNode relayer(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c023), NODE_NONE), 33, 33, "", true);
    ConnectDummy(*connman, relayer);
    const int64_t now = GetTime();
    SetMockTime(now);
    MineEmptyBlock();

    const COutPoint coin(SeedMinimalIfCoin(0xd0), 0);
    const CTransactionRef valid = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xd1), 0), 0x01, 0x11);
    uint32_t tag = 0x100;
    // A copy with a new witness: whether its scripts ran (a reject) or it was
    // dropped (none).
    auto refused = [&]() {
        const uint64_t before = RejectBytes(relayer);
        DeliverTx(*connman, relayer, MinimalIfSpend(coin, 0x02, tag++));
        return RejectBytes(relayer) > before;
    };

    for (int i = 0; i < MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        BOOST_CHECK_MESSAGE(refused(), "first tip, copy " << i << ": no reject");
    SetMockTime(now + 10);
    MineEmptyBlock();
    for (int i = 0; i < MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        BOOST_CHECK_MESSAGE(refused(), "second tip, copy " << i << ": no reject");

    // The eleventh at this tip trips the pause.
    BOOST_CHECK(refused());
    BOOST_CHECK(!refused());
    DeliverTx(*connman, relayer, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(!mempool.exists(valid->GetHash()));
    }

    // The next block: the count is zero.
    SetMockTime(now + 20);
    MineEmptyBlock();
    DeliverTx(*connman, relayer, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(mempool.exists(valid->GetHash()));
    }
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        BOOST_CHECK_MESSAGE(refused(), "after the pause, copy " << i << ": no reject");
    BOOST_CHECK(!refused());
    SetMockTime(0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(relayer.GetId(), fUpdateConnectionTime);
}

// A paused peer's delivery is dropped and its txid is not forgotten: another
// peer that announced the same txid is asked for it, and its copy is taken.
BOOST_AUTO_TEST_CASE(a_paused_peers_delivery_leaves_the_txid_to_another_announcer)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    std::atomic<bool> interruptDummy(false);
    CNode paused(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c024), NODE_NONE), 34, 34, "", true);
    CNode other(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c025), NODE_NONE), 35, 35, "", true);
    ConnectDummy(*connman, paused);
    ConnectDummy(*connman, other);
    const int64_t now = GetTime();
    SetMockTime(now);
    // A block of this time ends initial block download, which tracks no
    // announcement.
    MineEmptyBlock();
    BOOST_REQUIRE(!IsInitialBlockDownload());

    const COutPoint coin(SeedMinimalIfCoin(0xd4), 0);
    for (int i = 0; i <= MAX_UNSCORED_SCRIPT_REFUSALS; i++)
        DeliverTx(*connman, paused, MinimalIfSpend(coin, 0x02, 0x300 + i));
    const uint64_t pausedRejects = RejectBytes(paused);
    DeliverTx(*connman, paused, MinimalIfSpend(coin, 0x02, 0x300 + MAX_UNSCORED_SCRIPT_REFUSALS + 1));
    BOOST_REQUIRE_EQUAL(RejectBytes(paused), pausedRejects);

    const CTransactionRef valid = MinimalIfSpend(COutPoint(SeedMinimalIfCoin(0xd5), 0), 0x01, 0x11);
    const CSerializedNetMsg announce =
        CNetMsgMaker(PROTOCOL_VERSION).Make(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, valid->GetHash())});
    DeliverMessage(*connman, paused, announce);
    DeliverMessage(*connman, other, announce);
    DeliverTx(*connman, paused, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(!mempool.exists(valid->GetHash()));
    }

    // Once the delay has passed the other peer is asked for it; the paused
    // peer is not.
    SetMockTime(now + 10);
    const uint64_t pausedGetdata = SentBytes(paused, NetMsgType::GETDATA);
    const uint64_t otherGetdata = SentBytes(other, NetMsgType::GETDATA);
    SendMessages(&paused, *connman, interruptDummy);
    SendMessages(&other, *connman, interruptDummy);
    BOOST_CHECK_EQUAL(SentBytes(paused, NetMsgType::GETDATA), pausedGetdata);
    BOOST_CHECK_MESSAGE(SentBytes(other, NetMsgType::GETDATA) > otherGetdata, "the other peer's announcement was forgotten");
    DeliverTx(*connman, other, valid);
    {
        LOCK(cs_main);
        BOOST_CHECK(mempool.exists(valid->GetHash()));
    }
    SetMockTime(0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(paused.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(other.GetId(), fUpdateConnectionTime);
}

// The record keeps MAX_SCRIPT_REFUSALS_RECORDED wtxids and drops the oldest.
// A whitelisted peer is not paused and its refusals are recorded, so it fills
// the record.
BOOST_AUTO_TEST_CASE(the_record_of_script_refusals_drops_its_oldest_entry_when_full)
{
    PeerLogicValidation peerLogic(connman); // makes recentRejects, which the tx handler reads
    CNode filler(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00e), NODE_NONE), 16, 16, "", true);
    CNode checker(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(0xa0b0c00f), NODE_NONE), 17, 17, "", true);
    ConnectDummy(*connman, filler);
    ConnectDummy(*connman, checker);
    filler.fWhitelisted = true;

    const COutPoint coin(SeedMinimalIfCoin(0xe4), 0);
    for (uint32_t n = 0; n <= MAX_SCRIPT_REFUSALS_RECORDED; n++)
        DeliverTx(*connman, filler, MinimalIfSpend(coin, 0x02, 0x10000 + n));
    BOOST_CHECK(!filler.fDisconnect);

    // The second is still recorded; the first, the oldest, is not.
    DeliverTx(*connman, checker, MinimalIfSpend(coin, 0x02, 0x10001));
    BOOST_CHECK_EQUAL(RejectBytes(checker), 0U);
    DeliverTx(*connman, checker, MinimalIfSpend(coin, 0x02, 0x10000));
    BOOST_CHECK(RejectBytes(checker) > 0);

    bool fUpdateConnectionTime = false;
    GetNodeSignals().FinalizeNode(filler.GetId(), fUpdateConnectionTime);
    GetNodeSignals().FinalizeNode(checker.GetId(), fUpdateConnectionTime);
}

CTransactionRef RandomOrphan()
{
    std::map<uint256, COrphanTx>::iterator it;
    it = mapOrphanTransactions.lower_bound(InsecureRand256());
    if (it == mapOrphanTransactions.end())
        it = mapOrphanTransactions.begin();
    return it->second.tx;
}

BOOST_AUTO_TEST_CASE(DoS_mapOrphans)
{
    CKey key;
    key.MakeNewKey(true);
    CBasicKeyStore keystore;
    keystore.AddKey(key);

    // 50 orphan transactions:
    for (int i = 0; i < 50; i++)
    {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.n = 0;
        tx.vin[0].prevout.hash = InsecureRand256();
        tx.vin[0].scriptSig << OP_1;
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(key.GetPubKey().GetID());

        AddOrphanTx(MakeTransactionRef(tx), i);
    }

    // ... and 50 that depend on other orphans:
    for (int i = 0; i < 50; i++)
    {
        CTransactionRef txPrev = RandomOrphan();

        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout.n = 0;
        tx.vin[0].prevout.hash = txPrev->GetHash();
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(key.GetPubKey().GetID());
        SignSignature(keystore, *txPrev, tx, 0, SIGHASH_ALL);

        AddOrphanTx(MakeTransactionRef(tx), i);
    }

    // This really-big orphan should be ignored:
    for (int i = 0; i < 10; i++)
    {
        CTransactionRef txPrev = RandomOrphan();

        CMutableTransaction tx;
        tx.vout.resize(1);
        tx.vout[0].nValue = 1*CENT;
        tx.vout[0].scriptPubKey = GetScriptForDestination(key.GetPubKey().GetID());
        tx.vin.resize(2777);
        for (unsigned int j = 0; j < tx.vin.size(); j++)
        {
            tx.vin[j].prevout.n = j;
            tx.vin[j].prevout.hash = txPrev->GetHash();
        }
        SignSignature(keystore, *txPrev, tx, 0, SIGHASH_ALL);
        // Re-use same signature for other inputs
        // (they don't have to be valid for this test)
        for (unsigned int j = 1; j < tx.vin.size(); j++)
            tx.vin[j].scriptSig = tx.vin[0].scriptSig;

        BOOST_CHECK(!AddOrphanTx(MakeTransactionRef(tx), i));
    }

    // Test EraseOrphansFor:
    for (NodeId i = 0; i < 3; i++)
    {
        size_t sizeBefore = mapOrphanTransactions.size();
        EraseOrphansFor(i);
        BOOST_CHECK(mapOrphanTransactions.size() < sizeBefore);
    }

    // Test LimitOrphanTxSize() function:
    LimitOrphanTxSize(40);
    BOOST_CHECK(mapOrphanTransactions.size() <= 40);
    LimitOrphanTxSize(10);
    BOOST_CHECK(mapOrphanTransactions.size() <= 10);
    LimitOrphanTxSize(0);
    BOOST_CHECK(mapOrphanTransactions.empty());
}

//! A transaction no other test transaction conflicts with: its input spends
//! an outpoint made from n.
static CTransactionRef UniqueTx(uint32_t n)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(Hash(BEGIN(n), END(n)), 0);
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout.resize(1);
    tx.vout[0].nValue = COIN;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return MakeTransactionRef(tx);
}

//! Adds count transactions to the mempool and queues each in the peer's
//! inventory set.
static std::vector<CTransactionRef> QueueInMempool(CNode& node, uint32_t first, uint32_t count)
{
    std::vector<CTransactionRef> txs;
    TestMemPoolEntryHelper entry;
    for (uint32_t n = first; n < first + count; n++) {
        CTransactionRef tx = UniqueTx(n);
        mempool.addUnchecked(tx->GetHash(), entry.Fee(1000 + n).FromTx(*tx));
        node.PushInventory(CInv(MSG_TX, tx->GetHash()));
        txs.push_back(tx);
    }
    return txs;
}

//! Runs one send pass with the trickle due and returns the set's size after it.
static size_t OneTricklePass(CNode& node, CConnman& connman)
{
    std::atomic<bool> interruptDummy(false);
    node.nNextInvSend = 0;
    SendMessages(&node, connman, interruptDummy);
    LOCK(node.cs_inventory);
    return node.setInventoryTxToSend.size();
}

//! The transaction hashes in the INV messages queued to the peer. A node with
//! no socket keeps every message in vSendMsg: a header, then the payload if
//! it is not empty.
static std::vector<uint256> AnnouncedTxs(CNode& node)
{
    std::vector<uint256> hashes;
    LOCK(node.cs_vSend);
    for (size_t k = 0; k < node.vSendMsg.size(); k++) {
        BOOST_REQUIRE_EQUAL(node.vSendMsg[k].size(), (size_t)CMessageHeader::HEADER_SIZE);
        CDataStream header(node.vSendMsg[k], SER_NETWORK, INIT_PROTO_VERSION);
        CMessageHeader hdr(Params().MessageStart());
        header >> hdr;
        if (hdr.nMessageSize == 0) continue;
        BOOST_REQUIRE(k + 1 < node.vSendMsg.size());
        const std::vector<unsigned char>& payload = node.vSendMsg[++k];
        if (hdr.GetCommand() != NetMsgType::INV) continue;
        CDataStream body(payload, SER_NETWORK, PROTOCOL_VERSION);
        std::vector<CInv> vInv;
        body >> vInv;
        for (const CInv& inv : vInv)
            if (inv.type == MSG_TX) hashes.push_back(inv.hash);
    }
    return hashes;
}

//! Checks that the peer was sent expected distinct transactions, each held
//! by the mempool.
static void CheckAnnounced(CNode& node, size_t expected)
{
    std::vector<uint256> hashes = AnnouncedTxs(node);
    BOOST_CHECK_EQUAL(hashes.size(), expected);
    BOOST_CHECK_EQUAL(std::set<uint256>(hashes.begin(), hashes.end()).size(), hashes.size());
    for (const uint256& hash : hashes)
        BOOST_CHECK(mempool.exists(hash));
}

struct InventoryPeer {
    CNode node;
    CConnman& connman;
    InventoryPeer(CConnman& connmanIn, uint32_t addr)
        : node(id++, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(ip(addr), NODE_NONE), 0, 0, "", true),
          connman(connmanIn)
    {
        node.SetSendVersion(PROTOCOL_VERSION);
        GetNodeSignals().InitializeNode(&node, connman);
        node.nVersion = PROTOCOL_VERSION;
        node.fSuccessfullyConnected = true;
        node.fRelayTxes = true;
    }
    ~InventoryPeer()
    {
        bool fUpdateConnectionTime = false;
        GetNodeSignals().FinalizeNode(node.GetId(), fUpdateConnectionTime);
        mempool.clear();
    }
};

BOOST_AUTO_TEST_CASE(entries_gone_from_the_mempool_leave_the_set_in_the_first_pass)
{
    mempool.clear();
    InventoryPeer peer(*connman, 0xa0b0c101);
    QueueInMempool(peer.node, 0, 100);
    for (const CTransactionRef& tx : QueueInMempool(peer.node, 100, 200))
        mempool.removeRecursive(*tx);
    BOOST_CHECK_EQUAL(mempool.size(), 100U);

    // 35 of the 100 still held are announced; none of the 200 gone stays.
    BOOST_CHECK_EQUAL(OneTricklePass(peer.node, *connman), 100U - INVENTORY_BROADCAST_TARGET);
    CheckAnnounced(peer.node, INVENTORY_BROADCAST_TARGET);
    LOCK(peer.node.cs_inventory);
    for (const uint256& hash : peer.node.setInventoryTxToSend)
        BOOST_CHECK(mempool.exists(hash));
}

BOOST_AUTO_TEST_CASE(a_set_of_a_thousand_or_more_drains_five_more_a_pass_for_each_thousand)
{
    mempool.clear();
    {
        InventoryPeer peer(*connman, 0xa0b0c102);
        QueueInMempool(peer.node, 0, 999);
        BOOST_CHECK_EQUAL(OneTricklePass(peer.node, *connman), 999U - INVENTORY_BROADCAST_TARGET);
        CheckAnnounced(peer.node, INVENTORY_BROADCAST_TARGET);
    }
    {
        InventoryPeer peer(*connman, 0xa0b0c103);
        QueueInMempool(peer.node, 0, 1000);
        BOOST_CHECK_EQUAL(OneTricklePass(peer.node, *connman), 1000U - INVENTORY_BROADCAST_TARGET - 5);
        CheckAnnounced(peer.node, INVENTORY_BROADCAST_TARGET + 5);
    }
    {
        InventoryPeer peer(*connman, 0xa0b0c104);
        QueueInMempool(peer.node, 0, 2999);
        BOOST_CHECK_EQUAL(OneTricklePass(peer.node, *connman), 2999U - INVENTORY_BROADCAST_TARGET - 10);
        CheckAnnounced(peer.node, INVENTORY_BROADCAST_TARGET + 10);
    }
}

BOOST_AUTO_TEST_CASE(the_faster_drain_announces_at_most_a_thousand_a_pass)
{
    mempool.clear();
    InventoryPeer peer(*connman, 0xa0b0c105);
    QueueInMempool(peer.node, 0, 1100);
    // 200,000 more entries, for hashes the mempool never held, raise the size
    // the drain is computed from past the cap (35 + 5 * 201 = 1,040).
    {
        LOCK(peer.node.cs_inventory);
        for (uint32_t n = 0; n < 200000; n++)
            peer.node.setInventoryTxToSend.insert(UniqueTx(1000000 + n)->GetHash());
    }
    BOOST_CHECK_EQUAL(OneTricklePass(peer.node, *connman), 1100U - INVENTORY_BROADCAST_MAX);
    CheckAnnounced(peer.node, INVENTORY_BROADCAST_MAX);
}

BOOST_AUTO_TEST_CASE(the_announcement_order_is_a_strict_weak_ordering)
{
    mempool.clear();
    TestMemPoolEntryHelper entry;
    std::vector<uint256> hashes;
    // Present: three fee levels of three transactions each (equal sizes), and
    // a child of the first with the highest fee and two ancestors counted.
    for (uint32_t n = 0; n < 9; n++) {
        CTransactionRef tx = UniqueTx(5000 + n);
        mempool.addUnchecked(tx->GetHash(), entry.Fee(1000 + 1000 * (n / 3)).FromTx(*tx));
        hashes.push_back(tx->GetHash());
    }
    CMutableTransaction child;
    child.vin.resize(1);
    child.vin[0].prevout = COutPoint(hashes[0], 0);
    child.vin[0].scriptSig = CScript() << OP_1;
    child.vout.resize(1);
    child.vout[0].nValue = COIN / 2;
    child.vout[0].scriptPubKey = CScript() << OP_TRUE;
    mempool.addUnchecked(child.GetHash(), entry.Fee(1000000).FromTx(child));
    hashes.push_back(child.GetHash());
    const size_t nPresent = hashes.size();
    // Missing: never in the mempool.
    for (uint32_t n = 0; n < 5; n++)
        hashes.push_back(UniqueTx(9000 + n)->GetHash());

    const size_t N = hashes.size();
    auto less = [&](size_t a, size_t b) { return mempool.CompareDepthAndScore(hashes[a], hashes[b]); };
    auto tied = [&](size_t a, size_t b) { return !less(a, b) && !less(b, a); };
    for (size_t a = 0; a < N; a++) {
        BOOST_CHECK_MESSAGE(!less(a, a), "irreflexivity fails at " << a);
        for (size_t b = 0; b < N; b++) {
            BOOST_CHECK_MESSAGE(!(less(a, b) && less(b, a)), "asymmetry fails at " << a << ", " << b);
            if (a >= nPresent && b < nPresent)
                BOOST_CHECK_MESSAGE(less(a, b), "missing " << a << " not before present " << b);
            for (size_t c = 0; c < N; c++) {
                if (less(a, b) && less(b, c))
                    BOOST_CHECK_MESSAGE(less(a, c), "transitivity fails at " << a << ", " << b << ", " << c);
                if (tied(a, b) && tied(b, c))
                    BOOST_CHECK_MESSAGE(tied(a, c), "tie transitivity fails at " << a << ", " << b << ", " << c);
            }
        }
    }
    // The child has the highest fee and more ancestors: it comes after every
    // other present transaction.
    for (size_t a = 0; a + 1 < nPresent; a++)
        BOOST_CHECK(less(a, nPresent - 1));
    mempool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
