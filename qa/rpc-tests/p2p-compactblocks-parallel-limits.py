#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# What a second or a third request for a block is held to. The companion of
# p2p-compactblocks-parallel.py, which covers who is asked.
#
# One node. It opened the connections to the peers named h, o and so, so it
# counts them as outbound; the others connected to it. h is the first peer in
# the node's list and never announces by cmpctblock. A block under test
# carries one transaction the node does not have. The requests the node holds
# are read from getpeerinfo (inflight) by peer address.
#
# Covered:
# 1. Announcer seats. With one outbound peer among the three announcers, a
#    new inbound announcer takes an inbound peer's seat, wherever the outbound
#    peer stands in the list.
# 2. A compact block with a repeated short id. From the peer that takes the
#    block's first request: it is asked for the full block and holds the
#    request. From a peer that would take the second request: no request, no
#    getblocktxn, no full-block request, no score. The same peer's well-formed
#    announcement then takes the request, and one more announcement from it
#    draws no second getblocktxn.
# 3. A blocktxn reply under a changed witness from the second requester: its
#    request ends, it is not asked for the full block and not scored, and the
#    first peer's request stands. It may announce again and complete the block.
# 4. A peer that holds no request is not asked for the full block: neither
#    for a block with no more work than the tip, nor for one more than two
#    blocks ahead of it. A block first asked for by headers takes a second
#    request from an announcer's cmpctblock.
# 5. A peer holding the first request for one block and the second for
#    another; both complete.
# 6. A malformed compact block from a peer that is not asked is scored 100:
#    the node drops the peer.
# 7. Three peers hold one block's requests and leave, in each of the six
#    orders. Every time the requests of those that stay are the ones left.
# 8. Requests for one block made one after another, none answered: the
#    second at once, the third 44 seconds after the first. The peer holding
#    the first is dropped when one download window has passed (50 seconds on
#    regtest). The other two requests end then, with no score and both peers
#    still connected, and the block is asked for in full of one peer: h, the
#    peer the node connected to first, which has the header and held no
#    request, in all but a rare ordering of the node's turns.
# 9. A peer holds the second request for one block and then the first for
#    the next. Its reply for the former does not match. The window of the
#    latter keeps its start: the peer is dropped 50 seconds after its first
#    request. Meanwhile another peer takes a second request for the former
#    block 44 seconds after its first, and the peer holding the first leaves.
#    That late request ends one window after the block's first request, and
#    h is asked for the block.
# 10. A peer holds second requests for two blocks, the later one made 8
#    seconds after the earlier, and the peers holding the first requests
#    leave. The earlier request ends one window after its block's first
#    request. The peer is not dropped then: its timer for the later request
#    starts when that request was made. The later request ends at its own
#    block's window, and the node asks the peer for both blocks in full.
# 11. A peer holds the first request for one block, the second for another
#    and the first for a third. It completes the first 10 seconds in. The
#    second request ends at its block's window, and the timer for the third
#    still starts at the 10 seconds: the peer is dropped 50 seconds after
#    them.
# 12. A compact block that reads whole, from a peer holding no request, ends
#    the request another peer holds for the block.
# 13. A blocktxn reply with one transaction too many from the peer holding a
#    block's second request is scored 100: the node drops the peer, and the
#    first request stands.
# 14. A block the node refuses before storing it (a transaction spends one
#    output twice), completed by the peer holding the second request: that
#    request ends, the first stands, no peer is scored.
# 15. A peer with sixteen blocks in flight takes no second request.
# 16. The stalling timer. The node is 1,025 blocks behind and has every block
#    of its download window but the first two. One peer holds the first
#    request for the first of them and the second request for the next; a
#    second peer holds the second request for the first. The node times the
#    peer with the oldest request, and a reply from it that does not match,
#    1.4 seconds into the 2 seconds, starts no new 2 seconds: the peer is
#    dropped on time and the second peer is still connected then.
# 17. When the last peer has left, the node is up: it checks its download
#    counters at that point.
#

import copy
import itertools
import logging
import socket
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
# asyncore is taken from mininode. Imported here by name, Python 3.10 and 3.11
# write a deprecation warning to stderr, and the test runner fails a test that
# writes there.
from test_framework.mininode import (BlockTransactions, CBlockHeader, CInv, CTxInWitness, HeaderAndShortIDs,
                                     NetworkThread, NodeConn, P2PHeaderAndShortWitnessIDs, PrefilledTransaction,
                                     SingleNodeConnCB, mininode_lock, mininode_socket_map, msg_cmpctblock, msg_headers,
                                     msg_inv, msg_sendcmpct, msg_version, msg_witness_block, msg_witness_blocktxn,
                                     wait_until, NODE_NETWORK, NODE_WITNESS, asyncore)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, create_transaction
from test_framework.script import CScript, OP_12

COINBASE_MATURITY = 60
BLOCKS_UNDER_TEST = 31
# max(the block spacing, 10 seconds) times 5 (net_processing.cpp, SendMessages).
DOWNLOAD_WINDOW = 50
# How long after a block's first request a late request for it is made.
LATE_REQUEST = DOWNLOAD_WINDOW - 6
# How long after its second request for one block a peer takes one for the
# next, and how long after its requests a peer completes its first block.
LATER_BLOCK = 8
FIRST_RECEIVED = 10
# MAX_BLOCKS_IN_TRANSIT_PER_PEER and BLOCK_DOWNLOAD_WINDOW (validation.h).
BLOCKS_IN_TRANSIT_PER_PEER = 16
BLOCK_DOWNLOAD_WINDOW = 1024
# BLOCK_STALLING_TIMEOUT (validation.h), in seconds.
STALLING_TIMEOUT = 2
# Three peers, the first of them outbound, for each order of leaving.
ORDERS = list(itertools.permutations(range(3)))

# An output a test can spend without a signature: a witness program of a
# version no rule assigns is anyone-can-spend by consensus. The spending
# input's last witness item begins 0x00, as the last item of every input must.
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])


class Peer(SingleNodeConnCB):
    def __init__(self, name):
        super().__init__()
        self.name = name
        # The peer's address as getpeerinfo gives it.
        self.addr = None
        self.closed = False
        # Whether the node asked this peer to announce by cmpctblock.
        self.asked_to_announce = False
        self.block_txn_requests = []
        self.block_requests = []
        # The blocks the peer sends when asked, by hash.
        self.serving = {}

    def on_inv(self, conn, message):
        pass

    def on_close(self, conn):
        self.closed = True

    def on_sendcmpct(self, conn, message):
        if message.version == 2:
            self.asked_to_announce = bool(message.announce)

    def on_getblocktxn(self, conn, message):
        self.block_txn_requests.append(message.block_txn_request)

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.block_requests.append(inv.hash)
            if inv.hash in self.serving:
                conn.send_message(msg_witness_block(self.serving[inv.hash]))

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def send_and_ping(self, message):
        self.send_message(message)
        assert self.sync_with_ping(), "%s: no pong" % self.name


class DialledConn(NodeConn):
    """The peer's end of a connection the node opened."""

    def __init__(self, sock, rpc, callback, services):
        asyncore.dispatcher.__init__(self, sock=sock, map=mininode_socket_map)
        self.dstaddr, self.dstport = sock.getpeername()
        self.log = logging.getLogger("NodeConn(%s:%d)" % (self.dstaddr, self.dstport))
        self.sendbuf = b""
        self.recvbuf = b""
        self.ver_send = 209
        self.ver_recv = 209
        self.last_sent = 0
        self.state = "connected"
        self.network = "regtest"
        self.cb = callback
        self.disconnect = False
        self.nServices = 0
        self.rpc = rpc
        version = msg_version()
        version.nServices = services
        version.addrTo.ip = self.dstaddr
        version.addrTo.port = self.dstport
        version.addrFrom.ip = "0.0.0.0"
        version.addrFrom.port = 0
        self.send_message(version, True)


def dialled_by(node, peer):
    """Has the node open a connection to a local socket and gives the peer its end."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(30)
    peer.addr = "127.0.0.1:%d" % listener.getsockname()[1]
    node.addnode(peer.addr, "onetry")
    sock, _ = listener.accept()
    listener.close()
    peer.add_connection(DialledConn(sock, node, peer, NODE_NETWORK | NODE_WITNESS))


def dials(node, peer):
    """The peer opens a connection to the node."""
    conn = NodeConn('127.0.0.1', p2p_port(0), node, peer, services=NODE_NETWORK | NODE_WITNESS)
    peer.addr = "127.0.0.1:%d" % conn.socket.getsockname()[1]
    peer.add_connection(conn)


class ParallelCompactBlocksLimitsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-bind=127.0.0.1", "-debug=net"]])
        node = self.nodes[0]
        self.h = Peer("h")
        self.o1 = Peer("o1")
        self.inbound = [Peer("i%d" % n) for n in range(1, 6)]
        # For each order of leaving: an outbound peer and two inbound.
        self.leaving = [(Peer("so%d" % n), Peer("sf%d" % n), Peer("st%d" % n)) for n in range(len(ORDERS))]
        self.extra = [Peer("e%d" % n) for n in range(1, 11)]
        outbound = [self.h, self.o1] + [trio[0] for trio in self.leaving]
        inbound = self.inbound + [peer for trio in self.leaving for peer in trio[1:]] + self.extra
        self.peers = outbound + inbound
        for peer in outbound:
            dialled_by(node, peer)
        for peer in inbound:
            dials(node, peer)
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()
            sendcmpct = msg_sendcmpct()
            sendcmpct.version = 2
            sendcmpct.announce = False
            peer.send_and_ping(sendcmpct)
        listed = dict((p['addr'], p['inbound']) for p in node.getpeerinfo())
        assert_equal(len(listed), len(self.peers))
        for peer in self.peers:
            assert_equal(listed[peer.addr], peer in inbound)

    def build_block(self, txs=(), prev=None, height=None, coinbase_less=0):
        """A block on the tip, or on the block named. A lower coinbase value makes a second block at one height."""
        coinbase = create_coinbase((self.height if height is None else height) + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.vout[0].nValue -= coinbase_less
        coinbase.rehash()
        block = create_block(self.tip if prev is None else prev, coinbase, self.block_time)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def now_the_tip(self, block):
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)
        self.tip = block.sha256
        self.height += 1
        self.block_time += 1

    def deliver(self, peer, announcers=None):
        """The peer sends a block that becomes the tip; the node then keeps the named announcers."""
        block = self.build_block()
        peer.send_and_ping(msg_witness_block(block))
        self.now_the_tip(block)
        if announcers is not None:
            self.check_announcers(announcers)

    def check_announcers(self, announcers):
        def as_expected():
            with mininode_lock:
                return all(peer.asked_to_announce == (peer in announcers) for peer in self.peers)
        assert wait_until(as_expected, timeout=10), \
            "asked to announce: %s" % [peer.name for peer in self.peers if peer.asked_to_announce]

    def spend(self):
        """A transaction the node does not have."""
        spendable = self.spendable.pop()
        tx = create_transaction(spendable, 0, b'', spendable.vout[0].nValue - 100000, ANYONE_CAN_SPEND)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00']
        tx.rehash()
        return tx

    def announcement(self, block):
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block, use_witness=True)
        return msg_cmpctblock(compact.to_p2p())

    def repeated_short_id(self, block):
        """The block's announcement with its one short id listed twice: it does not read."""
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(block, use_witness=True)
        compact.shortids = compact.shortids * 2
        return msg_cmpctblock(compact.to_p2p())

    def answer(self, block, txs):
        reply = msg_witness_blocktxn()
        reply.block_transactions = BlockTransactions(block.sha256, list(txs))
        return reply

    def block_under_test(self, **kwargs):
        """A block with one transaction the node does not have, its announcement and the answer."""
        tx = self.spend()
        block = self.build_block([tx], **kwargs)
        return block, self.announcement(block), self.answer(block, [tx])

    def asked(self, peer, block, message):
        """The peer sends the message. Returns whether the node asked it for the block's transaction."""
        with mininode_lock:
            before = len(peer.block_txn_requests)
            blocks_before = len(peer.block_requests)
        peer.send_and_ping(message)
        with mininode_lock:
            requests = peer.block_txn_requests[before:]
            assert_equal(peer.block_requests[blocks_before:], [])
        assert len(requests) <= 1, "%s: %d requests for one announcement" % (peer.name, len(requests))
        for request in requests:
            assert_equal(request.blockhash, block.sha256)
            assert_equal(request.to_absolute(), [1])
        assert self.nodes[0].getbestblockhash() != block.hash
        return len(requests) == 1

    def check_in_flight(self, holders):
        """Each named peer holds requests for the blocks at the named heights above the tip; no peer holds another."""
        held = dict((p['addr'], p['inflight']) for p in self.nodes[0].getpeerinfo())
        expected = dict((peer.addr, []) for peer in self.peers)
        for peer, above in holders.items():
            expected[peer.addr] = [self.height + n for n in above]
        assert_equal(held, expected)

    def headers_for(self, blocks):
        headers = msg_headers()
        headers.headers = [CBlockHeader(block) for block in blocks]
        return headers

    def asked_in_full(self, peers, block):
        """The peers among those named that the node asked for the full block."""
        with mininode_lock:
            return [peer for peer in peers if block.sha256 in peer.block_requests]

    def leaves(self, peer):
        peer.connection.disconnect = True
        self.peers.remove(peer)
        assert wait_until(lambda: len(self.nodes[0].getpeerinfo()) == len(self.peers), timeout=10)

    def check_not_scored(self, peers):
        scores = dict((p['addr'], p['banscore']) for p in self.nodes[0].getpeerinfo())
        with mininode_lock:
            for peer in peers:
                assert not peer.closed, "%s was dropped" % peer.name
                assert_equal(scores[peer.addr], 0)

    def run_test(self):
        node = self.nodes[0]
        h = self.h
        o1 = self.o1
        i1, i2, i3, i4, i5 = self.inbound
        self.tip = int(node.getbestblockhash(), 16)
        self.height = 0
        # Block times run ahead of the clock, inside the two hours a node
        # allows, so the tip stays recent enough for the node to fetch a new
        # block from its announcer.
        self.block_time = int(time.time()) + 600

        self.spendable = []
        for i in range(COINBASE_MATURITY + BLOCKS_UNDER_TEST):
            block = self.build_block()
            assert_equal(node.submitblock(bytes_to_hex_str(block.serialize(with_witness=True))), None)
            self.now_the_tip(block)
            if i < BLOCKS_UNDER_TEST:
                self.spendable.append(block.vtx[0])

        # 1. The one outbound announcer keeps its seat.
        self.deliver(o1, [o1])
        self.deliver(i1, [o1, i1])
        self.deliver(i2, [o1, i1, i2])
        # The outbound peer is the oldest of the three.
        self.deliver(i3, [o1, i2, i3])
        self.deliver(i1, [o1, i3, i1])
        # The outbound peer is the newest, then the second oldest.
        self.deliver(o1, [i3, i1, o1])
        self.deliver(i2, [i1, o1, i2])
        self.deliver(i3, [o1, i2, i3])

        # 2. A repeated short id. The peer that takes the block's first
        # request with it is asked for the full block and holds the request.
        block, announce, answer = self.block_under_test()
        with mininode_lock:
            assert_equal(i5.block_requests, [])
        i5.send_and_ping(self.repeated_short_id(block))
        with mininode_lock:
            assert_equal(i5.block_requests, [block.sha256])
            assert_equal(i5.block_txn_requests, [])
            del i5.block_requests[:]
        self.check_in_flight({i5: [1]})
        i5.send_and_ping(msg_witness_block(block))
        self.now_the_tip(block)
        self.check_in_flight({})
        self.check_announcers([o1, i3, i5])

        # From the peer that would take the second request.
        block, announce, answer = self.block_under_test()
        assert self.asked(i5, block, announce)
        assert not self.asked(o1, block, self.repeated_short_id(block)), \
            "a peer was asked for the transactions of a compact block that does not read"
        self.check_in_flight({i5: [1]})
        self.check_not_scored([o1])
        assert self.asked(o1, block, announce)
        self.check_in_flight({i5: [1], o1: [1]})
        assert not self.asked(o1, block, announce), "a peer that holds a request was asked again"
        self.check_in_flight({i5: [1], o1: [1]})

        # 3. The second requester answers under a changed witness.
        malleated = copy.deepcopy(block.vtx[1])
        malleated.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']
        malleated.rehash()
        assert_equal(malleated.sha256, block.vtx[1].sha256)
        assert not self.asked(o1, block, self.answer(block, [malleated]))
        self.check_in_flight({i5: [1]})
        self.check_not_scored([o1, i5])
        assert self.asked(o1, block, announce)
        o1.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight({})

        # 4. No full block is asked of a peer that holds no request.
        # A second block at the tip's height: no more work than the tip.
        beside = self.build_block(prev=block.hashPrevBlock, height=self.height - 1, coinbase_less=1)
        headers = msg_headers()
        headers.headers = [CBlockHeader(beside)]
        i5.send_and_ping(headers)
        with mininode_lock:
            assert_equal(i5.block_requests, [beside.sha256])
        assert not self.asked(o1, beside, self.announcement(beside))
        i5.send_and_ping(msg_witness_block(beside))
        assert_equal(node.getbestblockhash(), block.hash)
        self.check_in_flight({})

        # Three blocks announced by headers; the third is more than two ahead.
        tx = self.spend()
        ahead = [self.build_block([tx])]
        for n in (1, 2):
            self.block_time += 1
            ahead.append(self.build_block(prev=ahead[-1].sha256, height=self.height + n))
        headers = msg_headers()
        headers.headers = [CBlockHeader(b) for b in ahead]
        i5.send_and_ping(headers)
        with mininode_lock:
            assert_equal(i5.block_requests[1:], [b.sha256 for b in ahead])
        self.check_in_flight({i5: [1, 2, 3]})
        assert not self.asked(o1, ahead[2], self.announcement(ahead[2]))
        self.check_in_flight({i5: [1, 2, 3]})
        # The block asked for by headers takes a second request from an
        # announcer's cmpctblock, and that peer completes it.
        assert self.asked(o1, ahead[0], self.announcement(ahead[0]))
        self.check_in_flight({i5: [1, 2, 3], o1: [1]})
        o1.send_and_ping(self.answer(ahead[0], [tx]))
        self.now_the_tip(ahead[0])
        self.check_in_flight({i5: [1, 2]})
        for b in ahead[1:]:
            i5.send_and_ping(msg_witness_block(b))
            self.now_the_tip(b)
        self.check_in_flight({})

        # 5. One peer holds the first request for one block and the second
        # for another. The last block came from i5, which took a seat.
        self.check_announcers([i3, o1, i5])
        below, announce_below, answer_below = self.block_under_test()
        tx = self.spend()
        above = self.build_block([tx], prev=below.sha256, height=self.height + 1)
        assert self.asked(i5, below, announce_below)
        assert self.asked(o1, above, self.announcement(above))
        assert self.asked(o1, below, announce_below)
        self.check_in_flight({i5: [1], o1: [2, 1]})
        i5.send_and_ping(answer_below)
        self.now_the_tip(below)
        self.check_in_flight({o1: [1]})
        o1.send_and_ping(self.answer(above, [tx]))
        self.now_the_tip(above)
        self.check_in_flight({})
        self.check_not_scored(self.peers)

        # 6. A malformed compact block from a peer that is not asked.
        block, announce, answer = self.block_under_test()
        assert self.asked(i5, block, announce)
        malformed = P2PHeaderAndShortWitnessIDs()
        malformed.header = CBlockHeader(block)
        malformed.prefilled_txn_length = 1
        # An index past the block's one transaction.
        malformed.prefilled_txn = [PrefilledTransaction(1, block.vtx[0])]
        i4.send_message(msg_cmpctblock(malformed))
        assert wait_until(lambda: i4.closed, timeout=10), "a malformed compact block drew no score"
        self.peers.remove(i4)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        self.check_in_flight({i5: [1]})
        i5.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight({})

        # 7. Three peers hold one block's requests and leave, in each order.
        for order, trio in zip(ORDERS, self.leaving):
            outbound, first, third = trio
            self.deliver(outbound)
            self.deliver(third)
            block, announce, answer = self.block_under_test()
            holders = [first, outbound, third]
            for peer in holders:
                assert self.asked(peer, block, announce), "%s was not asked" % peer.name
            self.check_in_flight(dict((peer, [1]) for peer in holders))
            for n in order:
                self.leaves(trio[n])
                holders.remove(trio[n])
                self.check_in_flight(dict((peer, [1]) for peer in holders))
            i1.send_and_ping(msg_witness_block(block))
            self.now_the_tip(block)

        # 8. Requests for one block made one after another, none answered.
        self.deliver(o1)
        self.deliver(i2)
        block, announce, answer = self.block_under_test()
        started = time.time()
        assert self.asked(i5, block, announce)
        h.send_and_ping(self.headers_for([block]))
        assert self.asked(o1, block, announce)
        self.check_in_flight({i5: [1], o1: [1]})
        time.sleep(max(0, started + LATE_REQUEST - time.time()))
        assert self.asked(i2, block, announce)
        self.check_in_flight({i5: [1], o1: [1], i2: [1]})
        assert_equal(self.asked_in_full([h, o1, i2], block), [])
        # A request counted beside the first would add half a window to the
        # first peer's timer: 75 seconds or more.
        latest = started + DOWNLOAD_WINDOW + 20
        while not i5.closed and time.time() < latest:
            time.sleep(0.05)
        assert i5.closed, "the peer holding the block's first request was not dropped"
        assert time.time() - started > DOWNLOAD_WINDOW - 2, "a peer was dropped before the download window passed"
        self.peers.remove(i5)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        # Each of the other two would hold the block for a window of its
        # own: to 94 seconds for the request made at 44.
        while not self.asked_in_full([h, o1, i2], block) and time.time() < latest:
            time.sleep(0.05)
        in_full = self.asked_in_full([h, o1, i2], block)
        assert in_full, "requests made one after another held a block past one download window"
        # h, but for the rare turn in which the first peer's removal falls
        # between the node's turns to o1 and to i2.
        assert_equal(len(in_full), 1)
        self.check_in_flight({in_full[0]: [1]})
        self.check_not_scored([o1, i2])
        assert node.getbestblockhash() != block.hash
        in_full[0].send_and_ping(msg_witness_block(block))
        self.now_the_tip(block)
        self.check_in_flight({})

        # 9. A reply that does not match starts no new window. i1 holds the
        # second request for one block, then the first request for the next.
        self.deliver(i1)
        self.deliver(i2)
        below, announce_below, answer_below = self.block_under_test()
        tx = self.spend()
        above = self.build_block([tx], prev=below.sha256, height=self.height + 1)
        started = time.time()
        assert self.asked(i3, below, announce_below)
        assert self.asked(i1, below, announce_below)
        assert self.asked(i1, above, self.announcement(above))
        h.send_and_ping(self.headers_for([below]))
        self.check_in_flight({i3: [1], i1: [1, 2]})
        time.sleep(DOWNLOAD_WINDOW // 2)
        malleated = copy.deepcopy(below.vtx[1])
        malleated.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']
        malleated.rehash()
        assert not self.asked(i1, below, self.answer(below, [malleated]))
        self.check_in_flight({i3: [1], i1: [2]})
        self.check_not_scored([i1, i3])
        # i2 takes a second request for the block late, and i3, which holds
        # the first, leaves: i2's is the one request left for it.
        time.sleep(max(0, started + LATE_REQUEST - time.time()))
        assert self.asked(i2, below, announce_below)
        self.check_in_flight({i3: [1], i1: [2], i2: [1]})
        assert_equal(self.asked_in_full([h, i2], below), [])
        # With i3 gone, i1 holds the one counted request: its window is 50
        # seconds from its first request. From the reply it would be 75.
        self.leaves(i3)
        latest = started + DOWNLOAD_WINDOW + 15
        while not i1.closed and time.time() < latest:
            time.sleep(0.05)
        assert i1.closed, "a reply that did not match gave the peer's other download a new window"
        assert time.time() - started > DOWNLOAD_WINDOW - 2, "the peer was dropped before the download window passed"
        self.peers.remove(i1)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        # i2's request ends one window after the block's first request. On a
        # window of its own it would stand to 94 seconds. The block is asked
        # for in full at the node's next turn to h, and i2 is passed over.
        while not self.asked_in_full([h, i2], below) and time.time() < latest:
            time.sleep(0.05)
        assert_equal([peer.name for peer in self.asked_in_full([h, i2], below)], ["h"])
        self.check_in_flight({h: [1]})
        self.check_not_scored([i2])
        h.send_and_ping(msg_witness_block(below))
        self.now_the_tip(below)
        self.check_in_flight({})

        # 10. Second requests for two blocks, one after the other. i2 holds
        # both; e9 and o1, which hold the first requests, leave.
        e1, e2, e3, e4, e5, e6, e7, e8, e9, e10 = self.extra
        self.deliver(i2)
        below, announce_below, answer_below = self.block_under_test()
        tx = self.spend()
        above = self.build_block([tx], prev=below.sha256, height=self.height + 1)
        announce_above = self.announcement(above)
        started = time.time()
        assert self.asked(e9, below, announce_below)
        assert self.asked(i2, below, announce_below)
        self.leaves(e9)
        time.sleep(max(0, started + LATER_BLOCK - time.time()))
        later = time.time()
        assert self.asked(o1, above, announce_above)
        assert self.asked(i2, above, announce_above)
        self.check_in_flight({i2: [1, 2], o1: [2]})
        self.leaves(o1)
        # The request for the lower block ends at 50 seconds, that for the
        # upper at 58. Measured from the lower request, i2's timer would drop
        # it at 50, with the upper request 42 seconds old. When a request
        # has ended the node asks i2, the one peer left that announced the
        # blocks, for the block in full.
        latest = later + DOWNLOAD_WINDOW + 15
        while not i2.closed and not self.asked_in_full([i2], above) and time.time() < latest:
            time.sleep(0.05)
        assert not i2.closed, "a peer holding two second requests was dropped at the timer of the earlier one"
        assert self.asked_in_full([i2], above), "the later of two second requests did not end at its block's window"
        assert time.time() - later > DOWNLOAD_WINDOW - 2, "the later request ended before its block's window"
        assert_equal(self.asked_in_full([i2], below), [i2])
        self.check_not_scored([i2])
        i2.send_and_ping(msg_witness_block(below))
        self.now_the_tip(below)
        i2.send_and_ping(msg_witness_block(above))
        self.now_the_tip(above)
        self.check_in_flight({})

        # 11. The timer for the next request does not move back. i2 holds
        # the first request for one block, the second for another at its
        # height and the first for a block on that one.
        side, announce_side, answer_side = self.block_under_test()
        below, announce_below, answer_below = self.block_under_test()
        tx = self.spend()
        above = self.build_block([tx], prev=below.sha256, height=self.height + 1)
        started = time.time()
        assert self.asked(i2, side, announce_side)
        assert self.asked(e10, below, announce_below)
        assert self.asked(i2, below, announce_below)
        assert self.asked(i2, above, self.announcement(above))
        self.check_in_flight({i2: [1, 1, 2], e10: [1]})
        self.leaves(e10)
        time.sleep(max(0, started + FIRST_RECEIVED - time.time()))
        i2.send_and_ping(answer_side)
        received = time.time()
        self.now_the_tip(side)
        self.check_in_flight({i2: [0, 1]})
        # The second request ends 50 seconds after its block's first. The
        # request for the block above it was made at the start, and its timer
        # runs from the first block's arrival: i2 is dropped at 60 seconds.
        # From that request's own time it would be dropped at 50.
        latest = received + DOWNLOAD_WINDOW + 10
        while not i2.closed and time.time() < latest:
            time.sleep(0.05)
        assert i2.closed, "a request that ended with nothing received gave the peer's next request a new window"
        assert time.time() - received > DOWNLOAD_WINDOW - 2, \
            "a request that ended with nothing received moved the timer of the peer's next request back"
        self.peers.remove(i2)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        self.check_in_flight({})

        # 12. A compact block that reads whole ends another peer's request.
        block, announce, answer = self.block_under_test()
        assert self.asked(e1, block, announce)
        whole = HeaderAndShortIDs()
        whole.initialize_from_block(block, prefill_list=[0, 1], use_witness=True)
        e2.send_and_ping(msg_cmpctblock(whole.to_p2p()))
        self.now_the_tip(block)
        self.check_in_flight({})
        self.check_not_scored([e1, e2])

        # 13. One transaction too many from the second requester. e2 took a
        # seat with the block above.
        block, announce, answer = self.block_under_test()
        assert self.asked(e1, block, announce)
        assert self.asked(e2, block, announce)
        e2.send_message(self.answer(block, [block.vtx[1], block.vtx[1]]))
        assert wait_until(lambda: e2.closed, timeout=10), \
            "a blocktxn reply with a transaction too many drew no score from the second requester"
        self.peers.remove(e2)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        self.check_in_flight({e1: [1]})
        self.check_not_scored([e1])
        e1.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight({})

        # 14. A block refused before it is stored, completed by the second
        # requester. Its transaction spends one output twice.
        self.deliver(e3)
        spendable = self.spendable.pop()
        twice = create_transaction(spendable, 0, b'', spendable.vout[0].nValue - 100000, ANYONE_CAN_SPEND)
        twice.vin.append(copy.deepcopy(twice.vin[0]))
        twice.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        for witness in twice.wit.vtxinwit:
            witness.scriptWitness.stack = [b'\x00']
        twice.rehash()
        refused = self.build_block([twice])
        announce = self.announcement(refused)
        assert self.asked(e4, refused, announce)
        assert self.asked(e3, refused, announce)
        self.check_in_flight({e4: [1], e3: [1]})
        e3.send_and_ping(self.answer(refused, [twice]))
        assert node.getbestblockhash() != refused.hash
        self.check_in_flight({e4: [1]})
        self.check_not_scored([e3, e4])
        # Both leave: no peer that stays has announced the block.
        self.leaves(e3)
        self.leaves(e4)

        # 15. Sixteen blocks in flight from e5, an announcer; it then
        # announces a block e6 holds the first request for.
        self.deliver(e5)
        block, announce, answer = self.block_under_test()
        assert self.asked(e6, block, announce)
        chain = [block]
        for n in range(1, BLOCKS_IN_TRANSIT_PER_PEER + 1):
            self.block_time += 1
            chain.append(self.build_block(prev=chain[-1].sha256, height=self.height + n))
        with mininode_lock:
            before = len(e5.block_requests)
        e5.send_and_ping(self.headers_for(chain))
        with mininode_lock:
            assert_equal(e5.block_requests[before:], [b.sha256 for b in chain[1:]])
        holders = {e6: [1], e5: list(range(2, BLOCKS_IN_TRANSIT_PER_PEER + 2))}
        self.check_in_flight(holders)
        assert not self.asked(e5, block, announce), "a peer with sixteen blocks in flight took a second request"
        self.check_in_flight(holders)
        e6.send_and_ping(answer)
        self.now_the_tip(block)
        for b in chain[1:]:
            e5.send_and_ping(msg_witness_block(b))
            self.now_the_tip(b)
        self.check_in_flight({})

        # 16. The stalling timer. e6 and e7 take seats; e8 will serve the
        # window; e1 will know a block past it.
        self.deliver(e6)
        self.deliver(e7)
        tx = self.spend()
        chain = [self.build_block([tx])]
        self.block_time += 1
        next_tx = self.spend()
        chain.append(self.build_block([next_tx], prev=chain[-1].sha256, height=self.height + 1))
        for n in range(2, BLOCK_DOWNLOAD_WINDOW + 1):
            self.block_time += 1
            chain.append(self.build_block(prev=chain[-1].sha256, height=self.height + n))
        first, second, past_window = chain[0], chain[1], chain[BLOCK_DOWNLOAD_WINDOW]
        assert self.asked(e6, first, self.announcement(first))
        assert self.asked(e7, first, self.announcement(first))
        # e8 announces the 1,025 by headers and sends each block it is asked
        # for but the second.
        with mininode_lock:
            e8.serving = dict((b.sha256, b) for b in chain[2:])
        e8.send_and_ping(self.headers_for(chain))

        def window_served():
            with mininode_lock:
                return chain[BLOCK_DOWNLOAD_WINDOW - 1].sha256 in e8.block_requests
        assert wait_until(window_served, timeout=120), "the node did not ask for the blocks of its download window"
        assert e8.sync_with_ping(), "e8: no pong"
        with mininode_lock:
            assert_equal(e8.block_requests.count(second.sha256), 1)
            assert past_window.sha256 not in e8.block_requests
        assert self.asked(e6, second, self.announcement(second))
        self.check_in_flight({e6: [1, 2], e7: [1], e8: [2]})
        assert_equal(node.getblockcount(), self.height)
        # e1 has a block past the window and nothing in flight: the node
        # cannot ask it for anything, and times the peer it waits for.
        e1.send_and_ping(msg_inv([CInv(2, past_window.sha256)]))
        time.sleep(0.7 * STALLING_TIMEOUT)
        malleated = copy.deepcopy(next_tx)
        malleated.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']
        malleated.rehash()
        e6.send_message(self.answer(second, [malleated]))
        replied = time.time()
        # From the reply the 2 seconds would end 2 seconds after it.
        latest = replied + 0.8 * STALLING_TIMEOUT
        while not e6.closed and time.time() < latest:
            time.sleep(0.02)
        assert e6.closed, "the peer with the block's oldest request was not dropped 2 seconds into the stall"
        assert not e7.closed, "the peer with the block's newest request was timed for the stall"
        self.peers.remove(e6)
        # The node would time e7 next.
        self.leaves(e7)
        self.leaves(e8)
        assert_equal(node.getblockcount(), self.height)

        # 17. The last peer leaves and the node is up.
        self.check_not_scored(self.peers)
        for peer in list(self.peers):
            self.leaves(peer)
        assert_equal(node.getpeerinfo(), [])
        assert_equal(node.getblockcount(), self.height)


if __name__ == '__main__':
    ParallelCompactBlocksLimitsTest().main()
