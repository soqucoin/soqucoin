#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# What a second or a third request for a block is held to. The companion of
# p2p-compactblocks-parallel.py, which covers who is asked.
#
# One node. It opened the connections to the peers named o and so, so it
# counts them as outbound; the others connected to it. A block under test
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
# 8. Three peers hold one block's requests and none answers. All three are
#    dropped when one download window has passed (50 seconds on regtest), not
#    later; another peer then completes the block.
# 9. A peer holds the second request for one block and then the first for
#    the next. Its reply for the former does not match. The window of the
#    latter keeps its start: the peer is dropped 50 seconds after its first
#    request.
# 10. When the last peer has left, the node is up: it checks its download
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
from test_framework.mininode import (BlockTransactions, CBlockHeader, CTxInWitness, HeaderAndShortIDs, NetworkThread,
                                     NodeConn, P2PHeaderAndShortWitnessIDs, PrefilledTransaction, SingleNodeConnCB,
                                     mininode_lock, mininode_socket_map, msg_cmpctblock, msg_headers, msg_sendcmpct,
                                     msg_version, msg_witness_block, msg_witness_blocktxn, wait_until, NODE_NETWORK,
                                     NODE_WITNESS, asyncore)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, create_transaction
from test_framework.script import CScript, OP_12

COINBASE_MATURITY = 60
BLOCKS_UNDER_TEST = 20
# max(the block spacing, 10 seconds) times 5 (net_processing.cpp, SendMessages).
DOWNLOAD_WINDOW = 50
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
        self.o1 = Peer("o1")
        self.inbound = [Peer("i%d" % n) for n in range(1, 6)]
        # For each order of leaving: an outbound peer and two inbound.
        self.leaving = [(Peer("so%d" % n), Peer("sf%d" % n), Peer("st%d" % n)) for n in range(len(ORDERS))]
        outbound = [self.o1] + [trio[0] for trio in self.leaving]
        inbound = self.inbound + [peer for trio in self.leaving for peer in trio[1:]]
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

        # 8. Three requests for one block, none answered.
        self.deliver(o1)
        self.deliver(i2)
        block, announce, answer = self.block_under_test()
        started = time.time()
        holders = [i5, o1, i2]
        for peer in holders:
            assert self.asked(peer, block, announce), "%s was not asked" % peer.name
        self.check_in_flight(dict((peer, [1]) for peer in holders))

        def dropped():
            with mininode_lock:
                return [peer for peer in holders if peer.closed]
        # A request counted beside the first would add half a window to
        # the others' timers: 75 seconds or more.
        latest = started + DOWNLOAD_WINDOW + 20
        while not dropped() and time.time() < latest:
            time.sleep(0.05)
        assert dropped(), "no peer was dropped for the block"
        assert time.time() - started > DOWNLOAD_WINDOW - 2, "a peer was dropped before the download window passed"
        while len(dropped()) < 3 and time.time() < latest:
            time.sleep(0.05)
        assert len(dropped()) == 3, \
            "requests for one block were held past one download window: dropped %s" % [p.name for p in dropped()]
        for peer in holders:
            self.peers.remove(peer)
        assert wait_until(lambda: len(node.getpeerinfo()) == len(self.peers), timeout=10)
        assert node.getbestblockhash() != block.hash
        assert self.asked(i1, block, announce)
        i1.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight({})

        # 9. A reply that does not match starts no new window. i1 holds the
        # second request for one block, then the first request for the next.
        below, announce_below, answer_below = self.block_under_test()
        tx = self.spend()
        above = self.build_block([tx], prev=below.sha256, height=self.height + 1)
        started = time.time()
        assert self.asked(i3, below, announce_below)
        assert self.asked(i1, below, announce_below)
        assert self.asked(i1, above, self.announcement(above))
        self.check_in_flight({i3: [1], i1: [1, 2]})
        time.sleep(DOWNLOAD_WINDOW // 2)
        malleated = copy.deepcopy(below.vtx[1])
        malleated.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']
        malleated.rehash()
        assert not self.asked(i1, below, self.answer(below, [malleated]))
        self.check_in_flight({i3: [1], i1: [2]})
        self.check_not_scored([i1, i3])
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

        # 10. The last peer leaves and the node is up.
        self.check_not_scored(self.peers)
        for peer in list(self.peers):
            self.leaves(peer)
        assert_equal(node.getpeerinfo(), [])
        assert_equal(node.getblockcount(), self.height)


if __name__ == '__main__':
    ParallelCompactBlocksLimitsTest().main()
