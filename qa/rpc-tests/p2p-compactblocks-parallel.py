#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A block that one peer announced by cmpctblock and has not completed is
# completed from another peer's compact block.
#
# One node and five peers. The node opened the connections to two of them (o1
# and o2), so it counts them as outbound; three connected to it (i1, i2, i3).
# The node asks a peer whose block became the tip to announce by cmpctblock
# (sendcmpct with announce set) and keeps the last three such peers. Every
# block under test carries one transaction the node does not have, so the node
# needs a getblocktxn round to complete it. The requests the node holds are
# read from getpeerinfo (inflight) at each step.
#
# Covered:
# 1. Two outbound peers, both asked to announce. The first announces and does
#    not answer. The node asks the second for the transaction at its
#    announcement, and the second peer's answer makes the block the tip
#    within seconds. An answer the first peer sends afterwards changes nothing.
# 2. At most three peers are asked for one block: a fourth announcement draws
#    no request, although its sender is outbound and asked to announce.
# 3. After the first request, only a peer the node asked to announce is asked;
#    and while no outbound peer holds a request, the third request is kept for
#    an outbound peer. A peer that is not asked holds no request.
# 4. Once an outbound peer holds a request, an inbound peer takes the third,
#    and the first peer's request stays its own: its answer completes the block.
# 5. A completed block ends every request for it, so no peer is left to be
#    disconnected when a download window passes; no peer is scored.
# 6. A peer that disconnects takes its own request with it and no other: the
#    second peer's answer still completes the block.
#

import logging
import socket
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
# asyncore is taken from mininode. Imported here by name, Python 3.10 and 3.11
# write a deprecation warning to stderr, and the test runner fails a test that
# writes there.
from test_framework.mininode import (BlockTransactions, CTxInWitness, HeaderAndShortIDs, NetworkThread, NodeConn,
                                     SingleNodeConnCB, mininode_lock, mininode_socket_map, msg_cmpctblock,
                                     msg_sendcmpct, msg_version, msg_witness_block, msg_witness_blocktxn,
                                     wait_until, NODE_NETWORK, NODE_WITNESS, asyncore)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, create_transaction
from test_framework.script import CScript, OP_12

COINBASE_MATURITY = 60
# The longest a block may take from its first announcement to the tip, in
# seconds. The time measured holds two RPC calls and three ping round trips;
# the download window the first peer could hold the block for is 50 seconds.
COMPLETED_WITHIN = 20
BLOCKS_UNDER_TEST = 5

# An output a test can spend without a signature: a witness program of a
# version no rule assigns is anyone-can-spend by consensus. The spending
# input's last witness item begins 0x00, as the last item of every input must.
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])


class Peer(SingleNodeConnCB):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self.closed = False
        # Whether the node asked this peer to announce by cmpctblock.
        self.asked_to_announce = False
        self.block_txn_requests = []

    def on_inv(self, conn, message):
        pass

    def on_close(self, conn):
        self.closed = True

    def on_sendcmpct(self, conn, message):
        if message.version == 2:
            self.asked_to_announce = bool(message.announce)

    def on_getblocktxn(self, conn, message):
        self.block_txn_requests.append(message.block_txn_request)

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


def dialled_by(node, callback):
    """Has the node open a connection to a local socket and returns the peer's end."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(30)
    node.addnode("127.0.0.1:%d" % listener.getsockname()[1], "onetry")
    sock, _ = listener.accept()
    listener.close()
    return DialledConn(sock, node, callback, NODE_NETWORK | NODE_WITNESS)


class ParallelCompactBlocksTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-bind=127.0.0.1", "-debug=net"]])
        node = self.nodes[0]
        self.o1, self.o2 = Peer("o1"), Peer("o2")
        self.i1, self.i2, self.i3 = Peer("i1"), Peer("i2"), Peer("i3")
        self.peers = [self.o1, self.o2, self.i1, self.i2, self.i3]
        for peer in (self.o1, self.o2):
            peer.add_connection(dialled_by(node, peer))
        for peer in (self.i1, self.i2, self.i3):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), node, peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()
            sendcmpct = msg_sendcmpct()
            sendcmpct.version = 2
            sendcmpct.announce = False
            peer.send_and_ping(sendcmpct)
        # The node lists its peers in the order they connected.
        assert_equal([p['inbound'] for p in node.getpeerinfo()], [False, False, True, True, True])

    def build_block(self, txs=()):
        coinbase = create_coinbase(self.height + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.rehash()
        block = create_block(self.tip, coinbase, self.block_time)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def now_the_tip(self, block):
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)
        self.tip = block.sha256
        self.height += 1
        self.block_time += 1

    def deliver(self, peer, announcers):
        """The peer sends a block that becomes the tip; the node then keeps the named announcers."""
        block = self.build_block()
        peer.send_and_ping(msg_witness_block(block))
        self.now_the_tip(block)
        self.check_announcers(announcers)

    def check_announcers(self, announcers):
        def as_expected():
            with mininode_lock:
                return all(peer.asked_to_announce == (peer in announcers) for peer in self.peers)
        assert wait_until(as_expected, timeout=10), \
            "asked to announce: %s" % [peer.name for peer in self.peers if peer.asked_to_announce]

    def block_under_test(self):
        """A block with one transaction the node does not have, its announcement and the answer."""
        spendable = self.spendable.pop()
        tx = create_transaction(spendable, 0, b'', spendable.vout[0].nValue - 100000, ANYONE_CAN_SPEND)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00']
        tx.rehash()
        block = self.build_block([tx])
        announcement = HeaderAndShortIDs()
        announcement.initialize_from_block(block, use_witness=True)
        answer = msg_witness_blocktxn()
        answer.block_transactions = BlockTransactions(block.sha256, [tx])
        return block, msg_cmpctblock(announcement.to_p2p()), answer

    def asked(self, peer, block, announce):
        """The peer announces the block. Returns whether the node asked it for the transaction."""
        with mininode_lock:
            before = len(peer.block_txn_requests)
        peer.send_and_ping(announce)
        with mininode_lock:
            requests = peer.block_txn_requests[before:]
        assert len(requests) <= 1, "%s: %d requests for one announcement" % (peer.name, len(requests))
        for request in requests:
            assert_equal(request.blockhash, block.sha256)
            assert_equal(request.to_absolute(), [1])
        assert self.nodes[0].getbestblockhash() != block.hash
        return len(requests) == 1

    def check_in_flight(self, holders):
        """The named peers each hold a request for the next block, and no peer holds another."""
        # The node lists its peers in the order they connected.
        held = [p['inflight'] for p in self.nodes[0].getpeerinfo()]
        assert_equal(held, [[self.height + 1] if peer in holders else [] for peer in self.peers])

    def run_test(self):
        node = self.nodes[0]
        o1, o2, i1, i2, i3 = self.peers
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

        self.deliver(o1, [o1])
        self.deliver(o2, [o1, o2])

        # 1. The second peer's compact block completes the block.
        block, announce, answer = self.block_under_test()
        started = time.time()
        assert self.asked(o1, block, announce)
        self.check_in_flight([o1])
        assert self.asked(o2, block, announce), \
            "the node did not ask the second peer for the transaction: the first peer holds the download"
        self.check_in_flight([o1, o2])
        o2.send_and_ping(answer)
        took = time.time() - started
        self.now_the_tip(block)
        assert took < COMPLETED_WITHIN, "the block took %.1f seconds" % took
        self.check_in_flight([])
        o1.send_and_ping(answer)
        self.check_announcers([o1, o2])

        # 2. Three requests for one block and no fourth.
        self.deliver(i1, [o1, o2, i1])
        block, announce, answer = self.block_under_test()
        assert self.asked(i3, block, announce)
        assert self.asked(i1, block, announce)
        assert self.asked(o1, block, announce)
        assert not self.asked(o2, block, announce), "a fourth peer was asked for the transaction"
        self.check_in_flight([i3, i1, o1])
        i1.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight([])

        # 3. Only an announcer is asked after the first request, and the
        # third request waits for an outbound peer.
        self.deliver(i2, [o2, i1, i2])
        block, announce, answer = self.block_under_test()
        assert self.asked(i3, block, announce)
        assert not self.asked(o1, block, announce), "a peer the node had not asked to announce was asked"
        assert self.asked(i1, block, announce)
        assert not self.asked(i2, block, announce), "an inbound peer took the request kept for an outbound peer"
        self.check_in_flight([i3, i1])
        assert self.asked(o2, block, announce)
        self.check_in_flight([i3, i1, o2])
        o2.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight([])

        # 4. With an outbound peer's request in flight, an inbound peer takes
        # the third. The first peer answers last.
        self.check_announcers([o2, i1, i2])
        block, announce, answer = self.block_under_test()
        assert self.asked(o1, block, announce)
        assert self.asked(i1, block, announce)
        assert self.asked(i2, block, announce)
        self.check_in_flight([o1, i1, i2])
        o1.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight([])

        # 5. Nobody was dropped or scored.
        for peer in self.peers:
            assert peer.sync_with_ping(), "%s: no pong" % peer.name
        with mininode_lock:
            assert_equal([peer.name for peer in self.peers if peer.closed], [])
        assert_equal([p['banscore'] for p in node.getpeerinfo()], [0] * 5)

        # 6. The first of two peers with a request disconnects. The block of
        # step 4 came from o1, which took the place of i1 among the announcers.
        self.check_announcers([o2, i2, o1])
        block, announce, answer = self.block_under_test()
        assert self.asked(i3, block, announce)
        assert self.asked(i2, block, announce)
        self.check_in_flight([i3, i2])
        i3.connection.disconnect = True
        assert wait_until(lambda: len(node.getpeerinfo()) == 4, timeout=10)
        self.peers.remove(i3)
        self.check_in_flight([i2])
        i2.send_and_ping(answer)
        self.now_the_tip(block)
        self.check_in_flight([])


if __name__ == '__main__':
    ParallelCompactBlocksTest().main()
