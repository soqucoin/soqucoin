#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.mininode import (
    CBlockHeader,
    HeaderAndShortIDs,
    NODE_NETWORK,
    NODE_WITNESS,
    NetworkThread,
    NodeConn,
    SingleNodeConnCB,
    ToHex,
    msg_block,
    msg_cmpctblock,
    msg_headers,
    uint256_from_compact,
    wait_until,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    JSONRPCException,
    assert_equal,
    connect_nodes,
    p2p_port,
    start_node,
    stop_node,
    sync_blocks,
)
from test_framework.blocktools import create_block, create_coinbase
import time

'''
Out of initial block download a node stores headers new to its block index
only when the chain work at the last of them is at least its tip's. On
regtest every header carries the same work, so a branch's work is its fork
height plus its length.

1. The attack. 201 headers on a block five below the tip, each alone: 67 by
   headers messages, 67 by compact blocks, 67 by blocks nobody asked for. None
   is stored, the peer keeps a score of 0, and getblockchaininfo and
   getpeerinfo count 201 declined headers.
2. A batch whose last header claims the missing work in its target and has a
   hash above that target stores nothing and scores 50.
3. The race. A block at the tip's height on the tip's parent has the tip's
   work: its header is stored and its block fetched, and a block on it takes
   the tip.
4. A branch from ten below the tip, twelve headers in one message: stored,
   fetched, and the node reorganises to it.
5. A branch from twelve below the tip announced one header at a time. Each
   announcement after the first does not connect, the node asks for headers,
   and the answer is the branch so far: declined while it ends below the tip,
   stored whole when it reaches the tip's work. Eleven announcements in a row
   do not connect and the peer still has a score of 0.
6. A peer whose two headers were declined announces the eight blocks it
   built on them, the most a headers announcement carries. They do not
   connect, so the node asks for headers with no score, stores the branch
   the answer carries and reorganises to it.
7. Local RPC and reindex are exempt: submitblock stores a block on a block
   five below the tip, and it is still known after -reindex.
8. A new node syncs more than one batch of 2,000 headers. Restarted with a
   clock 25 hours later it is in initial block download again and stores a
   side header; once it has caught up it declines the next one.

With --horizon every node runs with -maxreorgdepth=288 and parts 7 and 8,
which the horizon does not touch, are left out.
'''


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.getheaders_count = 0
        self.reply = None     # blocks whose headers answer a getheaders
        self.blocks = {}      # blocks served on getdata, by hash
        self.requested = []

    def on_getheaders(self, conn, message):
        if self.reply is not None:
            reply = msg_headers()
            reply.headers = [CBlockHeader(b) for b in self.reply]
            conn.send_message(reply)
        self.getheaders_count += 1

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requested.append(inv.hash)
            if inv.hash in self.blocks:
                conn.send_message(msg_block(self.blocks[inv.hash]))

    def send_headers(self, blocks):
        message = msg_headers()
        message.headers = [CBlockHeader(b) for b in blocks]
        self.send_message(message)


class HeadersWorkBoundTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_option("--horizon", dest="horizon", default=False, action="store_true",
                          help="run with -maxreorgdepth=288, without the reindex and two-node parts")

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.network_thread = None
        self.salt = 0

    def node_args(self):
        args = ["-debug=net"]
        if self.options.horizon:
            args.append("-maxreorgdepth=288")
        return args

    def setup_network(self, split=False):
        # The second node starts in part 7.
        self.nodes = [start_node(0, self.options.tmpdir, self.node_args())]
        self.is_network_split = False

    def connect_peer(self, i):
        peer = Peer()
        conn = NodeConn('127.0.0.1', p2p_port(i), self.nodes[i], peer, services=NODE_NETWORK | NODE_WITNESS)
        peer.add_connection(conn)
        if self.network_thread is None or not self.network_thread.is_alive():
            self.network_thread = NetworkThread()
            self.network_thread.start()
        peer.wait_for_verack()
        return peer

    def peer_info(self, node, peer):
        port = peer.connection.socket.getsockname()[1]
        for info in node.getpeerinfo():
            if info['addr'].endswith(':%d' % port):
                return info
        raise AssertionError("the node does not list the peer")

    def known(self, node, block):
        try:
            node.getblockheader('%064x' % block.sha256)
            return True
        except JSONRPCException:
            return False

    def side_blocks(self, node, depth, count):
        '''count blocks, each alone on the block depth below the tip'''
        height = node.getblockcount() - depth
        parent = node.getblockhash(height)
        parent_time = node.getblockheader(parent)['time']
        blocks = []
        for i in range(count):
            self.salt += 1
            block = create_block(int(parent, 16), create_coinbase(height + 1), parent_time + self.salt)
            block.solve()
            blocks.append(block)
        return blocks

    def branch(self, node, depth, length):
        '''a chain of length blocks on the block depth below the tip'''
        blocks = self.side_blocks(node, depth, 1)
        height = node.getblockcount() - depth + 1
        while len(blocks) < length:
            height += 1
            block = create_block(blocks[-1].sha256, create_coinbase(height), blocks[-1].nTime + 1)
            block.solve()
            blocks.append(block)
        return blocks

    def test_attack(self, node, peer):
        tips = len(node.getchaintips())
        blocks = self.side_blocks(node, 5, 201)
        for block in blocks[:67]:
            peer.send_headers([block])
        for block in blocks[67:134]:
            compact = HeaderAndShortIDs()
            compact.initialize_from_block(block)
            peer.send_message(msg_cmpctblock(compact.to_p2p()))
        for block in blocks[134:]:
            peer.send_message(msg_block(block))
        assert peer.sync_with_ping()

        assert_equal(len(node.getchaintips()), tips)
        for block in blocks:
            assert not self.known(node, block)
        info = self.peer_info(node, peer)
        assert_equal(info['banscore'], 0)
        assert_equal(info['headers_declined'], 201)
        assert_equal(node.getblockchaininfo()['headers_declined'], 201)

    def test_false_claim(self, node):
        peer = self.connect_peer(0)
        tips = len(node.getchaintips())
        blocks = self.branch(node, 5, 4)
        blocks[3].nBits = 0x1e0fffff
        blocks[3].rehash()
        # Its hash must be above the target it claims.
        while blocks[3].scrypt256 <= uint256_from_compact(blocks[3].nBits):
            blocks[3].nNonce += 1
            blocks[3].rehash()
        peer.send_headers(blocks)
        assert peer.sync_with_ping()

        assert_equal(len(node.getchaintips()), tips)
        for block in blocks:
            assert not self.known(node, block)
        info = self.peer_info(node, peer)
        assert_equal(info['banscore'], 50)
        assert_equal(info['headers_declined'], 0)

    def test_race(self, node, peer):
        height = node.getblockcount()
        rival = self.side_blocks(node, 1, 1)[0]
        peer.blocks[rival.sha256] = rival
        peer.send_headers([rival])
        assert peer.sync_with_ping()
        assert self.known(node, rival)
        assert wait_until(lambda: rival.sha256 in peer.requested, timeout=30)

        extension = create_block(rival.sha256, create_coinbase(height + 1), rival.nTime + 1)
        extension.solve()
        peer.blocks[extension.sha256] = extension
        peer.send_headers([extension])
        assert wait_until(lambda: node.getbestblockhash() == extension.hash, timeout=30)

    def test_branch_in_one_batch(self, node, peer):
        blocks = self.branch(node, 10, 12)
        for block in blocks:
            peer.blocks[block.sha256] = block
        peer.send_headers(blocks)
        assert wait_until(lambda: node.getbestblockhash() == blocks[-1].hash, timeout=60)

    def test_branch_one_header_at_a_time(self, node):
        peer = self.connect_peer(0)
        # The node's own first request for headers gets no answer.
        assert wait_until(lambda: peer.getheaders_count > 0, timeout=30)
        blocks = self.branch(node, 12, 14)
        for block in blocks:
            peer.blocks[block.sha256] = block
        for k in range(1, 15):
            peer.reply = blocks[:k]
            asked = peer.getheaders_count
            peer.send_headers([blocks[k - 1]])
            if 2 <= k <= 12:
                # Its parent is not stored: the node asks, and the answer is
                # the branch up to this header.
                assert wait_until(lambda: peer.getheaders_count > asked, timeout=30)
            assert peer.sync_with_ping()
        assert wait_until(lambda: node.getbestblockhash() == blocks[-1].hash, timeout=60)

        info = self.peer_info(node, peer)
        assert_equal(info['banscore'], 0)
        # The first header alone, then the answers of 2 to 11 headers.
        assert_equal(info['headers_declined'], 1 + sum(range(2, 12)))

    def test_announcement_of_eight(self, node):
        peer = self.connect_peer(0)
        assert wait_until(lambda: peer.getheaders_count > 0, timeout=30)
        blocks = self.branch(node, 5, 10)
        for block in blocks:
            peer.blocks[block.sha256] = block
        # Two headers below the tip: declined. The peer takes them as sent.
        peer.send_headers(blocks[:2])
        assert peer.sync_with_ping()
        assert not self.known(node, blocks[1])

        peer.reply = blocks
        asked = peer.getheaders_count
        peer.send_headers(blocks[2:])
        assert wait_until(lambda: peer.getheaders_count > asked, timeout=30)
        assert wait_until(lambda: node.getbestblockhash() == blocks[-1].hash, timeout=60)

        info = self.peer_info(node, peer)
        assert_equal(info['banscore'], 0)
        assert_equal(info['headers_declined'], 2)

    def test_exemptions(self):
        node = self.nodes[0]
        side = self.side_blocks(node, 5, 1)[0]
        declined = node.getblockchaininfo()['headers_declined']
        node.submitblock(ToHex(side))
        assert self.known(node, side)
        assert_equal(node.getblockchaininfo()['headers_declined'], declined)

        best = node.getbestblockhash()
        stop_node(node, 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args() + ["-reindex"])
        node = self.nodes[0]
        assert wait_until(lambda: node.getbestblockhash() == best, timeout=120)
        assert self.known(node, side)

    def test_sync_and_restart(self):
        node0 = self.nodes[0]
        for i in range(7):
            node0.generate(300)
        self.nodes.append(start_node(1, self.options.tmpdir, self.node_args()))
        connect_nodes(self.nodes[1], 0)
        sync_blocks(self.nodes, timeout=600)
        assert_equal(self.nodes[1].getblockchaininfo()['headers_declined'], 0)

        later = int(time.time()) + 25 * 60 * 60
        stop_node(self.nodes[1], 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args() + ["-mocktime=%d" % later])
        node1 = self.nodes[1]
        assert node1.getblockchaininfo()['initialblockdownload']
        peer = self.connect_peer(1)
        stored = self.side_blocks(node1, 5, 1)[0]
        peer.send_headers([stored])
        assert peer.sync_with_ping()
        assert self.known(node1, stored)
        assert_equal(node1.getblockchaininfo()['headers_declined'], 0)

        # The node's headers sync is with the silent peer, so the next block
        # reaches it as an announcement from the node it connects to.
        node0.setmocktime(later)
        connect_nodes(node1, 0)
        node0.generate(1)
        sync_blocks(self.nodes, timeout=120)
        assert not node1.getblockchaininfo()['initialblockdownload']
        declined = self.side_blocks(node1, 5, 1)[0]
        peer.send_headers([declined])
        assert peer.sync_with_ping()
        assert not self.known(node1, declined)
        assert_equal(node1.getblockchaininfo()['headers_declined'], 1)
        assert_equal(self.peer_info(node1, peer)['headers_declined'], 1)

    def run_test(self):
        node = self.nodes[0]
        node.generate(30)
        assert not node.getblockchaininfo()['initialblockdownload']
        peer = self.connect_peer(0)

        self.test_attack(node, peer)
        self.test_false_claim(node)
        self.test_race(node, peer)
        self.test_branch_in_one_batch(node, peer)
        self.test_branch_one_header_at_a_time(node)
        self.test_announcement_of_eight(node)
        if not self.options.horizon:
            self.test_exemptions()
            self.test_sync_and_restart()


if __name__ == '__main__':
    HeadersWorkBoundTest().main()
