#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A blocktxn reply whose transaction carries another witness leaves the block
# fetchable from another peer. The reply has the transaction ids the header
# commits to, so the merkle root matches; the witness commitment does not.
#
# One node and two peers. The first peer announces a block by cmpctblock and
# the node asks it for the one transaction it lacks. The second peer announces
# the same block by headers. The first peer answers with the transaction under
# another witness, and from then on sends the announcement again and gives the
# same answer to every request for the transaction.
#
# Covered: the node asks the first peer for the transaction once, however
# often the announcement comes; the copy does not reach block validation; the
# block stays in flight from the first peer on the timer of its first request,
# so the node drops that peer when the download window ends (50 seconds on
# regtest), asks the second peer for the block and makes it the tip.
#

import copy
import os
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (BlockTransactions, CBlockHeader, CTxInWitness, HeaderAndShortIDs,
                                     NetworkThread, NodeConn, SingleNodeConnCB, mininode_lock, msg_cmpctblock,
                                     msg_headers, msg_sendcmpct, msg_witness_block, msg_witness_blocktxn,
                                     wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, create_transaction
from test_framework.script import CScript, OP_12

COINBASE_MATURITY = 60
# max(the block spacing, 10 seconds) times 5 (net_processing.cpp, SendMessages).
DOWNLOAD_WINDOW = 50

# An output a test can spend without a signature: a witness program of a
# version no rule assigns is anyone-can-spend by consensus. The spending
# input's last witness item begins 0x00, as the last item of every input must.
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.closed = False
        self.block_txn_requests = []
        self.requested = []

    def on_inv(self, conn, message):
        pass

    def on_close(self, conn):
        self.closed = True

    def on_getblocktxn(self, conn, message):
        self.block_txn_requests.append(message.block_txn_request)

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requested.append(inv.hash)

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)


class BlockTxnWitnessTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-bind=127.0.0.1", "-debug=net"]])
        self.first = Peer()
        self.second = Peer()
        for peer in (self.first, self.second):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in (self.first, self.second):
            peer.wait_for_verack()
            sendcmpct = msg_sendcmpct()
            sendcmpct.version = 2
            sendcmpct.announce = False
            peer.send_and_ping(sendcmpct)

    def build_block(self, txs=()):
        coinbase = create_coinbase(self.height + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.rehash()
        block = create_block(self.tip, coinbase, self.block_time)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def log_lines(self, text):
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "debug.log"), encoding="utf8") as log:
            return [line for line in log if text in line]

    def run_test(self):
        node = self.nodes[0]
        first, second = self.first, self.second
        self.tip = int(node.getbestblockhash(), 16)
        self.height = 0
        # Block times run ahead of the clock, inside the two hours a node
        # allows, so the tip stays recent enough for the node to fetch a new
        # block from its announcer.
        self.block_time = int(time.time()) + 600

        spendable = None
        for i in range(COINBASE_MATURITY + 1):
            block = self.build_block()
            assert_equal(node.submitblock(bytes_to_hex_str(block.serialize(with_witness=True))), None)
            self.tip = block.sha256
            self.height += 1
            self.block_time += 1
            if spendable is None:
                spendable = block.vtx[0]

        tx = create_transaction(spendable, 0, b'', spendable.vout[0].nValue - 100000, ANYONE_CAN_SPEND)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00']
        tx.rehash()
        block = self.build_block([tx])

        # The same transaction id under another witness.
        malleated = copy.deepcopy(tx)
        malleated.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']
        malleated.rehash()
        assert_equal(malleated.sha256, tx.sha256)
        assert malleated.calc_sha256(with_witness=True) != tx.calc_sha256(with_witness=True)

        announcement = HeaderAndShortIDs()
        announcement.initialize_from_block(block, use_witness=True)
        announce = msg_cmpctblock(announcement.to_p2p())
        answer = msg_witness_blocktxn()
        answer.block_transactions = BlockTransactions(block.sha256, [malleated])

        started = time.time()
        first.send_and_ping(announce)
        with mininode_lock:
            assert_equal(len(first.block_txn_requests), 1)
            assert_equal(first.block_txn_requests[0].to_absolute(), [1])

        # The second peer has the block too. It is in flight from the first
        # peer, so the node does not ask the second for it.
        headers = msg_headers()
        headers.headers = [CBlockHeader(block)]
        second.send_and_ping(headers)
        with mininode_lock:
            assert_equal(second.requested, [])

        first.send_and_ping(answer)
        assert node.getbestblockhash() != block.hash

        # The first peer keeps the announcement and the answer coming until
        # the node asks the second peer for the block.
        answered = 1
        deadline = started + DOWNLOAD_WINDOW + 40
        while time.time() < deadline:
            with mininode_lock:
                if second.requested or first.closed:
                    break
                pending = len(first.block_txn_requests) - answered
            try:
                if pending > 0:
                    first.send_message(answer)
                    answered += 1
                else:
                    first.send_message(announce)
            except IOError:
                # The node closed the connection since the check above.
                break
            time.sleep(0.5)

        assert wait_until(lambda: second.requested, timeout=10), \
            "the node did not ask the second peer for the block: the first peer still holds the download"
        waited = time.time() - started
        with mininode_lock:
            assert_equal(second.requested, [block.sha256])
            assert first.closed, "the node asked the second peer and kept the first"
        # The first request's timer ran through. A window that started again
        # at a later announcement ends past twice the window.
        assert waited < DOWNLOAD_WINDOW + 40, "the node took %d seconds to drop the first peer" % waited

        second.send_and_ping(msg_witness_block(block))
        assert_equal(node.getbestblockhash(), block.hash)

        # One request for the transaction, and no validation of the copy.
        with mininode_lock:
            assert_equal(len(first.block_txn_requests), 1)
        assert_equal(self.log_lines("bad-witness-merkle-match"), [])
        assert_equal(len(self.log_lines("Timeout downloading block %s" % block.hash)), 1)


if __name__ == '__main__':
    BlockTxnWitnessTest().main()
