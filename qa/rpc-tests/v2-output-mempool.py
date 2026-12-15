#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The mempool and an output of witness version 2. A block that creates one is
# refused, so the mempool refuses a transaction with one: the node's own
# template is then never a block its own rule refuses. Where standardness is
# required the standardness rule already refuses the output. Where it is not
# (testnet, regtest) the mempool gives the block rule's reason, with no score
# for the sender.
#
# Two nodes that are not connected. The first runs as regtest does, without
# standardness. The second runs with -acceptnonstdtxn=0, as mainnet does.
#
# Covered, for the 34-byte form and three other encodings:
# - the first node refuses the transaction from sendrawtransaction and from
#   testmempoolaccept with 16: bad-txns-witness-version-not-active, and the
#   second with 64: scriptpubkey, the verdict it gave before;
# - a peer that sends each, and then twelve more, gets a reject for each one,
#   stays connected and keeps a ban score of 0, on both nodes;
# - after the refusals getblocktemplate answers and generate mines a block
#   that holds an ordinary transaction sent after them;
# - a mempool.dat written by hand with such a transaction and an ordinary one
#   is read at the start: the ordinary one returns, the other is dropped, and
#   the next block is mined.
#

import hashlib
import os
import struct
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc, bytes_to_hex_str, p2p_port, start_node,
                                 start_nodes, stop_node)
from test_framework.mininode import (COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, NetworkThread,
                                     NodeConn, SingleNodeConnCB, mininode_lock, msg_witness_tx, wait_until,
                                     NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_1, OP_2, OP_6

COMMITTED = b'\x51'
TRAILER = b'\x00' + b'\x11' * 1312
V6_OUTPUT = CScript([OP_6, hashlib.sha256(COMMITTED).digest()])
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
VALUE = 10 * COIN
FEE = COIN
REASON = 'bad-txns-witness-version-not-active'
# More than the ten refusals with no score that a peer may send for script
# failures: this refusal is not one of them.
MORE = 12

V2_OUTPUTS = [
    ("OP_2 <32>, 34 bytes", CScript([OP_2, b'\x42' * 32])),
    ("OP_2 <20>", CScript([OP_2, b'\x42' * 20])),
    ("OP_2 <40>", CScript([OP_2, b'\x42' * 40])),
    ("OP_2 OP_PUSHDATA1 <32>", CScript(bytes([OP_2, 0x4c, 32]) + b'\x42' * 32)),
]


def spend(funding, n, output):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xffffffff))
    tx.vout.append(CTxOut(funding.vout[n].nValue - FEE, output))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [COMMITTED, TRAILER]
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


def tx_hex(tx):
    return bytes_to_hex_str(tx.serialize_with_witness())


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.rejects = []
        self.closed = False

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

    def on_close(self, conn):
        self.closed = True

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def send_and_wait(self, tx):
        with mininode_lock:
            before = len(self.rejects)
        self.send_message(msg_witness_tx(tx))
        assert wait_until(lambda: len(self.rejects) > before or self.closed, timeout=60), "the node gave no answer"


class V2OutputMempoolTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        self.args = [["-bind=127.0.0.1", "-par=1"], ["-bind=127.0.0.1", "-par=1", "-acceptnonstdtxn=0"]]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, self.args)
        self.peers = [Peer(), Peer()]
        for i, peer in enumerate(self.peers):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(i), self.nodes[i], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()

    def mine(self, blocks):
        node, other = self.nodes
        hashes = node.generate(blocks)
        for block_hash in hashes:
            assert_equal(other.submitblock(node.getblock(block_hash, False)), None)
        assert_equal(other.getbestblockhash(), node.getbestblockhash())
        return hashes

    def check_refused(self, i, sent, code, reason):
        peer = self.peers[i]
        peer.sync_with_ping()
        with mininode_lock:
            assert not peer.closed, "node %d disconnected the peer" % i
            assert_equal(len(peer.rejects), sent)
            for got_code, got_reason in peer.rejects:
                assert_equal(got_code, code)
                assert_equal(got_reason, reason)
        assert_equal([p['banscore'] for p in self.nodes[i].getpeerinfo()], [0])
        assert_equal(self.nodes[i].getrawmempool(), [])

    def run_test(self):
        node, standard = self.nodes
        assert_equal(node.getblockchaininfo()['activation_heights']['p2wsh_dilithium'], 0)

        # Block 1 funds eight v6 outputs that the witness [COMMITTED, TRAILER] spends.
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(VALUE, V6_OUTPUT) for _ in range(8)]
        coinbase.rehash()
        block = create_block(int(tip['hash'], 16), coinbase, max(int(time.time()), tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.solve()
        for n in self.nodes:
            assert_equal(n.submitblock(bytes_to_hex_str(block.serialize())), None)
        funding = block.vtx[0]
        self.mine(64)

        # RPC: the block rule's reason without standardness, the standardness reason with it.
        for name, output in V2_OUTPUTS:
            raw = tx_hex(spend(funding, 0, output))
            assert_raises_jsonrpc(-26, "16: " + REASON, node.sendrawtransaction, raw)
            assert_raises_jsonrpc(-26, "64: scriptpubkey", standard.sendrawtransaction, raw)
            answer = node.testmempoolaccept([raw])[0]
            assert_equal(answer['allowed'], False)
            assert REASON in answer['reject-reason'], "%s: %s" % (name, answer)
            answer = standard.testmempoolaccept([raw])[0]
            assert_equal(answer['allowed'], False)
            assert 'scriptpubkey' in answer['reject-reason'], "%s: %s" % (name, answer)
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])

        # P2P: a reject for each, no disconnection, no score.
        sent = [spend(funding, 0, output) for _, output in V2_OUTPUTS]
        sent += [spend(funding, 0, CScript([OP_2, bytes([i]) * 20])) for i in range(MORE)]
        for tx in sent:
            for peer in self.peers:
                peer.send_and_wait(tx)
        self.check_refused(0, len(sent), 16, REASON.encode())
        self.check_refused(1, len(sent), 64, b'scriptpubkey')

        # The template is built and the next block holds what was sent after the refusals.
        node.getblocktemplate()
        ordinary = spend(funding, 1, PLAIN_OUTPUT)
        assert_equal(node.sendrawtransaction(tx_hex(ordinary)), ordinary.hash)
        mined = self.mine(1)[0]
        assert ordinary.hash in node.getblock(mined)['tx']

        # mempool.dat as an earlier release may have left it on a test network.
        saved = spend(funding, 2, V2_OUTPUTS[0][1])
        other = spend(funding, 3, PLAIN_OUTPUT)
        stop_node(node, 0)
        now = int(time.time())
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "mempool.dat"), "wb") as f:
            f.write(struct.pack("<QQ", 1, 2))
            for tx in (saved, other):
                f.write(tx.serialize_with_witness() + struct.pack("<qq", now, 0))
            f.write(b'\x00')
        self.nodes[0] = node = start_node(0, self.options.tmpdir, self.args[0])
        assert wait_until(lambda: node.getrawmempool() == [other.hash], timeout=60), node.getrawmempool()
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "debug.log"), encoding="utf-8") as f:
            assert "Imported mempool transactions from disk: 1 successes, 1 failed, 0 expired" in f.read()
        node.getblocktemplate()
        mined = node.generate(1)[0]
        assert other.hash in node.getblock(mined)['tx']
        assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    V2OutputMempoolTest().main()
