#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The score of a peer that sends a spend of a witness v6 output that fails the
# version's rules, across the version's height. A node of an earlier release
# runs no rule of the version and relays such a spend. Below the height the
# node refuses it as the spend of a dormant version with no score; from the
# first tip whose next block is the height it refuses it under the version's
# rules, with no score either.
#
# Two nodes that are not connected run with -acceptnonstdtxn=0, as mainnet
# does, and with the three heights of the version at HEIGHT. The second
# whitelists the loopback, so it would relay what a peer there sends it.
#
# Covered: at the tips HEIGHT - 2, HEIGHT - 1 and HEIGHT a peer that sends the
# failing spend gets a reject, stays connected and keeps a ban score of 0; at
# HEIGHT - 1 a peer that sends a spend of a witness v1 output with a witness
# that fails is disconnected; the whitelisting node refuses the failing spend
# from a whitelisted peer, does not force-relay it and announces it to no other
# peer, while a rightful spend sent after it is announced; the rightful spend
# is accepted at HEIGHT.
#

import hashlib
import os
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, NetworkThread,
                                     NodeConn, SingleNodeConnCB, mininode_lock, msg_witness_tx, wait_until,
                                     NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_1, OP_6

DEPLOYMENTS = ['p2wsh_dilithium', 'dilithium_keyhash', 'v6_controlflow']
HEIGHT = 70
COMMITTED = b'\x51'
OTHER = b'\x52'
TRAILER = b'\x00' + b'\x11' * 1312
V6_OUTPUT = CScript([OP_6, hashlib.sha256(COMMITTED).digest()])
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
# A witness for a witness v1 output in the shape relay takes: a signature with
# its hash type and a 0x00-prefixed key, neither of which the output commits to.
V1_WITNESS = [b'\x5a' * 2421, b'\x00' + b'\x5a' * 1312]
VALUE = 10 * COIN
FEE = COIN
DORMANT = (64, b'dormant-witness-version')
MANDATORY = b'mandatory-script-verify-flag-failed'


def spend(funding, n, items):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xffffffff))
    tx.vout.append(CTxOut(funding.vout[n].nValue - FEE, PLAIN_OUTPUT))
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(items)
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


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
        self.send_message(msg_witness_tx(tx))
        assert wait_until(lambda: self.rejects or self.closed, timeout=60), "the node gave no answer"


class Listener(SingleNodeConnCB):
    """A peer that records the transaction ids announced to it."""
    def __init__(self):
        super().__init__()
        self.announced = set()

    def on_inv(self, conn, message):
        for i in message.inv:
            if i.type & 0x7fffffff == 1:
                self.announced.add(i.hash)

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)


class V6HeightRelayScoreTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        common = ["-bind=127.0.0.1", "-par=1", "-acceptnonstdtxn=0"]
        common += ["-activationheight=%s:%d" % (name, HEIGHT) for name in DEPLOYMENTS]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [common, common + ["-whitelist=127.0.0.1"]])
        self.below, self.at, self.above, self.older = Peer(), Peer(), Peer(), Peer()
        self.whitelisted, self.listener = Peer(), Listener()
        for peer in (self.below, self.at, self.above, self.older):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        for peer in (self.whitelisted, self.listener):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(1), self.nodes[1], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in (self.below, self.at, self.above, self.older, self.whitelisted, self.listener):
            peer.wait_for_verack()

    def debug_log(self, i):
        with open(os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def mine(self, blocks):
        node, other = self.nodes
        for block_hash in node.generate(blocks):
            assert_equal(other.submitblock(node.getblock(block_hash, False)), None)
        assert_equal(other.getbestblockhash(), node.getbestblockhash())

    def scores(self):
        return [p['banscore'] for p in self.nodes[0].getpeerinfo()]

    def check_unscored(self, peer, tip, expected):
        peer.sync_with_ping()
        with mininode_lock:
            assert not peer.closed, "tip %d: the peer was disconnected" % tip
            assert_equal(len(peer.rejects), 1)
            code, reason = peer.rejects[0]
        assert_equal(code, expected[0])
        assert reason.startswith(expected[1]), "tip %d: %s" % (tip, reason)
        assert_equal(self.scores(), [0] * 4)
        assert_equal(self.nodes[0].getrawmempool(), [])

    def run_test(self):
        node, whitelisting = self.nodes
        for n in self.nodes:
            assert_equal(n.getblockchaininfo()['activation_heights'], dict(zip(DEPLOYMENTS, [HEIGHT] * 3)))

        # Block 1 funds four v6 outputs and one v1 output; both nodes reach HEIGHT - 2.
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(VALUE, V6_OUTPUT) for _ in range(4)] + [CTxOut(VALUE, PLAIN_OUTPUT)]
        coinbase.rehash()
        block = create_block(int(tip['hash'], 16), coinbase, max(int(time.time()), tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.solve()
        for n in self.nodes:
            assert_equal(n.submitblock(bytes_to_hex_str(block.serialize())), None)
        funding = block.vtx[0]
        self.mine(HEIGHT - 3)
        assert_equal(node.getblockcount(), HEIGHT - 2)

        failing = spend(funding, 0, [OTHER, TRAILER])
        rightful = spend(funding, 1, [COMMITTED, TRAILER])
        relayed = spend(funding, 2, [COMMITTED, TRAILER])
        older = spend(funding, 4, V1_WITNESS)

        # Tip HEIGHT - 2: the next block is below the height.
        self.below.send_and_wait(failing)
        self.check_unscored(self.below, HEIGHT - 2, (DORMANT[0], DORMANT[1]))

        # Tip HEIGHT - 1: the next block is the height.
        self.mine(1)
        self.at.send_and_wait(failing)
        self.check_unscored(self.at, HEIGHT - 1, (16, MANDATORY))

        self.whitelisted.send_and_wait(failing)
        self.whitelisted.sync_with_ping()
        log = self.debug_log(1)
        assert "Not relaying invalid transaction %s from whitelisted peer" % failing.hash in log
        assert "Force relaying tx %s" % failing.hash not in log
        assert_equal(whitelisting.getrawmempool(), [])
        # The listener, a second whitelisted peer, is announced the rightful
        # spend sent after it and never the failing one. A node announces only
        # what its mempool holds (SendMessages), so this holds with or without
        # the force-relay test; the log lines above are what show that test.
        self.whitelisted.send_message(msg_witness_tx(relayed))
        assert wait_until(lambda: relayed.sha256 in self.listener.announced, timeout=60), \
            "the rightful spend was not announced to the listener"
        self.listener.sync_with_ping()
        with mininode_lock:
            assert failing.sha256 not in self.listener.announced, "the failing spend was announced"
        assert_equal(whitelisting.getrawmempool(), [relayed.hash])

        self.older.send_and_wait(older)
        assert wait_until(lambda: self.older.closed, timeout=30), "the sender of the failing v1 spend stayed connected"
        with mininode_lock:
            assert all(reason.startswith(MANDATORY) for _, reason in self.older.rejects), self.older.rejects
        assert_equal(len(node.getpeerinfo()), 3)

        # Tip HEIGHT: the version's rules run in the block at the tip.
        self.mine(1)
        assert_equal(node.getblockcount(), HEIGHT)
        self.above.send_and_wait(failing)
        self.above.sync_with_ping()
        with mininode_lock:
            assert not self.above.closed
            assert_equal(len(self.above.rejects), 1)
            assert self.above.rejects[0][1].startswith(MANDATORY), self.above.rejects
        assert_equal(self.scores(), [0] * 3)
        assert_equal(node.sendrawtransaction(bytes_to_hex_str(rightful.serialize_with_witness())), rightful.hash)
        assert_equal(node.getrawmempool(), [rightful.hash])


if __name__ == '__main__':
    V6HeightRelayScoreTest().main()
