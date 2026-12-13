#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The record of bytes the scripts refused. A transaction is announced by its
# txid, so a node fetches a refused transaction with a witness again from every
# peer that announced it. Once the scripts refuse a copy with no score (the two
# refusals counted against a peer's budget of BUDGET), its bytes are recorded
# until the tip changes, and the same bytes from any peer are dropped before
# the scripts: no reject, no count.
#
# One node runs with -acceptnonstdtxn=0, as mainnet does, and with the three
# heights of witness version 6 at HEIGHT. From the tip at HEIGHT, three peers
# stand for relayers of an earlier release: each announces the same SPENDS
# spends of version 6 outputs, each with a signature of junk bytes that only
# the flags of the version's height refuse, and answers every request for
# them. Each spend is fetched from each relayer.
#
# Covered: each spend is refused once; a relayer gets a reject for each spend
# it delivered first and for no other, and is disconnected only if it
# delivered more than BUDGET spends first; after a new block, the same bytes
# are refused again; a spend that only the minimal-if rule of relay refuses is
# recorded too, the same bytes from a second peer get no reject, and a valid
# witness for the same txid from that peer is accepted.
#

import hashlib
import os
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (COIN, CInv, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut,
                                     NetworkThread, NodeConn, SingleNodeConnCB, mininode_lock, msg_inv,
                                     msg_witness_tx, wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.script import CScript, OP_1, OP_6, OP_ENDIF, OP_IF, OP_NOP7

DEPLOYMENTS = ['p2wsh_dilithium', 'dilithium_keyhash', 'v6_controlflow']
HEIGHT = 70
BUDGET = 10
SPENDS = BUDGET + 1
RELAYERS = 3
KEY = b'\x22' * 1312
OP_CHECKDILITHIUMKEYHASH = OP_NOP7
HEIGHT_REFUSED = CScript([hashlib.sha256(KEY).digest(), OP_CHECKDILITHIUMKEYHASH, OP_1])
MINIMALIF_REFUSED = CScript([OP_IF, OP_1, OP_ENDIF])
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
TRAILER = b'\x00' + b'\x11' * 1312
VALUE = 10 * COIN
FEE = COIN
MANDATORY = (16, b'mandatory-script-verify-flag-failed')
NON_MANDATORY = (64, b'non-mandatory-script-verify-flag')
REFUSED_LINE = "was not accepted:"


def v6_output(script):
    return CScript([OP_6, hashlib.sha256(bytes(script)).digest()])


def spend(funding, n, items):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xffffffff))
    tx.vout.append(CTxOut(funding.vout[n].nValue - FEE, PLAIN_OUTPUT))
    witness = CTxInWitness()
    witness.scriptWitness.stack = items + [TRAILER]
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


def junk_signature_spend(funding, n):
    return spend(funding, n, [b'\x5a' * 2420 + b'\x01', KEY, bytes(HEIGHT_REFUSED)])


class Peer(SingleNodeConnCB):
    def __init__(self, deliveries=None):
        super().__init__()
        self.rejects = []
        self.closed = False
        self.txs = {}
        self.deliveries = deliveries

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

    def on_close(self, conn):
        self.closed = True

    def on_getdata(self, conn, message):
        for inv in message.inv:
            tx = self.txs.get(inv.hash)
            if tx is not None:
                self.deliveries.append((self, inv.hash))
                conn.send_message(msg_witness_tx(tx))

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def send_and_sync(self, tx):
        self.send_message(msg_witness_tx(tx))
        self.sync_with_ping()


class RefusedCopyRecordTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        args = ["-bind=127.0.0.1", "-par=1", "-acceptnonstdtxn=0", "-debug=mempool", "-debug=mempoolrej"]
        args += ["-activationheight=%s:%d" % (name, HEIGHT) for name in DEPLOYMENTS]
        self.nodes = start_nodes(1, self.options.tmpdir, [args])
        self.deliveries = []
        self.relayers = [Peer(self.deliveries) for _ in range(RELAYERS)]
        self.late, self.second = Peer(), Peer()
        for peer in self.relayers + [self.late, self.second]:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.relayers + [self.late, self.second]:
            peer.wait_for_verack()

    def debug_log(self):
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def run_test(self):
        node = self.nodes[0]

        # Block 1 funds SPENDS outputs refused at the height and one output
        # refused by the minimal-if rule.
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(VALUE, v6_output(HEIGHT_REFUSED)) for _ in range(SPENDS)]
        coinbase.vout.append(CTxOut(VALUE, v6_output(MINIMALIF_REFUSED)))
        coinbase.rehash()
        block = create_block(int(tip['hash'], 16), coinbase, max(int(time.time()), tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.solve()
        assert_equal(node.submitblock(bytes_to_hex_str(block.serialize())), None)
        funding = block.vtx[0]
        node.generate(HEIGHT - 1)
        assert_equal(node.getblockcount(), HEIGHT)

        # Each relayer announces the same spends and answers every request.
        txs = [junk_signature_spend(funding, n) for n in range(SPENDS)]
        log_start = len(self.debug_log())
        for relayer in self.relayers:
            with mininode_lock:
                relayer.txs = {tx.sha256: tx for tx in txs}
            relayer.send_message(msg_inv([CInv(1, tx.sha256) for tx in txs]))
        assert wait_until(lambda: len(self.deliveries) == RELAYERS * SPENDS, timeout=120), \
            "the node did not fetch each spend from each relayer"

        # The first deliverer of each spend, from the order of the answers:
        # the node requests a txid from one peer at a time.
        with mininode_lock:
            first = {}
            for relayer, txid in self.deliveries:
                first.setdefault(txid, relayer)
        firsts = [sum(1 for r in first.values() if r is relayer) for relayer in self.relayers]
        assert_equal(sum(firsts), SPENDS)
        assert wait_until(lambda: all(r.closed or len(r.rejects) >= f for r, f in zip(self.relayers, firsts)),
                          timeout=60)
        for relayer in self.relayers:
            if not relayer.closed:
                relayer.sync_with_ping()
        print("first deliveries per relayer: %s" % firsts)

        for i, (relayer, f) in enumerate(zip(self.relayers, firsts)):
            with mininode_lock:
                assert relayer.closed == (f > BUDGET), \
                    "relayer %d, first for %d of %d spends: disconnected %s" % (i, f, SPENDS, relayer.closed)
                # A disconnected relayer's last rejects may stay queued when
                # the socket closes, so it gets at most one for each first.
                if relayer.closed:
                    assert len(relayer.rejects) <= f, \
                        "relayer %d: %d rejects for %d first deliveries" % (i, len(relayer.rejects), f)
                else:
                    assert_equal(len(relayer.rejects), f)
                assert all(r == MANDATORY or r[1].startswith(MANDATORY[1]) for r in relayer.rejects)
        refused = self.debug_log()[log_start:].count(REFUSED_LINE)
        assert_equal(refused, SPENDS)

        # After a new block the record is empty: the same bytes run again.
        node.generate(1)
        with mininode_lock:
            before = len(self.late.rejects)
        self.late.send_and_sync(txs[0])
        with mininode_lock:
            assert_equal(len(self.late.rejects), before + 1)
            assert self.late.rejects[-1][1].startswith(MANDATORY[1])

        # A spend refused by the minimal-if rule: the late peer's copy is
        # refused; the same bytes from the second peer are dropped with no
        # reject; a valid witness for the same txid from that peer is accepted.
        refused_copy = spend(funding, SPENDS, [b'\x02', bytes(MINIMALIF_REFUSED)])
        valid_copy = spend(funding, SPENDS, [b'\x01', bytes(MINIMALIF_REFUSED)])
        assert_equal(refused_copy.sha256, valid_copy.sha256)
        self.late.send_and_sync(refused_copy)
        with mininode_lock:
            assert_equal(len(self.late.rejects), before + 2)
            assert self.late.rejects[-1][1].startswith(NON_MANDATORY[1])
        self.second.send_and_sync(refused_copy)
        with mininode_lock:
            assert_equal(self.second.rejects, [])
        self.second.send_and_sync(valid_copy)
        with mininode_lock:
            assert_equal(self.second.rejects, [])
        assert_equal(node.getrawmempool(), [valid_copy.hash])
        assert not self.late.closed and not self.second.closed


if __name__ == '__main__':
    RefusedCopyRecordTest().main()
