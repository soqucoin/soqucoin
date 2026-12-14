#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The record of bytes the scripts refused, and the pause past the budget. A
# transaction is announced by its txid, so a node fetches a refused transaction
# with a witness again from every peer that announced it. Once the scripts
# refuse a copy with no score (the two refusals counted against a peer's budget
# of BUDGET), its bytes are recorded until the tip changes, and the same bytes
# from any peer but a whitelisted one are dropped before the scripts: no
# reject, no count. An orphan with those bytes is dropped at resolution
# whichever peer sent it. A copy with another witness has other bytes: it runs
# and is counted. Past the budget the node keeps the peer's link and takes no
# transaction from it until the tip changes.
#
# Two nodes that are not connected run with -acceptnonstdtxn=0, as mainnet
# does, and with the three heights of witness version 6 at HEIGHT; the second
# mines, and its blocks are given to the first. From the tip at HEIGHT, three
# peers of the first stand for relayers of an earlier release: each announces
# the same SPENDS spends of version 6 outputs, each with a signature of junk
# bytes that only the flags of the version's height refuse, and answers every
# request for them. Each spend is fetched from each relayer.
#
# Covered: each spend is refused once; a relayer gets a reject and a refusal
# line in the log for each spend it delivered first and for no other, is paused
# only if it delivered more than BUDGET spends first, and stays connected;
# after a new block, the same bytes are refused again; a spend that only the
# minimal-if rule of relay refuses is recorded too, the same bytes from a second
# peer get no reject, and a valid witness for the same txid from that peer is
# accepted. Then one relayer delivers BUDGET + 1 copies of one junk spend, each
# with another witness: each runs and is refused, and the last pauses it. It
# stays connected; the next copy runs no script; its announcement of a valid
# transaction is not requested and the transaction is dropped; a block it
# delivers is connected; after that new tip its announcement is requested and
# the valid transaction is accepted.
#

import hashlib
import os
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (COIN, CBlock, CInv, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut,
                                     FromHex, NetworkThread, NodeConn, SingleNodeConnCB, mininode_lock, msg_inv,
                                     msg_witness_block, msg_witness_tx, wait_until, NODE_NETWORK, NODE_WITNESS)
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
PAUSE_LINE = "Pausing transactions from peer=%d until the next block"
DROP_LINE = "from peer=%d dropped: its transactions are paused until the next block"
OP_TRUE_SCRIPT = CScript([OP_1])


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


def junk_signature_spend(funding, n, flipped=None):
    signature = bytearray(b'\x5a' * 2420)
    if flipped is not None:
        signature[flipped] ^= 0xff
    return spend(funding, n, [bytes(signature) + b'\x01', KEY, bytes(HEIGHT_REFUSED)])


class Peer(SingleNodeConnCB):
    def __init__(self, deliveries=None):
        super().__init__()
        self.rejects = []
        self.closed = False
        self.txs = {}
        self.deliveries = deliveries
        self.requested = []

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

    def on_close(self, conn):
        self.closed = True

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requested.append(inv.hash)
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
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        args = ["-bind=127.0.0.1", "-par=1", "-acceptnonstdtxn=0", "-debug=mempool", "-debug=mempoolrej"]
        args += ["-activationheight=%s:%d" % (name, HEIGHT) for name in DEPLOYMENTS]
        self.nodes = start_nodes(2, self.options.tmpdir, [args, args])
        self.deliveries = []
        self.relayers = [Peer(self.deliveries) for _ in range(RELAYERS)]
        self.late, self.second, self.variant = Peer(), Peer(), Peer()
        self.peers = self.relayers + [self.late, self.second, self.variant]
        for peer in self.peers:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()

    def debug_log(self):
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def mine(self, blocks):
        """The second node mines; the first gets each block by RPC."""
        node, miner = self.nodes
        hashes = miner.generate(blocks)
        for block_hash in hashes:
            assert_equal(node.submitblock(miner.getblock(block_hash, False)), None)
        assert_equal(node.getbestblockhash(), miner.getbestblockhash())
        return hashes

    def peer_id(self, peer):
        addr = "127.0.0.1:%d" % peer.connection.socket.getsockname()[1]
        ids = [p['id'] for p in self.nodes[0].getpeerinfo() if p['addr'] == addr]
        assert_equal(len(ids), 1)
        return ids[0]

    def refusals(self, log, peer_id):
        return log.count("from peer=%d %s" % (peer_id, REFUSED_LINE))

    def run_test(self):
        node = self.nodes[0]

        # Block 1 funds SPENDS outputs refused at the height, one output
        # refused by the minimal-if rule, one more refused at the height for
        # the copies with other witnesses, and one of OP_1 for a valid spend.
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(VALUE, v6_output(HEIGHT_REFUSED)) for _ in range(SPENDS)]
        coinbase.vout.append(CTxOut(VALUE, v6_output(MINIMALIF_REFUSED)))
        coinbase.vout.append(CTxOut(VALUE, v6_output(HEIGHT_REFUSED)))
        coinbase.vout.append(CTxOut(VALUE, v6_output(OP_TRUE_SCRIPT)))
        coinbase.rehash()
        block = create_block(int(tip['hash'], 16), coinbase, max(int(time.time()), tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.solve()
        for n in self.nodes:
            assert_equal(n.submitblock(bytes_to_hex_str(block.serialize())), None)
        funding = block.vtx[0]
        self.mine(HEIGHT - 1)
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
        assert wait_until(lambda: all(len(r.rejects) == f for r, f in zip(self.relayers, firsts)),
                          timeout=60), "a relayer did not get one reject per spend it delivered first"
        for relayer in self.relayers:
            relayer.sync_with_ping()
        print("first deliveries per relayer: %s" % firsts)

        log = self.debug_log()[log_start:]
        for i, (relayer, f) in enumerate(zip(self.relayers, firsts)):
            peer_id = self.peer_id(relayer)
            paused = (PAUSE_LINE % peer_id) in log
            with mininode_lock:
                assert not relayer.closed, "relayer %d, first for %d of %d spends: disconnected" % (i, f, SPENDS)
                assert paused == (f > BUDGET), \
                    "relayer %d, first for %d of %d spends: paused %s" % (i, f, SPENDS, paused)
                assert_equal(len(relayer.rejects), f)
                assert all(r == MANDATORY or r[1].startswith(MANDATORY[1]) for r in relayer.rejects)
            assert_equal(self.refusals(log, peer_id), f)
        assert_equal(log.count(REFUSED_LINE), SPENDS)

        # After a new block the record is empty: the same bytes run again.
        self.mine(1)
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

        # One relayer delivers BUDGET + 1 copies of one junk spend, each with
        # another witness, so the record holds none of them: each runs and is
        # refused, and the last pauses the relayer.
        variant_id = self.peer_id(self.variant)
        log_start = len(self.debug_log())
        for i in range(BUDGET + 1):
            with mininode_lock:
                before = len(self.variant.rejects)
            self.variant.send_message(msg_witness_tx(junk_signature_spend(funding, SPENDS + 1, i)))
            assert wait_until(lambda: len(self.variant.rejects) > before or self.variant.closed, timeout=60), \
                "copy %d: the node gave no answer" % (i + 1)
            with mininode_lock:
                assert not self.variant.closed, "copy %d: the relayer was disconnected" % (i + 1)
                assert_equal(len(self.variant.rejects), before + 1)
                assert self.variant.rejects[-1][1].startswith(MANDATORY[1])
        self.variant.sync_with_ping()
        with mininode_lock:
            assert not self.variant.closed, "the relayer was disconnected past the budget"
        log = self.debug_log()[log_start:]
        assert (PAUSE_LINE % variant_id) in log, "no pause line in the log"
        assert_equal(self.refusals(log, variant_id), BUDGET + 1)

        # Paused: the next copy runs no script, the announcement of a valid
        # spend is not requested, and the valid spend itself is dropped.
        self.variant.send_and_sync(junk_signature_spend(funding, SPENDS + 1, BUDGET + 1))
        valid = spend(funding, SPENDS + 2, [bytes(OP_TRUE_SCRIPT)])
        self.variant.send_message(msg_inv([CInv(1, valid.sha256)]))
        self.variant.sync_with_ping()
        time.sleep(5)  # past the delay of an announcement from an inbound peer
        self.variant.sync_with_ping()
        with mininode_lock:
            assert valid.sha256 not in self.variant.requested, "a paused relayer's announcement was requested"
        self.variant.send_and_sync(valid)
        log = self.debug_log()[log_start:]
        with mininode_lock:
            assert not self.variant.closed
            assert_equal(len(self.variant.rejects), BUDGET + 1)
        assert_equal(self.refusals(log, variant_id), BUDGET + 1)
        assert_equal(log.count(DROP_LINE % variant_id), 2)
        assert valid.hash not in node.getrawmempool()

        # The paused relayer delivers a block, and the node connects it.
        miner = self.nodes[1]
        block_hash = miner.generate(1)[0]
        block = FromHex(CBlock(), miner.getblock(block_hash, False))
        block.rehash()
        self.variant.send_message(msg_witness_block(block))
        assert wait_until(lambda: node.getbestblockhash() == block_hash, timeout=60), \
            "the node did not connect the paused relayer's block"

        # The new tip lifts the pause: the announcement is requested and the
        # valid spend is accepted.
        self.variant.send_message(msg_inv([CInv(1, valid.sha256)]))
        assert wait_until(lambda: valid.sha256 in self.variant.requested, timeout=60), \
            "the relayer's announcement was not requested after the new tip"
        self.variant.send_and_sync(valid)
        assert valid.hash in node.getrawmempool()
        with mininode_lock:
            assert not self.variant.closed
            assert_equal(len(self.variant.rejects), BUDGET + 1)


if __name__ == '__main__':
    RefusedCopyRecordTest().main()
