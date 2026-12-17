#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The budget of a peer for transactions that the scripts refuse with no score.
# Such a refusal of a transaction with a witness is never recorded in
# recentRejects, so a peer can send a failing spend again and again, with one
# signature byte changed each time, and each copy runs its scripts again. Past
# BUDGET such refusals at one tip the node takes no transaction from the peer
# until the tip changes and keeps its link, with no ban and no score.
#
# Two nodes that are not connected run with -acceptnonstdtxn=0, as mainnet
# does, and with the three heights of witness version 6 at HEIGHT. The second
# whitelists the loopback.
#
# Two kinds of refusal are counted. The spend of an output whose script is
# <hash of the key> OP_CHECKDILITHIUMKEYHASH OP_1, with a signature of junk
# bytes, which only the flags of the version's height refuse: two failed
# signature checks, one in the run with the flags of relay and one in the run
# without its standard-only flags, mandatory-script-verify-flag-failed, no
# score. The spend of
# an output whose script is OP_IF OP_1 OP_ENDIF, with 0x02 as the argument of
# OP_IF, which only the minimal-if rule of relay refuses:
# non-mandatory-script-verify-flag. Each copy changes one signature byte, or
# one byte of the trailer, which no signature covers.
#
# Covered: a peer that sends BUDGET + 1 such copies, of both kinds, gets a
# reject for each, keeps a ban score of 0, is paused after the last with no ban
# entry and stays connected, and its next copy gets no reject and no refusal
# line in the log; a second peer of the same node that sends BUDGET copies is
# not paused; a whitelisted peer that sends BUDGET + 1 copies gets a reject for
# each, is not paused, and the node logs it; a peer that sends ORPHANS failing
# spends of a parent the node has not seen is paused once a second peer sends
# the parent, only BUDGET + 1 of them run, and both peers stay connected; the
# second peer then sends
# BUDGET + 2 spends refused as conflicts, which run no script, and stays
# connected; it then sends BUDGET + 3 valid spends of one output of a second
# parent as orphans, and when another peer sends that parent one is accepted,
# the rest are refused as conflicts, and it stays connected.
#
# A third kind is counted, at a new tip: the spend of a witness v6 output
# that sets a lock time by a branch of its script that checks none,
# v6-locktime-unchecked. The scripts pass and one more run finds no lock-time
# check. A peer that sends BUDGET + 1 of them gets a reject for each, keeps a
# ban score of 0, is paused after the last and stays connected; its next one
# gets no reject; and the spend by the branch that checks the lock time,
# sent by another peer, is taken.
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
from test_framework.script import (CScript, OP_1, OP_6, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_ELSE, OP_ENDIF, OP_IF,
                                   OP_NOP7)

DEPLOYMENTS = ['p2wsh_dilithium', 'dilithium_keyhash', 'v6_controlflow']
HEIGHT = 70
BUDGET = 10
KEY = b'\x22' * 1312
OP_CHECKDILITHIUMKEYHASH = OP_NOP7
HEIGHT_REFUSED = CScript([hashlib.sha256(KEY).digest(), OP_CHECKDILITHIUMKEYHASH, OP_1])
MINIMALIF_REFUSED = CScript([OP_IF, OP_1, OP_ENDIF])
OP_TRUE_SCRIPT = CScript([OP_1])
# Two branches that need no signature: OP_1, and a lock height under
# OP_CHECKLOCKTIMEVERIFY that the chain has passed when the test spends it.
LOCK_HEIGHT = 50
TWO_BRANCHES = CScript([OP_IF, OP_1, OP_ELSE, LOCK_HEIGHT, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1, OP_ENDIF])
ORPHANS = 30
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
VALUE = 10 * COIN
FEE = COIN
MANDATORY = (16, b'mandatory-script-verify-flag-failed')
NON_MANDATORY = (64, b'non-mandatory-script-verify-flag')
LOCK_TIME_UNCHECKED = (64, b'v6-locktime-unchecked')
LOG_LINE = "more than %d transactions refused by their scripts with no score" % BUDGET
PAUSE_LINE = "Pausing transactions from peer=%d until the next block"


def v6_output(script):
    return CScript([OP_6, hashlib.sha256(bytes(script)).digest()])


class Copies:
    """Spends of one output, each with one byte changed: of the signature if
    the script checks one, else of the trailer."""
    def __init__(self, funding, n, script):
        self.funding, self.n, self.script = funding, n, bytes(script)
        self.sent = 0

    def next(self):
        signature = bytearray(b'\x5a' * 2420)
        trailer = bytearray(b'\x00' + b'\x11' * 1312)
        if self.script == bytes(HEIGHT_REFUSED):
            signature[self.sent] ^= 0xff
            items = [bytes(signature) + b'\x01', KEY]
        else:
            trailer[1 + self.sent] ^= 0xff
            items = [b'\x02']
        self.sent += 1
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(self.funding.sha256, self.n), b'', 0xffffffff))
        tx.vout.append(CTxOut(self.funding.vout[self.n].nValue - FEE, PLAIN_OUTPUT))
        witness = CTxInWitness()
        witness.scriptWitness.stack = items + [self.script, bytes(trailer)]
        tx.wit.vtxinwit = [witness]
        tx.rehash()
        return tx


def spend(funding, n, script, fee):
    """A valid spend of output n of funding, of OP_1."""
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xffffffff))
    tx.vout.append(CTxOut(funding.vout[n].nValue - fee, script))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [bytes(OP_TRUE_SCRIPT), b'\x00' + b'\x11' * 1312]
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


def two_branch_spend(funding, n, selector, lock_time, fee):
    """A spend of output n of funding, of TWO_BRANCHES, by the branch the
    selector names."""
    tx = CTransaction()
    tx.nVersion = 2
    tx.nLockTime = lock_time
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xfffffffe))
    tx.vout.append(CTxOut(funding.vout[n].nValue - fee, PLAIN_OUTPUT))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [selector, bytes(TWO_BRANCHES), b'\x00' + b'\x11' * 1312]
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


def orphan(parent, i):
    """Spend i of output 0 of parent, with a signature of junk bytes."""
    signature = bytearray(b'\x5a' * 2420)
    signature[i] ^= 0xff
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(parent.sha256, 0), b'', 0xffffffff))
    tx.vout.append(CTxOut(parent.vout[0].nValue - FEE - i, PLAIN_OUTPUT))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [bytes(signature) + b'\x01', KEY, bytes(HEIGHT_REFUSED),
                                   b'\x00' + b'\x11' * 1312]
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

    def send_copy(self, tx, expected):
        with mininode_lock:
            before = len(self.rejects)
        self.send_message(msg_witness_tx(tx))
        assert wait_until(lambda: len(self.rejects) == before + 1, timeout=60), "the node gave no answer"
        with mininode_lock:
            assert_equal(len(self.rejects), before + 1)
            code, got = self.rejects[-1]
        assert_equal(code, expected[0])
        assert got.startswith(expected[1]), got


class UnscoredRefusalBudgetTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        common = ["-bind=127.0.0.1", "-par=1", "-acceptnonstdtxn=0", "-debug=mempool", "-debug=mempoolrej"]
        common += ["-activationheight=%s:%d" % (name, HEIGHT) for name in DEPLOYMENTS]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [common, common + ["-whitelist=127.0.0.1"]])
        self.attacker, self.relayer, self.whitelisted = Peer(), Peer(), Peer()
        self.orphaner, self.parent_sender = Peer(), Peer()
        self.peers = (self.attacker, self.relayer, self.whitelisted, self.orphaner, self.parent_sender)
        for peer, node in zip(self.peers, (0, 0, 1, 0, 0)):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(node), self.nodes[node], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()

    def debug_log(self, i):
        with open(os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def mine(self, blocks):
        node, other = self.nodes
        for block_hash in node.generate(blocks):
            assert_equal(other.submitblock(node.getblock(block_hash, False)), None)
        assert_equal(other.getbestblockhash(), node.getbestblockhash())

    def scores(self, node):
        return [p['banscore'] for p in node.getpeerinfo()]

    def run_test(self):
        node, whitelisting = self.nodes

        # Block 1 funds one output of each script for each of the three peers,
        # outputs 6 and 7, of OP_1, for the two parents of the orphans, and
        # output 8, of the script of two branches.
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(VALUE, v6_output(script))
                         for script in (HEIGHT_REFUSED, MINIMALIF_REFUSED) for _ in range(3)]
        coinbase.vout += [CTxOut(VALUE, v6_output(OP_TRUE_SCRIPT)) for _ in range(2)]
        coinbase.vout += [CTxOut(VALUE, v6_output(TWO_BRANCHES))]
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

        # The attacker: BUDGET copies answered and kept, of both kinds.
        height_copies = Copies(funding, 0, HEIGHT_REFUSED)
        minimalif_copies = Copies(funding, 3, MINIMALIF_REFUSED)
        for i in range(BUDGET):
            if i % 2 == 0:
                self.attacker.send_copy(height_copies.next(), MANDATORY)
            else:
                self.attacker.send_copy(minimalif_copies.next(), NON_MANDATORY)
            self.attacker.sync_with_ping()
            with mininode_lock:
                assert not self.attacker.closed, "copy %d: the peer was disconnected" % (i + 1)
            assert_equal(self.scores(node), [0, 0, 0, 0])

        # The copy past the budget runs, is refused and pauses the attacker,
        # which stays connected. Its next copy runs no script.
        attacker_id = node.getpeerinfo()[0]['id']
        self.attacker.send_copy(height_copies.next(), MANDATORY)
        self.attacker.sync_with_ping()
        with mininode_lock:
            assert not self.attacker.closed, "the attacker was disconnected past the budget"
        assert_equal(len(node.getpeerinfo()), 4)
        assert_equal(self.scores(node), [0, 0, 0, 0])
        assert_equal(node.listbanned(), [])
        log = self.debug_log(0)
        assert (PAUSE_LINE % attacker_id) in log and LOG_LINE in log, "no pause line in the log"
        assert "DISCOURAGE THRESHOLD EXCEEDED" not in log
        refused_line = "from peer=%d was not accepted" % attacker_id
        assert_equal(log.count(refused_line), BUDGET + 1)
        self.attacker.send_message(msg_witness_tx(minimalif_copies.next()))
        self.attacker.sync_with_ping()
        with mininode_lock:
            assert_equal(len(self.attacker.rejects), BUDGET + 1)
            assert not self.attacker.closed
        assert_equal(self.debug_log(0).count(refused_line), BUDGET + 1)
        assert_equal(node.getrawmempool(), [])

        # A peer of the same node keeps its own count: BUDGET copies, not paused.
        relayer_id = node.getpeerinfo()[1]['id']
        relayer_copies = Copies(funding, 1, HEIGHT_REFUSED)
        for _ in range(BUDGET):
            self.relayer.send_copy(relayer_copies.next(), MANDATORY)
        self.relayer.sync_with_ping()
        with mininode_lock:
            assert not self.relayer.closed, "the relayer was disconnected at the budget"
        assert (PAUSE_LINE % relayer_id) not in self.debug_log(0), "the relayer was paused at the budget"
        assert_equal(self.scores(node), [0, 0, 0, 0])

        # A whitelisted peer past the budget is not paused: each copy runs.
        whitelisted_copies = Copies(funding, 2, HEIGHT_REFUSED)
        for _ in range(BUDGET + 1):
            self.whitelisted.send_copy(whitelisted_copies.next(), MANDATORY)
        self.whitelisted.sync_with_ping()
        with mininode_lock:
            assert not self.whitelisted.closed, "the whitelisted peer was disconnected"
        assert_equal(self.scores(whitelisting), [0])
        log = self.debug_log(1)
        assert "not pausing whitelisted peer" in log and LOG_LINE in log, "no whitelisted line in the log"
        assert "Pausing transactions" not in log

        # Orphans: ORPHANS failing spends of a parent the node has not seen,
        # from one peer, then the parent from another. An orphan runs its
        # scripts when the parent is accepted and is counted against the peer
        # that sent it, not the parent's sender. The pause erases the sender's
        # other orphans, so only BUDGET + 1 run.
        parent = spend(funding, 6, v6_output(HEIGHT_REFUSED), FEE)
        for i in range(ORPHANS):
            self.orphaner.send_message(msg_witness_tx(orphan(parent, i)))
        self.orphaner.sync_with_ping()
        with mininode_lock:
            assert_equal(self.orphaner.rejects, [])
        orphaner_id = node.getpeerinfo()[2]['id']
        before = self.debug_log(0).count(LOG_LINE)
        self.parent_sender.send_message(msg_witness_tx(parent))
        assert wait_until(lambda: (PAUSE_LINE % orphaner_id) in self.debug_log(0), timeout=60), \
            "the orphans' sender was not paused past the budget"
        self.parent_sender.sync_with_ping()
        self.orphaner.sync_with_ping()
        with mininode_lock:
            assert not self.parent_sender.closed, "the parent's sender was disconnected"
            assert not self.orphaner.closed, "the orphans' sender was disconnected"
        assert_equal(node.getrawmempool(), [parent.hash])
        assert_equal(len(node.getpeerinfo()), 4)
        assert_equal(self.scores(node), [0, 0, 0, 0])
        assert_equal(node.listbanned(), [])
        log = self.debug_log(0)
        assert_equal(log.count(LOG_LINE), before + 1)
        assert_equal(log.count("removed orphan tx"), BUDGET + 1)
        assert "DISCOURAGE THRESHOLD EXCEEDED" not in log

        # A refusal that runs no script is not counted: BUDGET + 2 spends of
        # the parent's input, each refused as a conflict, and the peer stays.
        # The conflict's code is internal, so no reject is sent: the log is read.
        peer_id = [p['id'] for p in node.getpeerinfo()][-1]
        conflict_line = "from peer=%d was not accepted: txn-mempool-conflict" % peer_id
        for i in range(BUDGET + 2):
            self.parent_sender.send_message(msg_witness_tx(spend(funding, 6, PLAIN_OUTPUT, FEE + i + 1)))
            self.parent_sender.sync_with_ping()
            with mininode_lock:
                assert not self.parent_sender.closed, "conflict %d: the peer was disconnected" % (i + 1)
        assert_equal(self.debug_log(0).count(conflict_line), BUDGET + 2)
        assert_equal(self.scores(node), [0, 0, 0, 0])
        assert_equal(node.getrawmempool(), [parent.hash])

        # Nor at orphan resolution: the same peer sends BUDGET + 3 valid
        # spends of one output of a second parent, as orphans; the relayer
        # sends the parent. One is accepted and the rest are refused as
        # conflicts, which run no script, and the peer stays connected.
        second = spend(funding, 7, v6_output(OP_TRUE_SCRIPT), FEE)
        children = [spend(second, 0, PLAIN_OUTPUT, FEE + i + 1) for i in range(BUDGET + 3)]
        for child in children:
            self.parent_sender.send_message(msg_witness_tx(child))
        self.parent_sender.sync_with_ping()
        log = self.debug_log(0)
        removed, lines = log.count("removed orphan tx"), log.count(LOG_LINE)
        self.relayer.send_message(msg_witness_tx(second))
        assert wait_until(lambda: self.parent_sender.closed or
                          self.debug_log(0).count("removed orphan tx") >= removed + BUDGET + 2, timeout=60), \
            "the conflicting orphans were not all resolved"
        with mininode_lock:
            assert not self.parent_sender.closed, "the orphans refused as conflicts disconnected their sender"
        self.relayer.sync_with_ping()
        self.parent_sender.sync_with_ping()
        with mininode_lock:
            assert not self.relayer.closed
        log = self.debug_log(0)
        assert_equal(log.count("removed orphan tx"), removed + BUDGET + 2)
        assert_equal(log.count(LOG_LINE), lines)
        pool = node.getrawmempool()
        assert_equal(len(pool), 3)
        assert parent.hash in pool and second.hash in pool
        assert_equal(len([c for c in children if c.hash in pool]), 1)
        assert_equal(self.scores(node), [0, 0, 0, 0])

        # The third kind, at a new tip, where every count starts again. The
        # relayer sends BUDGET + 1 spends of output 8 by the branch that
        # checks no lock time, each with a lock time of 1 and its own fee.
        # Each passes the scripts and is refused by the run after them. The
        # last pauses the relayer, which stays connected with no score and
        # no ban. Its next one gets no reject. Another peer's spend by the
        # branch that checks the lock time is taken.
        self.mine(1)
        assert_equal(node.getrawmempool(), [])
        assert_equal(self.debug_log(0).count(PAUSE_LINE % relayer_id), 0)
        for i in range(BUDGET + 1):
            self.relayer.send_copy(two_branch_spend(funding, 8, b'\x01', 1, FEE + i), LOCK_TIME_UNCHECKED)
        self.relayer.sync_with_ping()
        with mininode_lock:
            assert not self.relayer.closed, "the relayer was disconnected past the budget"
            answered = len(self.relayer.rejects)
        log = self.debug_log(0)
        assert_equal(log.count(PAUSE_LINE % relayer_id), 1)
        assert_equal(log.count("from peer=%d was not accepted: v6-locktime-unchecked" % relayer_id), BUDGET + 1)
        assert_equal(len(node.getpeerinfo()), 4)
        assert_equal(self.scores(node), [0, 0, 0, 0])
        assert_equal(node.listbanned(), [])
        self.relayer.send_message(msg_witness_tx(two_branch_spend(funding, 8, b'\x01', 1, FEE + BUDGET + 1)))
        self.relayer.sync_with_ping()
        with mininode_lock:
            assert_equal(len(self.relayer.rejects), answered)
            assert not self.relayer.closed
        assert_equal(node.getrawmempool(), [])
        checked = two_branch_spend(funding, 8, b'', LOCK_HEIGHT, FEE)
        self.parent_sender.send_message(msg_witness_tx(checked))
        self.parent_sender.sync_with_ping()
        assert_equal(node.getrawmempool(), [checked.hash])
        assert_equal(self.scores(node), [0, 0, 0, 0])


if __name__ == '__main__':
    UnscoredRefusalBudgetTest().main()
