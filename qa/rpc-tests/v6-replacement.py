#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The mempool's rules for a spend of a witness v6 output, while the v6 rules
# are active for the next block.
#
#   A spend that sets a lock time has no opt-out from replacement against a
#   spend of the same v6 output.
#   (i)   A transaction that spends a v6 output has that one input.
#   (ii)  A spend of a v6 output with a lock time of zero takes the place of
#         a waiting spend of that output that sets a lock time, whatever
#         either pays, from the relay floor. A waiting spend with a lock time
#         of zero is replaced by no spend that sets one.
#   (iii) No transaction is taken that spends an output of a waiting spend of
#         a v6 output that sets a lock time.
#   (iv)  A spend of a v6 output that sets a lock time is taken only where
#         its script checked a lock time above zero.
#
# Three nodes in a line run with -acceptnonstdtxn=0, as mainnet and stagenet
# do: the payer's node, a node between, and a block producer. Regtest holds
# witness v6 active from height 0. The outputs spent commit to a witness
# script of two branches that needs no signature: OP_1 on the IF branch, the
# claim, and a lock height under OP_CHECKLOCKTIMEVERIFY on the ELSE branch,
# the refund. A refund therefore sets a lock time. A claim sets none, and a
# claim that sets one is refused by rule (iv).
#
# Sections 1 to 4: a claim takes a refund's place on every node and a refund
# never takes a claim's; between two spends that set a lock time the fee
# rules decide; a claim at the relay floor takes a refund's place; a block
# holds the claims.
# Sections 5 and 6: a claim that brings a wallet output, and every spend of
# two v6 outputs, is refused on every node and from a peer.
# Section 7: no refusal here costs a peer anything: twelve of each kind, the
# code and reason of each, a score of 0, the peer still connected and heard.
# Section 8: a mempool.dat written by --earlier-binary, where one is given,
# is loaded under the rules: the entries rules (i) and (iii) refuse are not
# loaded.
# Sections 9 and 10: a claim whose second input is a second v6 output, or an
# output of a waiting transaction, is refused by rule (i), and the refund is
# mined.
# Sections 11 and 12: a claim that pays less than the refund reaches the
# producer first. The payer's node takes it from the producer, and across a
# node that holds the refund.
# Sections 13 and 14: rules (i), (iii) and (iv) beside rule (ii): a claim
# with a second input whose other spend waits toward the payer; a claim that
# sets a lock time, which enters no mempool; and a refund with transactions
# below it.
# Section 15: a producer whose template leaves the claim out of its block,
# by -blockprioritysize=0 and by a full standard lane; the payer's node holds
# the claim before and after that block.
# Section 16: a claim that signals and a refund do not take each other's
# place in turn.
# Section 17: a copy of the claim with a witness the scripts refuse, sent
# first, does not keep the claim out.
# Section 18: what testmempoolaccept leaves of a waiting refund when it is
# given a claim.
# Section 19: the three rules on the orphan path: a transaction that arrives
# before the one that makes an input of it is judged when that one arrives.
# Section 20: a block that holds a refund is disconnected, with a spend of
# the refund's output waiting in the mempool and with one in the same block.
# Section 21: rule (iv). A claim that sets a lock time and names more fees
# than the refund at a lower rate reaches the producer first, in each shape
# and at each producer setting that kept the refund out before the rule. The
# producer refuses it, takes the refund and mines it. The refusal from a
# peer, under the id of a refund, from a mempool.dat, on the orphan path and
# in testmempoolaccept.
# Sections 22 to 25: a block is disconnected. A claim with a second input,
# made from an output of the tip block, is refused before and after that
# block leaves the chain, by invalidateblock and by a longer branch. A block
# that holds such a claim leaves no spend of the v6 output behind when it is
# disconnected, and the next refund is taken. A claim with one input returns
# and keeps a refund out. A block's claim that sets a lock time does not
# return, nor the spend below it.
# Sections 26 to 28: rule (i) for a claim whose second input is an output of
# a waiting transaction: on the orphan path, twelve times from one peer, and
# from a mempool.dat written in each order.
#

import hashlib
import os
import struct
from decimal import Decimal
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import (assert_equal, assert_raises_jsonrpc, bytes_to_hex_str, connect_nodes_bi,
                                 hex_str_to_bytes, p2p_port, start_node, start_nodes, stop_node, sync_blocks)
from test_framework.mininode import (COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, FromHex,
                                     NetworkThread, NodeConn, SingleNodeConnCB, msg_witness_tx, ser_uint256,
                                     wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.script import (CScript, OP_1, OP_6, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_ELSE, OP_ENDIF,
                                   OP_IF)

# The refund branch waits for this height, below the height the outputs mature at.
LOCK_HEIGHT = 50
WITNESS_SCRIPT = bytes(CScript([OP_IF, OP_1, OP_ELSE, LOCK_HEIGHT, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1, OP_ENDIF]))
V6_OUTPUT = CScript([OP_6, hashlib.sha256(WITNESS_SCRIPT).digest()])
# A witness v1 output for the spends to pay.
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
# The last witness item as the builders send it: 0x00 and 1,312 bytes.
TRAILER = b'\x00' + b'\x11' * 1312
FUNDED = 100 * COIN
OUTPUTS = 64
# An output beside the first of a spend that is made wide.
SMALL = COIN // 50
LOW = COIN // 100
HIGH = COIN
# Rates in base units a virtual byte: the relay floor, a claim below the
# template's floor of 1,000, and a refund above it.
FLOOR_RATE = 100
CLAIM_RATE = 300
REFUND_RATE = 1201

# A sequence that leaves a lock time in force and does not signal replacement.
NO_SIGNAL = 0xfffffffe
# The highest sequence that signals replacement.
SIGNAL = 0xfffffffd
CONFLICT = "258: txn-mempool-conflict"
CONFLICT_LOGGED = "txn-mempool-conflict (code 258)"
MULTI_INPUT = "64: v6-multi-input"
BELOW_LOCKED = "64: v6-locktime-parent"
BELOW_LOCKED_LOGGED = ("v6-locktime-parent, input 0 spends an output of a waiting spend of a witness v6 output "
                       "that sets a lock time (code 64)")
INSUFFICIENT_FEE = "66: insufficient fee"
UNCHECKED = "64: v6-locktime-unchecked"
UNCHECKED_LOGGED = "v6-locktime-unchecked, the script checked no lock time above zero (code 64)"
IMPORTED = "Imported mempool transactions from disk: "
MISSING_INPUTS = "Missing inputs"
# The budget of a peer for refusals by scripts with no score
# (unscored-refusal-budget.py). Rule (iv) alone counts toward it here, and
# that test holds its count.
BUDGET = 10
ARGS = ["-acceptnonstdtxn=0", "-debug=mempoolrej"]


def multi_input_logged(inputs, v6):
    return "v6-multi-input, %d inputs, %d of them witness v6 outputs (code 64)" % (inputs, v6)


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.rejects = []
        self.asked = []
        self.closed = False

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason, message.data))

    def on_getdata(self, conn, message):
        self.asked.extend(inv.hash for inv in message.inv)

    def on_close(self, conn):
        self.closed = True

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)


class V6ReplacementTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.used = 0

    def add_options(self, parser):
        parser.add_option("--earlier-binary", dest="earlier_binary", default=os.getenv("SOQUCOIND_EARLIER"),
                          help="A soqucoind built before the rules, to write the mempool.dat of section 8; "
                               "the test's own binary writes it where none is given")
        parser.add_option("--from-section", dest="from_section", default=1, type="int",
                          help="The first section to run (default 1)")

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS] * self.num_nodes)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.peer = Peer()
        self.peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], self.peer,
                                          services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        self.peer.wait_for_verack()

    # The transactions.

    def output(self):
        """The index of a v6 output of the funding transaction no section has used."""
        self.used += 1
        assert self.used <= OUTPUTS
        return self.used - 1

    def spend(self, n, selector, fee, lock_time, sequence=NO_SIGNAL, pay_to=PLAIN_OUTPUT, funding=None, outs=0):
        """Spends output n of the funding transaction, or of `funding`, to
        one output and `outs` small ones more, with the witness [selector]
        [witnessScript] [trailer]."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.nLockTime = lock_time
        tx.vin.append(CTxIn(COutPoint((funding or self.funding).sha256, n), b'', sequence))
        tx.vout.append(CTxOut(FUNDED - fee - outs * SMALL, pay_to))
        tx.vout.extend([CTxOut(SMALL, PLAIN_OUTPUT)] * outs)
        witness = CTxInWitness()
        witness.scriptWitness.stack = [selector, WITNESS_SCRIPT, TRAILER]
        tx.wit.vtxinwit = [witness]
        tx.rehash()
        return tx

    def spend_two(self, outs, selector, fee, lock_time, sequence):
        """Spends the outputs `outs` of the funding transaction in one
        transaction, every input at `sequence`."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.nLockTime = lock_time
        tx.wit.vtxinwit = []
        for n in outs:
            tx.vin.append(CTxIn(COutPoint(self.funding.sha256, n), b'', sequence))
            witness = CTxInWitness()
            witness.scriptWitness.stack = [selector, WITNESS_SCRIPT, TRAILER]
            tx.wit.vtxinwit.append(witness)
        tx.vout.append(CTxOut(FUNDED * len(outs) - fee, PLAIN_OUTPUT))
        tx.rehash()
        return tx

    def claim(self, n, fee, sequence=NO_SIGNAL):
        return self.spend(n, b'\x01', fee, 0, sequence)

    def refund(self, n, fee, lock_time=LOCK_HEIGHT, pay_to=PLAIN_OUTPUT):
        return self.spend(n, b'', fee, lock_time, NO_SIGNAL, pay_to)

    def at(self, rate):
        """The fee of a spend of one v6 output at `rate` base units a virtual byte."""
        return rate * self.size

    def locked_claim(self, n, rate, outs=0, lock_time=1, sequence=NO_SIGNAL):
        """A spend of output n by the claim branch that sets a lock time, at
        `rate` base units a virtual byte of its own size, with `outs` more
        outputs."""
        probe = self.spend(n, b'\x01', LOW, lock_time, sequence, outs=outs)
        size = self.nodes[0].decoderawtransaction(bytes_to_hex_str(probe.serialize_with_witness()))['vsize']
        return self.spend(n, b'\x01', rate * size, lock_time, sequence, outs=outs)

    def claim_with_coin(self, n, coin, fee, sequence=SIGNAL, parent=None):
        """A claim of output n that spends an output of the first node's
        wallet beside it. The wallet signs its own input, and the contract's
        needs no signature. `parent` is the transaction that makes the coin,
        where the node does not hold it yet."""
        coin_value = int(coin['amount'] * COIN)
        unsigned = CTransaction()
        unsigned.nVersion = 2
        unsigned.vin.append(CTxIn(COutPoint(self.funding.sha256, n), b'', sequence))
        unsigned.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), b'', sequence))
        unsigned.vout.append(CTxOut(FUNDED + coin_value - fee, PLAIN_OUTPUT))
        known = [] if parent is None else [{"txid": parent.hash, "vout": coin['vout'], "amount": coin['amount'],
                                            "scriptPubKey": bytes_to_hex_str(parent.vout[coin['vout']].scriptPubKey)}]
        tx = FromHex(CTransaction(),
                     self.nodes[0].signrawtransaction(bytes_to_hex_str(unsigned.serialize()), known)['hex'])
        assert len(tx.wit.vtxinwit[1].scriptWitness.stack) > 0
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x01', WITNESS_SCRIPT, TRAILER]
        tx.rehash()
        return tx

    def coin_alone(self, coin, fee_in_coins):
        """A spend of an output of the first node's wallet alone, to a new
        address of that wallet. It sets no lock time and does not signal."""
        first = self.nodes[0]
        raw = first.createrawtransaction([{"txid": coin['txid'], "vout": coin['vout']}],
                                         {first.getnewaddress(): coin['amount'] - fee_in_coins})
        signed = first.signrawtransaction(raw)
        assert signed['complete']
        tx = FromHex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx

    def wallet_spend(self, coin, fee_in_coins):
        """A spend of `coin`, an output of the first node's wallet, that
        signals replacement and pays one output to a new address of that
        wallet. Returns the transaction and its output as a coin."""
        first = self.nodes[0]
        value = coin['amount'] - fee_in_coins
        raw = first.createrawtransaction([{"txid": coin['txid'], "vout": coin['vout'], "sequence": SIGNAL}],
                                         {first.getnewaddress(): value})
        signed = first.signrawtransaction(raw)
        assert signed['complete']
        tx = FromHex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx, {'txid': tx.hash, 'vout': 0, 'amount': value}

    def priority_coin(self):
        """The output of the first node's wallet with the greatest amount
        times confirmations. A template's priority space takes a spend of it
        ahead of a spend of a contract output."""
        return max(self.nodes[0].listunspent(), key=lambda coin: coin['amount'] * coin['confirmations'])

    def wallet_script(self):
        """The output script of a new address of the first node's wallet."""
        first = self.nodes[0]
        return hex_str_to_bytes(first.validateaddress(first.getnewaddress())['scriptPubKey'])

    def wallet_child(self, parent, fee_in_coins):
        """A spend of output 0 of `parent`, which pays the first node's
        wallet, signed by that wallet."""
        first = self.nodes[0]
        value = Decimal(parent.vout[0].nValue) / COIN
        raw = first.createrawtransaction([{"txid": parent.hash, "vout": 0}],
                                         {first.getnewaddress(): value - fee_in_coins})
        signed = first.signrawtransaction(raw, [{"txid": parent.hash, "vout": 0, "amount": value,
                                                 "scriptPubKey": bytes_to_hex_str(parent.vout[0].scriptPubKey)}])
        assert signed['complete']
        tx = FromHex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx

    def wallet_funding(self, coin):
        """A spend of `coin`, an output of the first node's wallet, that the
        wallet signs: output 0 is a v6 output of FUNDED, and the rest less a
        fee of HIGH returns to the wallet."""
        change = int(coin['amount'] * COIN) - FUNDED - HIGH
        assert change > 0
        unsigned = CTransaction()
        unsigned.nVersion = 2
        unsigned.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), b'', 0xffffffff))
        unsigned.vout.append(CTxOut(FUNDED, V6_OUTPUT))
        unsigned.vout.append(CTxOut(change, self.wallet_script()))
        signed = self.nodes[0].signrawtransaction(bytes_to_hex_str(unsigned.serialize()))
        assert signed['complete']
        tx = FromHex(CTransaction(), signed['hex'])
        tx.rehash()
        return tx

    def block_with(self, txs):
        """A block on the first node's tip that holds `txs`."""
        first = self.nodes[0]
        tip = first.getblockheader(first.getbestblockhash())
        block = create_block(int(tip['hash'], 16), create_coinbase(tip['height'] + 1),
                             max(int(time.time()), tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.vtx.extend(txs)
        block.hashMerkleRoot = block.calc_merkle_root()
        add_witness_commitment(block)
        block.solve()
        return block

    def block_after(self, parent, height):
        """An empty block at `height` on the block `parent`."""
        block = create_block(parent.sha256, create_coinbase(height), parent.nTime + 1)
        block.nVersion = 4
        block.nBits = parent.nBits
        block.solve()
        return block

    def take_block(self, block):
        """The first node takes `block` as its tip, and every node follows."""
        assert_equal(self.nodes[0].submitblock(bytes_to_hex_str(block.serialize(True))), None)
        sync_blocks(self.nodes)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), block.hash)

    def write_mempool_file(self, i, txs):
        """Writes the mempool.dat of node i, which is stopped: version 1,
        the transactions in the order given, each with the time now and no
        fee delta, and no deltas after them."""
        path = os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "mempool.dat")
        with open(path, "wb") as f:
            f.write(struct.pack("<QQ", 1, len(txs)))
            for tx in txs:
                f.write(tx.serialize_with_witness())
                f.write(struct.pack("<qq", int(time.time()), 0))
            f.write(b"\x00")

    def start_second_on(self, txs, logged):
        """The second node, which is stopped, is started on a mempool.dat
        that holds `txs`. Its log line for the file ends with `logged`,
        where one is given. It is linked to the other two again."""
        self.write_mempool_file(1, txs)
        imports = self.debug_log(1).count(IMPORTED)
        second = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS)
        assert wait_until(lambda: self.debug_log(1).count(IMPORTED) == imports + 1, timeout=60), \
            "the second node did not log that it read mempool.dat"
        last = [line for line in self.debug_log(1).splitlines() if IMPORTED in line][-1]
        assert logged is None or last.endswith(IMPORTED + logged), last
        self.join(0, 1)
        self.join(1, 2)
        sync_blocks(self.nodes)
        return second

    # The nodes.

    def orphans_then(self, orphans, parent):
        """The peer sends the first node `orphans`, each of which spends an
        output of `parent`, a transaction the node does not hold. The node
        takes none into its mempool and asks the peer for `parent`. The peer
        then sends it. The node answers a ping only once it has judged every
        orphan the arrival freed, so each is judged when this returns."""
        first = self.nodes[0]
        pool = first.getrawmempool()
        for tx in orphans:
            self.peer.send_and_ping(msg_witness_tx(tx))
        assert_equal(first.getrawmempool(), pool)
        assert wait_until(lambda: parent.sha256 in self.peer.asked, timeout=60), \
            "the first node did not ask for %s" % parent.hash
        self.peer.send_and_ping(msg_witness_tx(parent))
        assert self.peer.sync_with_ping()
        assert not self.peer.closed
        assert_equal(sum(self.scores(first)), 0)

    def send(self, node, tx):
        assert_equal(node.sendrawtransaction(bytes_to_hex_str(tx.serialize_with_witness())), tx.hash)

    def announce(self, node, tx):
        """A node announces a transaction it holds when it is given it again."""
        assert tx.hash in node.getrawmempool()
        self.send(node, tx)

    def refused(self, nodes, tx, reason):
        """sendrawtransaction refuses `tx` on each node with exactly `reason`."""
        for node in nodes:
            try:
                node.sendrawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))
            except JSONRPCException as e:
                assert_equal((e.error['code'], e.error['message']), (-26, reason))
            else:
                raise AssertionError("%s was not refused" % tx.hash)

    def kept_out(self, nodes, tx, waiting):
        """Each node refuses `tx`, by whichever rule it meets first, and
        keeps `waiting`."""
        for node in nodes:
            assert_raises_jsonrpc(-26, None, node.sendrawtransaction, bytes_to_hex_str(tx.serialize_with_witness()))
            assert_equal(node.getrawmempool(), [waiting.hash])

    def refused_from_peer(self, tx, reason):
        """A peer sends `tx`; the first node refuses it with `reason`, as its
        log states, and stays connected to the peer."""
        self.peer.send_and_ping(msg_witness_tx(tx))
        assert self.peer.sync_with_ping()
        lines = [line for line in self.debug_log(0).splitlines() if "%s from peer=" % tx.hash in line]
        assert_equal(len(lines), 1)
        assert "was not accepted: %s" % reason in lines[0], lines[0]
        assert not self.peer.closed

    def scores(self, node):
        return [peer['banscore'] for peer in node.getpeerinfo()]

    def debug_log(self, i):
        with open(os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def wait_for_pools(self, expected, nodes=None):
        """The mempools of `nodes`, or of every node, hold exactly the transactions named."""
        want = sorted(tx.hash for tx in expected)
        for node in (self.nodes if nodes is None else nodes):
            assert wait_until(lambda: sorted(node.getrawmempool()) == want, timeout=60), \
                "a mempool holds %s and not %s" % (sorted(node.getrawmempool()), want)

    def cut(self, a, b):
        """Ends the link between nodes a and b."""
        before = [len(self.nodes[i].getpeerinfo()) for i in (a, b)]
        self.nodes[a].disconnectnode("127.0.0.1:%d" % p2p_port(b))
        self.nodes[b].disconnectnode("127.0.0.1:%d" % p2p_port(a))
        for i, count in zip((a, b), before):
            assert wait_until(lambda: len(self.nodes[i].getpeerinfo()) == count - 2, timeout=30)

    def join(self, a, b):
        connect_nodes_bi(self.nodes, a, b)

    def mine(self, node, expected, left=()):
        """`node` makes a block that holds `expected`; every mempool then
        holds exactly `left`."""
        mined = node.generate(1)[0]
        sync_blocks(self.nodes)
        for other in self.nodes:
            assert_equal(other.getbestblockhash(), mined)
            for tx in expected:
                assert tx.hash in other.getblock(mined)['tx'], "the block does not hold %s" % tx.hash
            assert_equal(sorted(other.getrawmempool()), sorted(tx.hash for tx in left))
        return mined

    def run_test(self):
        first = self.nodes[0]
        t = int(time.time())

        # Block 1 pays the witness v6 outputs from its coinbase. Regtest's
        # coinbase maturity is 60, so they are spendable from block 61, above
        # the lock height. Four more blocks give the first node's wallet four
        # spendable outputs of its own.
        tip = first.getblockheader(first.getbestblockhash())
        coinbase = create_coinbase(tip['height'] + 1)
        coinbase.vout = [CTxOut(FUNDED, V6_OUTPUT)] * OUTPUTS
        coinbase.rehash()
        funding_block = create_block(int(tip['hash'], 16), coinbase, max(t, tip['mediantime'] + 1))
        funding_block.nVersion = 4
        funding_block.nBits = int(tip['bits'], 16)
        funding_block.solve()
        self.funding = funding_block.vtx[0]
        assert_equal(first.submitblock(bytes_to_hex_str(funding_block.serialize())), None)
        first.generate(64)
        sync_blocks(self.nodes)
        assert_equal(first.getblockchaininfo()['activation_heights']['p2wsh_dilithium'], 0)
        assert first.getblockcount() > LOCK_HEIGHT
        assert len(first.listunspent()) >= 4

        # A claim and a refund have one virtual size, the size a mempool
        # prices them at.
        sizes = [first.decoderawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))['vsize']
                 for tx in (self.refund(0, LOW), self.claim(0, LOW))]
        assert_equal(sizes[0], sizes[1])
        self.size = sizes[0]
        assert self.at(FLOOR_RATE) < self.at(CLAIM_RATE) < self.at(REFUND_RATE) < LOW < HIGH

        sections = [self.section_1, self.section_2_to_4, self.section_2_to_4, self.section_2_to_4,
                    self.section_5, self.section_6, self.section_7, self.section_8, self.section_9,
                    self.section_10, self.section_11, self.section_12, self.section_13, self.section_14,
                    self.section_15, self.section_16, self.section_17, self.section_18, self.section_19,
                    self.section_20, self.section_21, self.section_22, self.section_23, self.section_24,
                    self.section_25, self.section_26, self.section_27, self.section_28]
        ran = []
        for number, section in enumerate(sections, 1):
            if number >= self.options.from_section and section not in ran:
                print("section %d" % number)
                section()
                ran.append(section)

    def section_1(self):
        first = self.nodes[0]
        # 1. A refund waits and a peer sends a claim that pays more. The
        #    refund's sequence does not signal replacement and its lock time
        #    is the lock height. Every node takes the refund at the size
        #    measured, and every node then holds the claim in its place.
        n = self.output()
        refund = self.refund(n, LOW)
        self.send(first, refund)
        self.wait_for_pools([refund])
        assert_equal(first.getmempoolentry(refund.hash)['size'], self.size)
        claim = self.claim(n, HIGH)
        self.peer.send_and_ping(msg_witness_tx(claim))
        self.wait_for_pools([claim])
        self.mine(self.nodes[1], [claim])

    def section_2_to_4(self):
        first, second = self.nodes[0], self.nodes[1]
        # 2. The other order. A claim waits: no lock time, and a sequence that
        #    does not signal. A peer sends a refund that pays more. The node
        #    keeps the claim and stays connected to the peer, and
        #    sendrawtransaction refuses the refund on every node as a
        #    conflict.
        n = self.output()
        waiting_claim = self.claim(n, LOW)
        self.send(first, waiting_claim)
        self.wait_for_pools([waiting_claim])
        late_refund = self.refund(n, HIGH)
        self.refused_from_peer(late_refund, CONFLICT_LOGGED)
        self.refused(self.nodes, late_refund, CONFLICT)
        self.wait_for_pools([waiting_claim])

        # 3. Between two spends that set a lock time the fee rules decide. A
        #    second refund at the fee of a waiting refund has the same rate,
        #    which is not higher: refused by the rate rule, as the first
        #    node's log states for the copy a peer sends. A claim at the
        #    relay floor, a fraction of the refund's fee, takes the refund's
        #    place on every node.
        n = self.output()
        cheap_refund = self.refund(n, LOW)
        self.send(first, cheap_refund)
        self.wait_for_pools([waiting_claim, cheap_refund])
        equal_refund = self.refund(n, LOW, LOCK_HEIGHT + 1)
        self.refused([first], equal_refund, INSUFFICIENT_FEE)
        self.peer.send_and_ping(msg_witness_tx(equal_refund))
        lines = [line for line in self.debug_log(0).splitlines() if "%s from peer=" % equal_refund.hash in line]
        assert_equal(len(lines), 1)
        assert "insufficient fee, rejecting replacement %s; new feerate" % equal_refund.hash in lines[0], lines[0]
        assert "<= old feerate" in lines[0], lines[0]
        #    A peer's claim one unit below the floor is refused as any
        #    transaction below it is, and the refund stays.
        below_floor = self.claim(n, self.at(FLOOR_RATE) - 1)
        self.refused_from_peer(below_floor, "rate limited free transaction (code 66)")
        self.wait_for_pools([waiting_claim, cheap_refund])
        floor_claim = self.claim(n, self.at(FLOOR_RATE))
        self.peer.send_and_ping(msg_witness_tx(floor_claim))
        self.wait_for_pools([waiting_claim, floor_claim])

        # 4. Mined. The second node's next block holds the two claims.
        self.mine(second, [waiting_claim, floor_claim])

    def section_5(self):
        first, second = self.nodes[0], self.nodes[1]
        # 5. One input. A refund waits. A claim that brings an output of the
        #    first node's wallet for its fee is refused on every node and
        #    from a peer, with a signal and without. The refund keeps its
        #    place and the second node mines it.
        n = self.output()
        refund = self.refund(n, LOW)
        self.send(first, refund)
        self.wait_for_pools([refund])
        coin = first.listunspent()[0]
        for sequence in (SIGNAL, NO_SIGNAL):
            fee_claim = self.claim_with_coin(n, coin, HIGH, sequence)
            self.refused(self.nodes, fee_claim, MULTI_INPUT)
            self.refused_from_peer(fee_claim, multi_input_logged(2, 1))
        self.wait_for_pools([refund])
        self.mine(second, [refund])

    def section_6(self):
        # 6. Two v6 outputs in one transaction: a refund of both, a claim of
        #    both that signals, and a claim of both with no lock time and no
        #    signal. Each is refused on every node and from a peer.
        outs = [self.output(), self.output()]
        for tx in (self.spend_two(outs, b'', LOW, LOCK_HEIGHT, NO_SIGNAL),
                   self.spend_two(outs, b'\x01', LOW, 0, SIGNAL),
                   self.spend_two(outs, b'\x01', LOW, 0, NO_SIGNAL)):
            self.refused(self.nodes, tx, MULTI_INPUT)
            self.refused_from_peer(tx, multi_input_logged(2, 2))
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])

    def section_7(self):
        first, second = self.nodes[0], self.nodes[1]
        # 7. No refusal here costs a peer anything. One peer sends BUDGET + 2
        #    different refunds of two v6 outputs, each refused by rule (i);
        #    BUDGET + 2 different spends of the output of a waiting refund,
        #    each refused by rule (iii); and BUDGET + 2 different refunds
        #    over a waiting claim that signals, each refused as a conflict.
        #    The first two kinds are answered with code 64 and their reason.
        #    The code of the third is an internal one, so no reject message
        #    answers it. The ban scores stay 0 and the peer stays connected,
        #    past the budget for refusals by scripts. The node then takes a
        #    transaction from the peer.
        outs = [self.output(), self.output()]
        answered = len(self.peer.rejects)
        for i in range(BUDGET + 2):
            refund_of_two = self.spend_two(outs, b'', LOW + i, LOCK_HEIGHT, NO_SIGNAL)
            self.refused_from_peer(refund_of_two, multi_input_logged(2, 2))
            assert_equal(self.peer.rejects[-1], (64, b"v6-multi-input", refund_of_two.sha256))
            assert_equal(sum(self.scores(first)), 0)
        assert_equal(len(self.peer.rejects), answered + BUDGET + 2)

        refund = self.refund(self.output(), LOW, pay_to=self.wallet_script())
        self.send(first, refund)
        self.wait_for_pools([refund])
        for i in range(BUDGET + 2):
            child = self.wallet_child(refund, Decimal(LOW + i) / COIN)
            self.refused_from_peer(child, BELOW_LOCKED_LOGGED)
            assert_equal(self.peer.rejects[-1], (64, b"v6-locktime-parent", child.sha256))
            assert_equal(sum(self.scores(first)), 0)
        assert_equal(len(self.peer.rejects), answered + 2 * (BUDGET + 2))

        n = self.output()
        signalling_claim = self.claim(n, LOW, SIGNAL)
        self.send(first, signalling_claim)
        self.wait_for_pools([refund, signalling_claim])
        for i in range(BUDGET + 2):
            self.refused_from_peer(self.refund(n, HIGH + i), CONFLICT_LOGGED)
            assert_equal(sum(self.scores(first)), 0)
        assert_equal(len(self.peer.rejects), answered + 2 * (BUDGET + 2))

        taken = self.claim(self.output(), LOW)
        self.peer.send_and_ping(msg_witness_tx(taken))
        self.wait_for_pools([refund, signalling_claim, taken])
        self.mine(second, [refund, signalling_claim, taken])

    def section_8(self):
        first = self.nodes[0]
        # 8. A mempool written before the rules and loaded under them. The
        #    second node is started again, from --earlier-binary where one is
        #    given. It takes a refund that pays the first node's wallet.
        #    Where its binary is the earlier one it also takes a spend of the
        #    refund's output, a claim that brings a wallet output, and a
        #    refund of two v6 outputs, which the first node refuses from it
        #    with no score. It is stopped, which writes mempool.dat, and
        #    started from the test's binary: the refund waits and the other
        #    three are not loaded. A claim at the relay floor then takes the
        #    refund's place on every node.
        earlier = self.options.earlier_binary
        stop_node(self.nodes[1], 1)
        second = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS, binary=earlier)
        self.join(0, 1)
        self.join(1, 2)
        sync_blocks(self.nodes)
        n = self.output()
        refund = self.refund(n, LOW, pay_to=self.wallet_script())
        self.send(second, refund)
        self.wait_for_pools([refund])
        written = [refund]
        outs = [self.output(), self.output()]
        m = self.output()
        if earlier:
            child = self.wallet_child(refund, Decimal(LOW) / COIN)
            fee_claim = self.claim_with_coin(m, first.listunspent()[0], HIGH)
            refund_of_two = self.spend_two(outs, b'', 2 * HIGH, LOCK_HEIGHT, NO_SIGNAL)
            for tx in (child, fee_claim, refund_of_two):
                self.send(second, tx)
                heard = "%s from peer=" % tx.hash
                assert wait_until(lambda: heard in self.debug_log(0), timeout=60), \
                    "the first node did not hear of %s" % tx.hash
                written.append(tx)
            log = self.debug_log(0)
            for tx, reason in ((child, BELOW_LOCKED_LOGGED), (fee_claim, multi_input_logged(2, 1)),
                               (refund_of_two, multi_input_logged(2, 2))):
                lines = [line for line in log.splitlines() if "%s from peer=" % tx.hash in line]
                assert lines and all("was not accepted: %s" % reason in line for line in lines), lines
            assert_equal(sum(self.scores(first)), 0)
            assert_equal(sorted(second.getrawmempool()), sorted(tx.hash for tx in written))
        stop_node(second, 1)
        assert os.path.isfile(os.path.join(self.options.tmpdir, "node1", "regtest", "mempool.dat"))
        second = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS)
        loaded = "Imported mempool transactions from disk: 1 successes, %d failed, 0 expired" % (len(written) - 1)
        assert wait_until(lambda: loaded in self.debug_log(1), timeout=60), "the second node did not log: " + loaded
        assert_equal(second.getrawmempool(), [refund.hash])
        self.join(0, 1)
        self.join(1, 2)
        floor_claim = self.claim(n, self.at(FLOOR_RATE))
        self.send(second, floor_claim)
        self.wait_for_pools([floor_claim])
        self.mine(second, [floor_claim])

    def section_9(self):
        first, second = self.nodes[0], self.nodes[1]
        # 9. The three sends with a v6 output as the claim's second input,
        #    made at the second node. A refund waits on every node. The claim
        #    of its output and of a second v6 output, which signals, is
        #    refused on every node, so the refund keeps its place. The spend
        #    of the second output alone meets no conflict and is taken. Every
        #    mempool then holds a spend of the first output, and the second
        #    node's next block holds it.
        a, b = self.output(), self.output()
        refund = self.refund(a, LOW)
        self.send(second, refund)
        self.wait_for_pools([refund])
        claim_of_two = self.spend_two([a, b], b'\x01', HIGH, 0, SIGNAL)
        self.refused(self.nodes, claim_of_two, MULTI_INPUT)
        self.wait_for_pools([refund])
        second_alone = self.claim(b, 2 * HIGH)
        self.send(second, second_alone)
        self.wait_for_pools([refund, second_alone])
        self.mine(second, [refund, second_alone])

    def section_10(self):
        first, second = self.nodes[0], self.nodes[1]
        # 10. The four sends. A refund waits on every node. The first node's
        #     wallet sends a parent that spends a confirmed coin and signals,
        #     and a child of the parent. A claim that spends the refund's v6
        #     output and the parent's output would take the place of the
        #     refund and of the child and wait below the parent, and a second
        #     spend of the coin would then take it out with the parent. The
        #     claim is refused on every node and from a peer, with code 64
        #     and its reason and no score. The second spend of the coin
        #     replaces the parent and the child, the refund keeps its place
        #     on every node, and the second node's next block holds it.
        n = self.output()
        refund = self.refund(n, LOW)
        self.send(first, refund)
        self.wait_for_pools([refund])
        coin = first.listunspent()[0]
        fee = Decimal(LOW) / COIN
        parent, parent_output = self.wallet_spend(coin, fee)
        self.send(first, parent)
        child, _ = self.wallet_spend(parent_output, fee)
        self.send(first, child)
        self.wait_for_pools([refund, parent, child])
        claim_below = self.claim_with_coin(n, parent_output, HIGH)
        self.refused(self.nodes, claim_below, MULTI_INPUT)
        self.refused_from_peer(claim_below, multi_input_logged(2, 1))
        assert_equal(self.peer.rejects[-1], (64, b"v6-multi-input", claim_below.sha256))
        assert_equal(sum(self.scores(first)), 0)
        self.wait_for_pools([refund, parent, child])
        again = self.coin_alone(coin, 2)
        self.send(first, again)
        self.wait_for_pools([refund, again])
        self.mine(second, [refund, again])

    def section_11(self):
        first, second = self.nodes[0], self.nodes[1]
        # 11. The race on two nodes, the payer's and a producer. With the
        #     link between them down, the producer takes a claim below the
        #     template's floor and the payer's node takes the payer's refund,
        #     which pays four times the claim's rate. The link comes up and
        #     each node announces what it holds. The producer refuses the
        #     refund, as before the rule. The payer's node takes the claim in
        #     the refund's place, so the payer reads the secret from its own
        #     node, and it refuses the payer's next refund. The producer's
        #     block holds the claim.
        n = self.output()
        self.cut(0, 1)
        claim = self.claim(n, self.at(CLAIM_RATE))
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(second, claim)
        self.send(first, refund)
        self.join(0, 1)
        self.announce(second, claim)
        self.announce(first, refund)
        self.wait_for_pools([claim])
        next_refund = self.refund(n, self.at(REFUND_RATE + 10))
        self.refused(self.nodes, next_refund, CONFLICT)
        self.mine(second, [claim])

    def section_12(self):
        first, second, third = self.nodes
        # 12. Three nodes in a line: the payer's, a node between, and the
        #     producer. The payer's node and the node between hold the refund
        #     when the producer, which holds the claim, is linked to the node
        #     between. The claim crosses the node between and the payer's
        #     node holds it.
        n = self.output()
        self.cut(1, 2)
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund], [first, second])
        claim = self.claim(n, self.at(CLAIM_RATE))
        self.send(third, claim)
        self.join(1, 2)
        self.announce(third, claim)
        self.wait_for_pools([claim])
        self.mine(third, [claim])

    def section_13(self):
        first, second, third = self.nodes
        # 13. The second input. The payee's claim spends the v6 output and a
        #     second output of its own, a wallet coin and then a second v6
        #     output. Another spend of that second output, in the form that
        #     opts out, waits beside the refund at the payer's node and the
        #     node between, so they refuse the claim as a conflict. The
        #     producer, which holds neither, refuses the claim by rule (i).
        #     Linked again, the producer takes the refund and mines it.
        for second_is_v6 in (False, True):
            n = self.output()
            self.cut(1, 2)
            refund = self.refund(n, self.at(REFUND_RATE))
            if second_is_v6:
                m = self.output()
                other = self.claim(m, LOW)
                claim = self.spend_two([n, m], b'\x01', LOW, 0, NO_SIGNAL)
            else:
                coin = first.listunspent()[0]
                other = self.coin_alone(coin, 1)
                claim = self.claim_with_coin(n, coin, LOW, NO_SIGNAL)
            self.send(first, refund)
            self.send(first, other)
            self.wait_for_pools([refund, other], [first, second])
            self.refused([third], claim, MULTI_INPUT)
            self.refused([first, second], claim, CONFLICT)
            self.join(1, 2)
            self.announce(second, refund)
            self.announce(second, other)
            self.wait_for_pools([refund, other])
            self.mine(third, [refund, other])

    def section_14(self):
        first, second = self.nodes[0], self.nodes[1]
        # 14. The claim that sets a lock time. Its script checked none, so
        #     rule (iv) refuses it on every node and from a peer, with code
        #     64 and its reason and no score. A waiting spend that sets a
        #     lock time is then a refund. One waits on every node and pays
        #     the first node's wallet. Twenty-four transactions in a line
        #     below it would name more fees than a second refund pays. The
        #     first is refused on every node and from a peer, and each after
        #     it has no input to spend. A second refund that pays more than
        #     the first alone takes its place on every node and is mined.
        n = self.output()
        locked_claim = self.spend(n, b'\x01', LOW, 1, NO_SIGNAL, self.wallet_script())
        self.refused(self.nodes, locked_claim, UNCHECKED)
        self.refused_from_peer(locked_claim, UNCHECKED_LOGGED)
        assert_equal(self.peer.rejects[-1], (64, b"v6-locktime-unchecked", locked_claim.sha256))
        assert_equal(sum(self.scores(first)), 0)
        waiting_refund = self.refund(n, LOW, pay_to=self.wallet_script())
        self.send(first, waiting_refund)
        self.wait_for_pools([waiting_refund])
        below = self.wallet_child(waiting_refund, 1)
        self.refused(self.nodes, below, BELOW_LOCKED)
        self.refused_from_peer(below, BELOW_LOCKED_LOGGED)
        assert_equal(self.peer.rejects[-1], (64, b"v6-locktime-parent", below.sha256))
        assert_equal(sum(self.scores(first)), 0)
        parent = below
        for _ in range(23):
            parent = self.wallet_child(parent, 1)
            assert_raises_jsonrpc(-25, MISSING_INPUTS, first.sendrawtransaction,
                                  bytes_to_hex_str(parent.serialize_with_witness()))
        self.wait_for_pools([waiting_refund])
        refund = self.refund(n, 4 * LOW)
        self.send(first, refund)
        self.wait_for_pools([refund])
        self.mine(second, [refund])

    def section_15(self):
        first, second = self.nodes[0], self.nodes[1]
        # 15. A producer whose template leaves the claim out, in two
        #     settings. With -blockprioritysize=0 a claim below the
        #     template's floor enters no block. With -blockmintxfee=0.00001
        #     the claim is above the floor, and a standard lane with room for
        #     one of two transactions is taken by a wallet spend that pays a
        #     higher rate; a node takes a lane that small only with its
        #     wallet off. In each the payer's node and the node between hold
        #     the refund; the producer holds the claim and is linked. Every
        #     node then holds the claim. The producer's block does not hold
        #     it, and every node holds it after that block too, the payer's
        #     among them. A producer with the default template then mines it.
        #     The wallet spend is of the coin the priority space takes first:
        #     a spend of a small wallet output would stand behind the claim
        #     there, and the lane would hold the claim.
        filler = self.coin_alone(self.priority_coin(), Decimal("0.1"))
        filler_size = first.decoderawtransaction(bytes_to_hex_str(filler.serialize_with_witness()))['vsize']
        lane = 4 * (filler_size + self.size) - 1
        for setting, lane_full in ((["-blockprioritysize=0"], False),
                                   (["-blockmintxfee=0.00001", "-blocklaneweight=%d" % lane, "-disablewallet"],
                                    True)):
            stop_node(self.nodes[2], 2)
            third = self.nodes[2] = start_node(2, self.options.tmpdir, ARGS + setting)
            n = self.output()
            refund = self.refund(n, self.at(REFUND_RATE))
            self.send(first, refund)
            self.wait_for_pools([refund], [first, second])
            claim = self.claim(n, self.at(CLAIM_RATE))
            waiting = [claim, filler] if lane_full else [claim]
            for tx in waiting:
                self.send(third, tx)
            self.join(1, 2)
            for tx in waiting:
                self.announce(third, tx)
            self.wait_for_pools(waiting)
            mined = third.generatetoaddress(1, first.getnewaddress())[0]
            sync_blocks(self.nodes)
            block = third.getblock(mined)['tx']
            assert claim.hash not in block
            assert_equal(filler.hash in block, lane_full)
            self.wait_for_pools([claim])
            self.mine(second, [claim])
        stop_node(self.nodes[2], 2)
        self.nodes[2] = start_node(2, self.options.tmpdir, ARGS)
        self.join(1, 2)
        sync_blocks(self.nodes)

    def section_16(self):
        first, second = self.nodes[0], self.nodes[1]
        # 16. A claim and a refund do not take each other's place in turn. A
        #     refund waits on every node and a claim that signals takes its
        #     place at the relay floor. A refund that pays more is refused on
        #     every node and from a peer, as a conflict, and the claim keeps
        #     its place. A second claim that pays more takes the first
        #     claim's place by the fee rules, and a refund is refused again.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund])
        claim = self.claim(n, self.at(FLOOR_RATE), SIGNAL)
        self.send(first, claim)
        self.wait_for_pools([claim])
        next_refund = self.refund(n, LOW)
        self.refused(self.nodes, next_refund, CONFLICT)
        self.refused_from_peer(next_refund, CONFLICT_LOGGED)
        self.wait_for_pools([claim])
        second_claim = self.claim(n, HIGH)
        self.send(first, second_claim)
        self.wait_for_pools([second_claim])
        self.refused(self.nodes, self.refund(n, 2 * HIGH), CONFLICT)
        self.mine(second, [second_claim])

    def section_17(self):
        first, second = self.nodes[0], self.nodes[1]
        # 17. A copy of the claim under the same id with a witness the
        #     scripts refuse is sent first, by a peer of its own. The node
        #     refuses the copy and keeps the refund. It does not remember the
        #     id as refused: the claim with its true witness, sent by the
        #     other peer, takes the refund's place on every node.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund])
        claim = self.claim(n, self.at(CLAIM_RATE))
        copy = self.claim(n, self.at(CLAIM_RATE))
        copy.wit.vtxinwit[0].scriptWitness.stack = [b'\x01', WITNESS_SCRIPT + b'\x51', TRAILER]
        copy.rehash()
        assert_equal(copy.hash, claim.hash)
        sender = Peer()
        sender.add_connection(NodeConn('127.0.0.1', p2p_port(0), first, sender, services=NODE_NETWORK | NODE_WITNESS))
        sender.wait_for_verack()
        sender.send_message(msg_witness_tx(copy))
        refusal = "%s from peer=" % copy.hash
        assert wait_until(lambda: refusal in self.debug_log(0), timeout=60), "the first node did not refuse the copy"
        assert_equal(first.getrawmempool(), [refund.hash])
        self.peer.send_and_ping(msg_witness_tx(claim))
        self.wait_for_pools([claim])
        self.mine(second, [claim])

    def section_18(self):
        first, second, third = self.nodes
        # 18. testmempoolaccept accepts a transaction and then removes it
        #     (inherited). Given a claim over a waiting refund, it answers
        #     that the claim is allowed and leaves the caller's mempool with
        #     neither; the other nodes keep the refund. The refund is taken
        #     again when it is sent again.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund])
        claim = self.claim(n, self.at(CLAIM_RATE))
        answer = first.testmempoolaccept([bytes_to_hex_str(claim.serialize_with_witness())])
        assert_equal(answer[0]['allowed'], True)
        assert_equal(first.getrawmempool(), [])
        self.wait_for_pools([refund], [second, third])
        self.send(first, refund)
        self.wait_for_pools([refund])
        self.mine(second, [refund])

    def section_19(self):
        first, second = self.nodes[0], self.nodes[1]
        # 19. The orphan path. A peer sends the first node a transaction
        #     before the one that makes an input of it. The node keeps it
        #     out of its mempool, asks for the missing transaction, and
        #     judges the first when the second arrives.
        #     Rule (iii): a spend of a refund's output arrives before the
        #     refund. The refund then waits alone on every node.
        #     Rule (i): a claim that brings an output of a wallet spend
        #     arrives before that spend. The wallet spend then waits alone.
        #     Rule (ii): a refund and a claim of a v6 output arrive before
        #     the transaction that makes the output. The node judges the two
        #     in the order of their ids, and the claim's fee is chosen for
        #     each order. Judged after the refund, the claim pays less and
        #     takes its place. Judged before it, the claim signals and the
        #     refund that pays more does not take its place. The claim waits
        #     on every node in each order.
        #     The peer has no score and stays connected.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE), pay_to=self.wallet_script())
        below = self.wallet_child(refund, Decimal(LOW) / COIN)
        self.orphans_then([below], refund)
        self.wait_for_pools([refund])
        self.mine(second, [refund])

        n = self.output()
        wallet_spend, coin = self.wallet_spend(first.listunspent()[0], Decimal("0.1"))
        fee_claim = self.claim_with_coin(n, coin, HIGH, parent=wallet_spend)
        self.orphans_then([fee_claim], wallet_spend)
        self.wait_for_pools([wallet_spend])
        self.mine(second, [wallet_spend])

        below_refund_rate = REFUND_RATE - 101
        assert below_refund_rate >= 1000
        for claim_first in (False, True):
            funding = self.wallet_funding(max(first.listunspent(), key=lambda coin: coin['amount']))
            refund = self.spend(0, b'', self.at(REFUND_RATE), LOCK_HEIGHT, funding=funding)
            fee = self.at(below_refund_rate)
            claim = self.spend(0, b'\x01', fee, 0, SIGNAL, funding=funding)
            while (ser_uint256(claim.sha256) < ser_uint256(refund.sha256)) != claim_first:
                fee += 1
                claim = self.spend(0, b'\x01', fee, 0, SIGNAL, funding=funding)
            assert fee < self.at(REFUND_RATE)
            self.orphans_then([refund, claim], funding)
            self.wait_for_pools([funding, claim])
            self.mine(second, [funding, claim])

    def section_20(self):
        first, second, third = self.nodes
        # 20. A block that holds a refund is disconnected. The refund pays
        #     the first node's wallet.
        #     A spend of the refund's output is sent once a block holds the
        #     refund, and every node takes it. Every node then disconnects
        #     the block: the refund returns to the mempool above the spend
        #     that waited. The node between is stopped and started, and loads
        #     the refund alone from its mempool.dat. A claim at the relay
        #     floor takes the place of the refund and of the spend below it
        #     on every node, and is mined.
        #     The refund and a spend of its output in one block: every node
        #     disconnects it, and the refund returns alone. A claim at the
        #     relay floor takes its place and is mined.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE), pay_to=self.wallet_script())
        self.send(first, refund)
        self.wait_for_pools([refund])
        mined = self.mine(second, [refund])
        below = self.wallet_child(refund, 1)
        self.send(first, below)
        self.wait_for_pools([below])
        for node in self.nodes:
            node.invalidateblock(mined)
        self.wait_for_pools([refund, below])
        loaded = "Imported mempool transactions from disk: 1 successes, 1 failed, 0 expired"
        before = self.debug_log(1).count(loaded)
        stop_node(second, 1)
        second = self.nodes[1] = start_node(1, self.options.tmpdir, ARGS)
        assert wait_until(lambda: self.debug_log(1).count(loaded) == before + 1, timeout=60), \
            "the second node did not log: " + loaded
        assert_equal(second.getrawmempool(), [refund.hash])
        self.join(0, 1)
        self.join(1, 2)
        floor_claim = self.claim(n, self.at(FLOOR_RATE))
        self.send(third, floor_claim)
        self.wait_for_pools([floor_claim])
        self.mine(third, [floor_claim])

        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE), pay_to=self.wallet_script())
        below = self.wallet_child(refund, 1)
        block = self.block_with([refund, below])
        assert_equal(first.submitblock(bytes_to_hex_str(block.serialize(True))), None)
        sync_blocks(self.nodes)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), block.hash)
            assert_equal(node.getrawmempool(), [])
        for node in self.nodes:
            node.invalidateblock(block.hash)
        self.wait_for_pools([refund])
        floor_claim = self.claim(n, self.at(FLOOR_RATE))
        self.send(third, floor_claim)
        self.wait_for_pools([floor_claim])
        self.mine(third, [floor_claim])

    def section_21(self):
        first, second, third = self.nodes
        # 21. Rule (iv): the claim that sets a lock time and reaches the
        #     producer first. The payer's node and the node between hold the
        #     refund, which pays the higher rate. The claim is larger and
        #     names more fees at a lower rate, so before the rule the nodes
        #     that held the refund refused the claim by its rate and the
        #     producer that held the claim refused every refund by its fee.
        #     The producer refuses the claim, in each shape: wide at 300
        #     base units a virtual byte, at 999 and at the relay floor; with
        #     the refund's own lock time; signalling; with a lock time not
        #     reached and a final sequence; of the refund's size just below
        #     its rate; and at twice the refund's rate, which the fee rules
        #     would let take the refund's place. The nodes that hold the
        #     refund keep it. Linked again, the producer takes the refund and
        #     its next block holds it. The producer runs with
        #     -blockprioritysize=0, then with -blockmintxfee=0.00001, then
        #     with its default template and a payment ahead of the claim.
        wide = [dict(rate=CLAIM_RATE, outs=240),
                dict(rate=999, outs=70),
                dict(rate=FLOOR_RATE, outs=1100),
                dict(rate=CLAIM_RATE, outs=240, lock_time=LOCK_HEIGHT),
                dict(rate=CLAIM_RATE, outs=240, sequence=SIGNAL),
                dict(rate=CLAIM_RATE, outs=240, lock_time=499999999, sequence=0xffffffff),
                dict(rate=REFUND_RATE - 5),
                dict(rate=2 * REFUND_RATE)]
        for setting, shapes in ((["-blockprioritysize=0"], wide),
                                (["-blockmintxfee=0.00001"], [dict(rate=FLOOR_RATE + 10, outs=1120)]),
                                ([], [dict(rate=CLAIM_RATE, outs=1120)])):
            stop_node(self.nodes[2], 2)
            third = self.nodes[2] = start_node(2, self.options.tmpdir, ARGS + setting)
            self.join(1, 2)
            sync_blocks(self.nodes)
            for shape in shapes:
                n = self.output()
                self.cut(1, 2)
                refund = self.refund(n, self.at(REFUND_RATE))
                self.send(first, refund)
                self.wait_for_pools([refund], [first, second])
                claim = self.locked_claim(n, **shape)
                self.refused([third], claim, UNCHECKED)
                assert_equal(third.getrawmempool(), [])
                self.kept_out([first, second], claim, refund)
                waiting = [refund]
                if not setting:
                    waiting.append(self.coin_alone(self.priority_coin(), Decimal("0.1")))
                    self.send(third, waiting[1])
                self.join(1, 2)
                for tx, holder in zip(waiting, (second, third)):
                    self.announce(holder, tx)
                self.wait_for_pools(waiting)
                self.mine(third, waiting)

        #     From a peer, with nothing waiting: code 64 and the reason, no
        #     score, and the peer stays connected.
        n = self.output()
        claim = self.locked_claim(n, 2 * REFUND_RATE)
        answered = len(self.peer.rejects)
        self.refused_from_peer(claim, UNCHECKED_LOGGED)
        assert_equal(self.peer.rejects[-1], (64, b"v6-locktime-unchecked", claim.sha256))
        assert_equal(len(self.peer.rejects), answered + 1)
        assert_equal(sum(self.scores(first)), 0)
        self.wait_for_pools([])

        #     Under the id of a refund. A spend by the claim branch with the
        #     refund's lock time, sequence and output has the refund's id
        #     and another witness. A peer of its own sends it first. The
        #     node refuses it and does not remember the id as refused: the
        #     refund, sent by the other peer, is taken on every node.
        refund = self.refund(n, self.at(REFUND_RATE))
        twin = self.spend(n, b'\x01', self.at(REFUND_RATE), LOCK_HEIGHT)
        assert_equal(twin.hash, refund.hash)
        sender = Peer()
        sender.add_connection(NodeConn('127.0.0.1', p2p_port(0), first, sender, services=NODE_NETWORK | NODE_WITNESS))
        sender.wait_for_verack()
        sender.send_message(msg_witness_tx(twin))
        refusal = "%s from peer=" % twin.hash
        assert wait_until(lambda: refusal in self.debug_log(0), timeout=60), "the first node did not refuse the copy"
        lines = [line for line in self.debug_log(0).splitlines() if refusal in line]
        assert_equal(len(lines), 1)
        assert "was not accepted: %s" % UNCHECKED_LOGGED in lines[0], lines[0]
        assert_equal(first.getrawmempool(), [])
        self.peer.send_and_ping(msg_witness_tx(refund))
        self.wait_for_pools([refund])
        self.mine(second, [refund])

        #     From a mempool.dat: the second node is started on a file that
        #     holds a refund of one output and such a claim of another. It
        #     loads the refund alone.
        a, b = self.output(), self.output()
        refund = self.refund(a, self.at(REFUND_RATE))
        claim = self.locked_claim(b, 2 * REFUND_RATE)
        stop_node(self.nodes[1], 1)
        second = self.start_second_on([refund, claim], "1 successes, 1 failed, 0 expired")
        assert_equal(second.getrawmempool(), [refund.hash])
        self.announce(second, refund)
        self.wait_for_pools([refund])
        self.mine(second, [refund])

        #     On the orphan path: the claim arrives before the transaction
        #     that makes the v6 output, and is refused when that one
        #     arrives. The peer has no score and stays connected.
        funding = self.wallet_funding(max(first.listunspent(), key=lambda coin: coin['amount']))
        claim = self.spend(0, b'\x01', self.at(2 * REFUND_RATE), 1, funding=funding)
        self.orphans_then([claim], funding)
        self.wait_for_pools([funding])
        self.mine(second, [funding])

        #     testmempoolaccept, given such a claim over a waiting refund,
        #     answers with the refusal and leaves the refund on every node.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund])
        claim = self.locked_claim(n, 2 * REFUND_RATE)
        answer = first.testmempoolaccept([bytes_to_hex_str(claim.serialize_with_witness())])
        assert_equal((answer[0]['allowed'], answer[0]['reject-reason']), (False, UNCHECKED))
        self.wait_for_pools([refund])
        self.mine(second, [refund])

    def section_22(self):
        first, second, third = self.nodes
        # 22. A claim with a second input, made from an output of the tip
        #     block. A refund waits on every node. The first node's wallet
        #     spends a coin, and a block made by hand holds that spend alone.
        #     The claim spends the v6 output and the spend's output, now in
        #     a block. It is refused on every node and from a peer by rule
        #     (i), at no score, and the refund keeps its place. The block
        #     then leaves the chain, by invalidateblock and then by a branch
        #     of two blocks: the wallet's spend returns to every mempool
        #     beside the refund, and the claim is refused again. A second
        #     spend of the coin replaces the first. The refund waits through
        #     all of it and the producer's block holds it.
        for by_branch in (False, True):
            n = self.output()
            refund = self.refund(n, LOW)
            self.send(first, refund)
            self.wait_for_pools([refund])
            coin = first.listunspent()[0]
            parent, parent_output = self.wallet_spend(coin, Decimal(LOW) / COIN)
            height = first.getblockcount()
            side = self.block_with([])
            block = self.block_with([parent])
            self.take_block(block)
            self.wait_for_pools([refund])
            claim = self.claim_with_coin(n, parent_output, HIGH, parent=parent)
            self.refused(self.nodes, claim, MULTI_INPUT)
            self.refused_from_peer(claim, multi_input_logged(2, 1))
            assert_equal(sum(self.scores(first)), 0)
            self.wait_for_pools([refund])
            if by_branch:
                first.submitblock(bytes_to_hex_str(side.serialize(True)))
                self.take_block(self.block_after(side, height + 2))
            else:
                for node in self.nodes:
                    node.invalidateblock(block.hash)
            self.wait_for_pools([refund, parent])
            self.refused(self.nodes, claim, MULTI_INPUT)
            again = self.coin_alone(coin, 2)
            self.send(first, again)
            self.wait_for_pools([refund, again])
            self.mine(third, [refund, again])

    def section_23(self):
        first, second, third = self.nodes
        # 23. A block that holds a claim with a second input, as a producer
        #     without rule (i) mines one. A refund waits on every node. The
        #     block holds a wallet spend and a claim of the v6 output and of
        #     that spend's output. Every node takes it and the refund leaves
        #     every mempool. Every node then disconnects it: the wallet
        #     spend returns and the claim does not, so no spend of the v6
        #     output waits anywhere, and no peer is scored. The payer's next
        #     refund is taken on every node and mined. It is a new
        #     transaction: a node does not announce one id to a peer twice.
        n = self.output()
        refund = self.refund(n, LOW)
        self.send(first, refund)
        self.wait_for_pools([refund])
        parent, parent_output = self.wallet_spend(first.listunspent()[0], Decimal(LOW) / COIN)
        claim = self.claim_with_coin(n, parent_output, HIGH, parent=parent)
        block = self.block_with([parent, claim])
        self.take_block(block)
        self.wait_for_pools([])
        for node in self.nodes:
            node.invalidateblock(block.hash)
        self.wait_for_pools([parent])
        for node in self.nodes:
            assert node.gettxout(self.funding.hash, n, True) is not None
            assert_equal(sum(self.scores(node)), 0)
        next_refund = self.refund(n, 2 * LOW)
        self.send(first, next_refund)
        self.wait_for_pools([parent, next_refund])
        self.mine(third, [parent, next_refund])

    def section_24(self):
        first, second, third = self.nodes
        # 24. A claim with one input in the tip block. Every node
        #     disconnects the block: the claim returns to every mempool, and
        #     a refund that pays more is refused on every node as a
        #     conflict. The claim is mined again.
        n = self.output()
        claim = self.claim(n, LOW)
        self.send(first, claim)
        self.wait_for_pools([claim])
        mined = self.mine(second, [claim])
        for node in self.nodes:
            node.invalidateblock(mined)
        self.wait_for_pools([claim])
        self.refused(self.nodes, self.refund(n, HIGH), CONFLICT)
        self.mine(third, [claim])

    def section_25(self):
        first, second, third = self.nodes
        # 25. A block that holds a claim that sets a lock time, and a spend
        #     of the claim's output. A block may hold them. A refund waits
        #     on every node and leaves every mempool when the block
        #     connects. Every node then disconnects the block: rule (iv)
        #     refuses the claim on its way back, the spend below it leaves
        #     with it, and no mempool holds anything. The payer's next
        #     refund is taken on every node and mined.
        n = self.output()
        refund = self.refund(n, self.at(REFUND_RATE))
        self.send(first, refund)
        self.wait_for_pools([refund])
        locked_claim = self.spend(n, b'\x01', LOW, 1, NO_SIGNAL, self.wallet_script())
        below = self.wallet_child(locked_claim, 1)
        block = self.block_with([locked_claim, below])
        self.take_block(block)
        self.wait_for_pools([])
        for node in self.nodes:
            node.invalidateblock(block.hash)
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])
            assert node.gettxout(self.funding.hash, n, True) is not None
            assert_equal(sum(self.scores(node)), 0)
        next_refund = self.refund(n, self.at(REFUND_RATE + 10))
        self.send(first, next_refund)
        self.wait_for_pools([next_refund])
        self.mine(third, [next_refund])

    def section_26(self):
        first, second = self.nodes[0], self.nodes[1]
        # 26. The claim as an orphan. No spend of the v6 output waits. A
        #     peer sends a claim that spends it and an output of a wallet
        #     spend the node does not hold, and then that spend, which
        #     signals. The node takes the spend, judges the claim and
        #     refuses it by rule (i): no mempool holds the claim, and the
        #     peer keeps its score of 0 and its link. A refund sent then is
        #     taken on every node. A second spend of the coin replaces the
        #     first, the refund keeps its place and is mined.
        n = self.output()
        coin = first.listunspent()[0]
        parent, parent_output = self.wallet_spend(coin, Decimal(LOW) / COIN)
        orphan_claim = self.claim_with_coin(n, parent_output, HIGH, parent=parent)
        self.orphans_then([orphan_claim], parent)
        self.wait_for_pools([parent])
        refund = self.refund(n, LOW)
        self.send(first, refund)
        self.wait_for_pools([parent, refund])
        again = self.coin_alone(coin, 2)
        self.send(first, again)
        self.wait_for_pools([refund, again])
        self.mine(second, [refund, again])

    def section_27(self):
        first, second = self.nodes[0], self.nodes[1]
        # 27. Rule (i) costs a peer nothing for a claim below a waiting
        #     transaction. A spend of the first node's wallet waits. One
        #     peer sends BUDGET + 2 different claims of a v6 output and of
        #     that spend's output. Each is refused and answered with code
        #     64 and the reason, the ban scores stay 0 and the peer stays
        #     connected, past the budget for refusals by scripts. The node
        #     then takes a claim of the v6 output alone from the peer, and
        #     it is mined with the wallet's spend.
        n = self.output()
        parent, parent_output = self.wallet_spend(first.listunspent()[0], Decimal(LOW) / COIN)
        self.send(first, parent)
        self.wait_for_pools([parent])
        answered = len(self.peer.rejects)
        for i in range(BUDGET + 2):
            claim_below = self.claim_with_coin(n, parent_output, HIGH + i)
            self.refused_from_peer(claim_below, multi_input_logged(2, 1))
            assert_equal(self.peer.rejects[-1], (64, b"v6-multi-input", claim_below.sha256))
            assert_equal(sum(self.scores(first)), 0)
        assert_equal(len(self.peer.rejects), answered + BUDGET + 2)
        taken = self.claim(n, LOW)
        self.peer.send_and_ping(msg_witness_tx(taken))
        self.wait_for_pools([parent, taken])
        self.mine(second, [parent, taken])

    def section_28(self):
        first, second = self.nodes[0], self.nodes[1]
        # 28. A mempool file that holds a claim below a waiting transaction,
        #     as a node without rule (i) writes one. The second node is
        #     stopped and its mempool.dat is written by hand, with the
        #     wallet's spend ahead of the claim and then with the claim
        #     ahead of it. Started on each, the node loads the spend and not
        #     the claim. Read after the spend, the claim is refused by rule
        #     (i) and the node logs one transaction as failed. Read before
        #     it, the claim has an input the node cannot find; the node's
        #     count of failures leaves that case out, so the mempool alone
        #     is read there. A refund of the v6 output is then taken on
        #     every node, a second spend of the coin replaces the first, and
        #     the refund is mined.
        n = self.output()
        coin = first.listunspent()[0]
        parent, parent_output = self.wallet_spend(coin, Decimal(LOW) / COIN)
        claim_below = self.claim_with_coin(n, parent_output, HIGH, parent=parent)
        for order, logged in (([parent, claim_below], "1 successes, 1 failed, 0 expired"),
                              ([claim_below, parent], None)):
            stop_node(self.nodes[1], 1)
            second = self.start_second_on(order, logged)
            assert_equal(second.getrawmempool(), [parent.hash])
        self.announce(second, parent)
        self.wait_for_pools([parent])
        refund = self.refund(n, LOW)
        self.send(second, refund)
        self.wait_for_pools([parent, refund])
        again = self.coin_alone(coin, 2)
        self.send(first, again)
        self.wait_for_pools([refund, again])
        self.mine(second, [refund, again])


if __name__ == '__main__':
    V6ReplacementTest().main()
