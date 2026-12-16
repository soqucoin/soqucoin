#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A transaction the node already holds is not validated, so it is not
# recorded as refused. While an orphan holds a txid, a copy of that
# transaction with its witness removed is dropped and leaves no record. Once
# the orphan has gone, the txid is asked for from the next peer that
# announces it.
#
# One node with -acceptnonstdtxn=0, as mainnet does. The wallet signs spends of
# witness v1 outputs. The orphan is a copy of the child with one byte of its
# signature changed: the scripts refuse it when its parent comes, and its
# witness keeps its txid out of the record of refusals.
#
# Covered:
# 1. The copy is held, the parent comes and the copy is refused. A peer then
#    announces the child, is asked for it and the child is accepted.
# 2. As in 1, and another peer sends the child with its witness removed
#    while the copy is held. The announcement after the parent is still
#    asked for and the child is accepted.
# 3. A transaction with no witness that the mempool refuses, a spend of an
#    output another mempool transaction spends, is recorded: its later
#    announcement is not asked for.
#

from io import BytesIO
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (CInv, CTransaction, CTxWitness, FromHex, NetworkThread, NodeConn,
                                     SingleNodeConnCB, mininode_lock, msg_inv, msg_tx, msg_witness_tx,
                                     wait_until, NODE_NETWORK, NODE_WITNESS)
from collections import Counter


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.closed = False
        self.requests = Counter()

    def on_close(self, conn):
        self.closed = True

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requests[inv.hash] += 1

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def wait_for_close(self):
        assert wait_until(lambda: self.closed, timeout=60), "the node did not disconnect the peer"

    def request_count(self, txid):
        with mininode_lock:
            return self.requests[txid]

    def announce(self, tx):
        self.send_message(msg_inv(inv=[CInv(1, tx.sha256)]))


class OrphanStrippedCopyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        # -bind=127.0.0.1 makes the peers' address a local one, which the node
        # disconnects and does not ban, so one scored peer does not close the others.
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-acceptnonstdtxn=0", "-bind=127.0.0.1"]])
        # The sender of a copy for cases 1 and 2, the peer that strips, the
        # peer that announces for each case, and the peer that sends parents.
        self.senders = [Peer() for _ in range(2)]
        self.stripper = Peer()
        self.announcers = [Peer() for _ in range(3)]
        self.second = Peer()
        self.peers = self.senders + [self.stripper] + self.announcers + [self.second]
        for peer in self.peers:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()

    def signed_spend(self, coin):
        """The wallet's spend of coin to a new address of its own."""
        node = self.nodes[0]
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        {node.getnewaddress(): coin["amount"] - 1})
        signed = node.signrawtransaction(raw, [{key: coin[key] for key in ("txid", "vout", "scriptPubKey", "amount")}])
        assert signed["complete"]
        tx = FromHex(CTransaction(), signed["hex"])
        tx.rehash()
        assert not tx.wit.is_null()
        return tx

    def output_of(self, tx):
        """Output 0 of tx as signrawtransaction takes an output it does not know."""
        decoded = self.nodes[0].decoderawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))
        out = decoded["vout"][0]
        return {"txid": tx.hash, "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}

    def failing_copy(self, tx):
        """The copy of tx with a byte of its signature changed: the same txid,
        another witness."""
        copy = CTransaction()
        copy.deserialize(BytesIO(tx.serialize_with_witness()))
        stack = copy.wit.vtxinwit[0].scriptWitness.stack
        assert len(stack) >= 2 and stack[-1][0] == 0
        signature = bytearray(stack[0])
        signature[100] ^= 0xff
        stack[0] = bytes(signature)
        copy.rehash()
        assert_equal(copy.hash, tx.hash)
        return copy

    def stripped(self, tx):
        """tx with its witness removed: the same txid."""
        copy = CTransaction()
        copy.deserialize(BytesIO(tx.serialize_with_witness()))
        copy.wit = CTxWitness()
        copy.rehash()
        assert_equal(copy.hash, tx.hash)
        return copy

    def held_copy(self, sender, copy):
        sender.send_and_ping(msg_witness_tx(copy))
        assert not sender.closed

    def copy_refused_then_announced(self, n, coin, strip):
        """Case n: the copy is held, stripped meanwhile if strip, refused when
        the parent comes; announcer n announces the child afterwards."""
        node = self.nodes[0]
        parent = self.signed_spend(coin)
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[n], self.failing_copy(child))
        if strip:
            self.stripper.send_and_ping(msg_tx(self.stripped(child)))
            assert not self.stripper.closed
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[n].wait_for_close()
        assert child.hash not in node.getrawmempool()
        announcer = self.announcers[n]
        announcer.announce(child)
        assert wait_until(lambda: announcer.request_count(child.sha256) >= 1, timeout=60), \
            "the node did not ask for a child announced after its copy was refused" + \
            (" and a stripped copy came while the copy was held" if strip else "")
        announcer.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()
        return parent, child

    def run_test(self):
        node = self.nodes[0]
        # Regtest's coinbase maturity is 60: after 70 blocks the wallet can
        # spend the coinbases of its first ten blocks, witness v1 outputs.
        node.generate(70)
        coins = node.listunspent()
        assert len(coins) >= 2

        # 1. No stripped copy.
        self.copy_refused_then_announced(0, coins[0], False)

        # 2. A stripped copy while the copy is held.
        parent, child = self.copy_refused_then_announced(1, coins[1], True)

        # 3. Another spend of the parent's output, its witness removed: the
        #    mempool refuses it for the conflict and records its txid.
        conflict = self.stripped(self.signed_spend(self.output_of(parent)))
        assert conflict.hash != child.hash
        self.stripper.send_and_ping(msg_tx(conflict))
        assert conflict.hash not in node.getrawmempool()
        announcer = self.announcers[2]
        announcer.announce(conflict)
        # Past the delay of a request to an inbound peer (2 s), with room.
        time.sleep(5)
        assert announcer.sync_with_ping()
        assert_equal(announcer.request_count(conflict.sha256), 0)


if __name__ == '__main__':
    OrphanStrippedCopyTest().main()
