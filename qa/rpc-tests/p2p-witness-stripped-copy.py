#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A transaction stays acceptable after the node has refused a copy of it that
# carries no witness. The transaction id covers no witness, so the copy has the
# id of the transaction. The copy is invalid, since its input has no signature,
# and the node refuses it. The refusal is of that copy: the transaction with
# its witness, sent by another peer, is accepted.
#
# One node runs with -acceptnonstdtxn=0, as mainnet does. Its wallet signs a
# spend of a witness v1 output, the single-key form. The first peer sends the
# copy without the witness. The second peer sends the transaction as signed.
#
# Covered: the two forms have one id; the copy without its witness is not in
# the mempool; the transaction as signed is in the mempool after the second
# peer has sent it.
#

from io import BytesIO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, start_nodes
from test_framework.mininode import (CTransaction, FromHex, NetworkThread, NodeConn, SingleNodeConnCB,
                                     mininode_lock, msg_tx, msg_witness_tx, wait_until, NODE_NETWORK,
                                     NODE_WITNESS)


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.refused = False
        self.closed = False

    def on_reject(self, conn, message):
        self.refused = True

    def on_close(self, conn):
        self.closed = True

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def wait_for_refusal(self):
        def answered():
            with mininode_lock:
                return self.refused or self.closed
        assert wait_until(answered, timeout=60), "the node gave no answer to the copy without its witness"


class WitnessStrippedCopyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-acceptnonstdtxn=0", "-bind=127.0.0.1"]])
        self.first = Peer()
        self.second = Peer()
        for peer in (self.first, self.second):
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        self.first.wait_for_verack()
        self.second.wait_for_verack()

    def run_test(self):
        node = self.nodes[0]

        # Regtest's coinbase maturity is 60: after 61 blocks the wallet can
        # spend the coinbase of block 1, a witness v1 output.
        node.generate(61)
        coin = node.listunspent()[0]
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        {node.getnewaddress(): coin["amount"] - 1})
        signed = node.signrawtransaction(raw)
        assert signed["complete"]
        tx = FromHex(CTransaction(), signed["hex"])
        tx.rehash()
        assert not tx.wit.is_null()

        # The copy without the witness: other bytes, the same id.
        assert tx.serialize_without_witness() != tx.serialize_with_witness()
        copy = CTransaction()
        copy.deserialize(BytesIO(tx.serialize_without_witness()))
        copy.rehash()
        assert copy.wit.is_null()
        assert_equal(copy.hash, tx.hash)

        # 1. The first peer sends the copy. The node refuses it.
        self.first.send_message(msg_tx(copy))
        self.first.wait_for_refusal()
        assert_equal(node.getrawmempool(), [])

        # 2. The second peer sends the transaction as signed. The node accepts it.
        self.second.send_and_ping(msg_witness_tx(tx))
        assert tx.hash in node.getrawmempool(), \
            "the node did not accept the transaction after it refused a copy without its witness"


if __name__ == '__main__':
    WitnessStrippedCopyTest().main()
