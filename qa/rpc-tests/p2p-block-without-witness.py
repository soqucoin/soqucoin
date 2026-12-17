#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A block stays acceptable after the node has refused a copy of it served
# without its witnesses. The block hash covers no witness, so the copy has the
# hash of the block. The refusal is of that copy: the block as mined, sent by
# another peer, becomes the tip.
#
# Node 0 is under test and runs with -acceptnonstdtxn=0, as mainnet does. Node 1
# mines and is never connected to node 0. Three blocks, one case each:
#
# A. a block with a witness spend, served with no witness at all;
# B. a block of its coinbase alone, served without the coinbase's witness;
# C. as A, after the block's header was sent on its own.
#
# Covered for each case: the node answers the copy with the reason
# bad-witness-nonce-size; the tip does not move on the copy; the block's hash
# is not listed as invalid; the block as mined becomes the tip.
#
# In every case the copy is refused when the block message arrives, by the
# check of a block's contents against its header (IsBlockMutated, called in
# net_processing.cpp), ahead of ProcessNewBlock and of the block index: the
# coinbase holds a witness commitment and the copy lacks the coinbase's
# witness item. The check's refusals leave a block's hash unmarked.
#
# Behind that check the copies of cases A and C would meet the first
# CheckBlock of ProcessNewBlock (validation.cpp): every non-coinbase input
# needs a Dilithium signature in its witness (CheckTransaction,
# bad-txns-requires-dilithium). That rule reads witness data too, so it must
# run ahead of AcceptBlock for the block's hash to stay unmarked.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, start_nodes
from test_framework.mininode import (CBlock, CBlockHeader, FromHex, NetworkThread, NodeConn, SingleNodeConnCB,
                                     mininode_lock, msg_block, msg_headers, msg_witness_block, wait_until,
                                     NODE_NETWORK, NODE_WITNESS)


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.refused = False
        self.reasons = []
        self.closed = False

    def on_reject(self, conn, message):
        self.refused = True
        self.reasons.append(message.reason)

    def on_close(self, conn):
        self.closed = True

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def wait_for_refusal(self, what):
        def answered():
            with mininode_lock:
                return self.refused or self.closed
        assert wait_until(answered, timeout=60), "the node gave no answer to " + what


class BlockWithoutWitnessTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-acceptnonstdtxn=0", "-bind=127.0.0.1"], ["-bind=127.0.0.1"]])
        # One peer for each copy, since the node drops the sender of a copy,
        # and one peer that sends every block as mined.
        self.senders = [Peer() for _ in range(3)]
        self.honest = Peer()
        for peer in self.senders + [self.honest]:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.senders + [self.honest]:
            peer.wait_for_verack()

    def mine(self, with_spend):
        """Node 1 mines one block, with a witness spend in it or without, and returns it."""
        miner = self.nodes[1]
        if with_spend:
            coin = miner.listunspent()[0]
            raw = miner.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                             {miner.getnewaddress(): coin["amount"] - 1})
            signed = miner.signrawtransaction(raw)
            assert signed["complete"]
            miner.sendrawtransaction(signed["hex"])
        blockhash = miner.generate(1)[0]
        block = FromHex(CBlock(), miner.getblock(blockhash, False))
        block.rehash()
        assert_equal(block.hash, blockhash)
        assert_equal(len(block.vtx), 2 if with_spend else 1)
        return block

    def listed_invalid(self, blockhash):
        return any(tip["hash"] == blockhash and tip["status"] == "invalid"
                   for tip in self.nodes[0].getchaintips())

    def check_case(self, name, sender, block, header_first=False):
        node = self.nodes[0]
        tip = node.getbestblockhash()

        # The copy has the block's hash and other bytes.
        copy = msg_block(block)
        assert copy.serialize() != msg_witness_block(block).serialize(), name + ": the copy is the block"

        if header_first:
            headers = msg_headers()
            headers.headers = [CBlockHeader(block)]
            sender.send_and_ping(headers)
        sender.send_message(copy)
        sender.wait_for_refusal("the copy of case " + name)
        with mininode_lock:
            assert_equal(sender.reasons, [b"bad-witness-nonce-size"])
        assert_equal(node.getbestblockhash(), tip)
        assert not self.listed_invalid(block.hash), \
            name + ": the node lists the block as invalid after it refused a copy of it"

        self.honest.send_and_ping(msg_witness_block(block))
        assert node.getbestblockhash() == block.hash, \
            name + ": the node did not accept the block as mined after it refused a copy of it"

    def run_test(self):
        node, miner = self.nodes

        # Regtest's coinbase maturity is 60: after 61 blocks node 1's wallet can
        # spend the coinbase of block 1. Node 0 takes the same blocks by RPC.
        for blockhash in miner.generate(61):
            node.submitblock(miner.getblock(blockhash, False))
        assert_equal(node.getbestblockhash(), miner.getbestblockhash())

        # A. No witness at all.
        block = self.mine(with_spend=True)
        self.check_case("A", self.senders[0], block)

        # B. The coinbase alone, without its witness.
        block = self.mine(with_spend=False)
        assert not block.vtx[0].wit.is_null(), "B: the mined coinbase carries no witness, so the case tests nothing"
        self.check_case("B", self.senders[1], block)

        # C. As A, with the header sent first.
        block = self.mine(with_spend=True)
        self.check_case("C", self.senders[2], block, header_first=True)

        assert_equal(node.getblockcount(), miner.getblockcount())


if __name__ == '__main__':
    BlockWithoutWitnessTest().main()
