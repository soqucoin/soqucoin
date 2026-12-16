#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A block message that carries a block's header with other contents leaves the
# download of that block from another peer as it was. The block hash covers
# the 80-byte header alone, so three things can differ under one hash: the
# transactions, their witnesses, and the AuxPoW proof.
#
# Node 0 is under test. Node 1 mines the merge-mined block of case C and is
# never connected to node 0. Each case has a first peer, from which the block
# is in flight, and a second peer that sends the changed copy.
#
# A. The first peer announces a block by cmpctblock and the node asks it for
#    the one transaction it lacks. The second peer sends the block with that
#    transaction changed, so the merkle root no longer matches.
# B. As A, with the transaction's witness changed: the merkle root matches and
#    the witness commitment does not.
# C. The first peer announces a merge-mined block by headers and the node asks
#    it for the block. The second peer sends the block with its AuxPoW proof
#    changed: the transactions are the block's own.
# D. One peer sends a valid block whose previous block the node does not
#    have. The check for a mutated block reads the witness rule from the
#    previous block, so it waits for a block that connects.
# E. The first peer announces a block by headers and the node asks it for the
#    block. The second peer sends the block as it is.
#
# Covered for each case: the block is still in flight from the first peer
# after the copy, and the node has not asked that peer for it again; the
# sender of the copy is refused with the reason and the score the copy earns
# (100 and a disconnection in A and B, 50 in C); the first peer's answer then
# makes the block the tip. In A and B the copy is refused by the check for a
# mutated block, which the node's log names, and does not reach block
# validation. In D the block is handled as it was before the check existed:
# the sender scores 10 for a block that does not connect and stays, and the
# block becomes the tip once its previous block has come. In E the block
# becomes the tip, the second peer scores nothing, and the request the first
# peer held is cleared: nothing is left to fetch.
#
# Every case runs, and the test fails at its end if any of them did.
#

import copy
import os
import time
import traceback
from io import BytesIO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, hex_str_to_bytes, p2p_port, start_nodes
from test_framework.mininode import (BlockTransactions, CBlockHeader, CTransaction, CTxInWitness, HeaderAndShortIDs,
                                     NetworkThread, NodeConn, SingleNodeConnCB, deser_compact_size,
                                     mininode_lock, msg_cmpctblock, msg_generic, msg_headers, msg_sendcmpct, msg_witness_block,
                                     msg_witness_blocktxn, ser_compact_size, wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, create_transaction
from test_framework.script import CScript, OP_12
from test_framework import scrypt_auxpow

REJECT_INVALID = 16
COINBASE_MATURITY = 60

# An output a test can spend without a signature: a witness program of a
# version no rule assigns is anyone-can-spend by consensus. The spending
# input's one witness item begins 0x00, as the last item of every input must.
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.rejects = []
        self.closed = False
        self.block_txn_requests = []
        self.requested = []

    # The node's announcements are not answered: a merge-mined header is not
    # a form this framework reads.
    def on_inv(self, conn, message):
        pass

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

    def on_close(self, conn):
        self.closed = True

    def on_getblocktxn(self, conn, message):
        self.block_txn_requests.append(message.block_txn_request)

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requested.append(inv.hash)

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def wait_for_reject(self, reason, code=REJECT_INVALID):
        assert wait_until(lambda: self.rejects or self.closed, timeout=60), "the node gave no answer to the copy"
        with mininode_lock:
            assert_equal(self.rejects, [(code, reason)])

    def wait_for_close(self):
        assert wait_until(lambda: self.closed, timeout=60), "the node did not disconnect the sender of the copy"


def auxpow_layout(raw):
    """Where the AuxPoW proof of a serialized merge-mined block ends, and where
    its coinbase's index in the parent block's merkle tree sits."""
    f = BytesIO(raw)
    f.read(80)
    CTransaction().deserialize(f)                   # the parent block's coinbase
    f.read(32)                                      # the parent block's hash
    f.read(32 * deser_compact_size(f))              # the coinbase's merkle branch
    index_at = f.tell()
    f.read(4)
    f.read(32 * deser_compact_size(f))              # the chain merkle branch
    f.read(4)
    f.read(80)                                      # the parent block's header
    return f.tell(), index_at


class MutatedBlocksTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        # -bind=127.0.0.1 makes the peers' address a local one, which the node
        # disconnects and does not ban, so one scored peer does not close the others.
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-bind=127.0.0.1", "-debug=net"], ["-bind=127.0.0.1"]])
        self.first = {}
        self.second = {}
        for case in "ABCE":
            self.first[case] = self.connect()
            self.second[case] = self.connect()
        self.first["D"] = self.connect()
        NetworkThread().start()
        for peer in list(self.first.values()) + list(self.second.values()):
            peer.wait_for_verack()
            # Version 2 compact blocks, the witness form, without asking the
            # node to announce by them.
            sendcmpct = msg_sendcmpct()
            sendcmpct.version = 2
            sendcmpct.announce = False
            peer.send_and_ping(sendcmpct)

    def connect(self):
        peer = Peer()
        peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                     services=NODE_NETWORK | NODE_WITNESS))
        return peer

    def peer_info(self, peer):
        port = peer.connection.socket.getsockname()[1]
        found = [info for info in self.nodes[0].getpeerinfo() if info["addr"].endswith(":%d" % port)]
        assert_equal(len(found), 1)
        return found[0]

    def build_block(self, txs=()):
        coinbase = create_coinbase(self.height + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.rehash()
        block = create_block(self.tip, coinbase, self.block_time)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def submit(self, blockhash, raw):
        """Each node that lacks the block takes it by RPC."""
        for node in self.nodes:
            if node.getbestblockhash() != blockhash:
                node.submitblock(bytes_to_hex_str(raw))
            assert_equal(node.getbestblockhash(), blockhash)

    def accept(self, block):
        self.submit(block.hash, block.serialize(with_witness=True))
        self.tip = block.sha256
        self.height += 1
        self.block_time += 1

    def spend(self, coinbase):
        tx = create_transaction(coinbase, 0, b'', coinbase.vout[0].nValue - 100000, ANYONE_CAN_SPEND)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00']
        tx.rehash()
        return tx

    def log_lines(self, blockhash):
        with open(os.path.join(self.options.tmpdir, "node0", "regtest", "debug.log"), encoding="utf8") as log:
            return [line for line in log if blockhash in line]

    def assert_request_kept(self, first, requested):
        """The block is in flight from the first peer, and the node has sent
        that peer no getdata since the copy came. A request that was dropped is
        made again, with a new timer, the next time the node turns to the
        peer: the second ping is answered after that turn."""
        first.sync_with_ping()
        first.sync_with_ping()
        with mininode_lock:
            assert_equal(first.requested, requested)
        assert_equal(self.peer_info(first)["inflight"], [self.height + 1])

    def compact_case(self, case, reason, change):
        """A and B: a block whose reconstruction waits for one transaction from
        the first peer, and a copy from the second peer that change() made."""
        node = self.nodes[0]
        first, second = self.first[case], self.second[case]
        tx = self.spend(self.coinbases.pop(0))
        block = self.build_block([tx])
        try:
            announcement = HeaderAndShortIDs()
            announcement.initialize_from_block(block, use_witness=True)
            first.send_and_ping(msg_cmpctblock(announcement.to_p2p()))
            with mininode_lock:
                assert_equal(len(first.block_txn_requests), 1)
                assert_equal(first.block_txn_requests[0].blockhash, block.sha256)
                assert_equal(first.block_txn_requests[0].to_absolute(), [1])
            assert_equal(self.peer_info(first)["inflight"], [self.height + 1])

            mutated = copy.deepcopy(block)
            change(mutated.vtx[1])
            mutated.vtx[1].rehash()
            assert_equal(mutated.rehash(), block.sha256)
            assert msg_witness_block(mutated).serialize() != msg_witness_block(block).serialize()
            second.send_message(msg_witness_block(mutated))
            second.wait_for_reject(reason)
            second.wait_for_close()

            self.assert_request_kept(first, [])
            assert node.getbestblockhash() != block.hash
            refused = [line for line in self.log_lines(block.hash) if "mutated block" in line]
            assert_equal(len(refused), 1)
            assert reason.decode() in refused[0], refused[0]

            answer = msg_witness_blocktxn()
            answer.block_transactions = BlockTransactions(block.sha256, [tx])
            first.send_and_ping(answer)
            assert_equal(node.getbestblockhash(), block.hash)
        finally:
            self.accept(block)

    def proof_case(self):
        """C: a merge-mined block in flight from the first peer, and a copy
        from the second peer with another AuxPoW proof."""
        node, miner = self.nodes
        first, second = self.first["C"], self.second["C"]
        template = miner.getauxblock()
        proof = scrypt_auxpow.computeAuxpowWithChainId(template["hash"], scrypt_auxpow.reverseHex(template["target"]),
                                                       "00", True)
        assert miner.getauxblock(template["hash"], proof)
        blockhash = template["hash"]
        raw = hex_str_to_bytes(miner.getblock(blockhash, False))
        try:
            proof_end, index_at = auxpow_layout(raw)
            assert proof_end > 80, "the miner's block carries no AuxPoW proof, so the case tests nothing"
            first.send_and_ping(msg_generic(b"headers", ser_compact_size(1) + raw[:proof_end] + b"\x00"))
            with mininode_lock:
                assert_equal(first.requested, [int(blockhash, 16)])
            assert_equal(self.peer_info(first)["inflight"], [self.height + 1])

            # The index of the parent block's coinbase must be 0. The header
            # and the transactions stay the block's own.
            assert_equal(raw[index_at:index_at + 4], b"\x00" * 4)
            changed = raw[:index_at] + b"\x01\x00\x00\x00" + raw[index_at + 4:]
            second.send_message(msg_generic(b"block", changed))
            second.wait_for_reject(b"high-hash")
            second.sync_with_ping()
            assert not second.closed
            assert_equal(self.peer_info(second)["banscore"], 50)

            self.assert_request_kept(first, [int(blockhash, 16)])
            assert node.getbestblockhash() != blockhash
            assert_equal([line for line in self.log_lines(blockhash) if "mutated block" in line], [])

            first.send_and_ping(msg_generic(b"block", raw))
            assert_equal(node.getbestblockhash(), blockhash)
        finally:
            self.submit(blockhash, raw)

    def stored_case(self):
        """E: the block in flight from the first peer comes whole from the
        second."""
        node = self.nodes[0]
        first, second = self.first["E"], self.second["E"]
        block = self.build_block()
        try:
            headers = msg_headers()
            headers.headers = [CBlockHeader(block)]
            first.send_and_ping(headers)
            with mininode_lock:
                assert_equal(first.requested, [block.sha256])
            assert_equal(self.peer_info(first)["inflight"], [self.height + 1])

            second.send_and_ping(msg_witness_block(block))
            assert_equal(node.getbestblockhash(), block.hash)
            with mininode_lock:
                assert_equal(second.rejects, [])
            assert_equal(self.peer_info(second)["banscore"], 0)
            first.sync_with_ping()
            assert_equal(self.peer_info(first)["inflight"], [])
        finally:
            self.accept(block)

    def orphan_case(self):
        """D: a valid block with a witness spend, sent before its previous
        block."""
        node = self.nodes[0]
        peer = self.first["D"]
        # Case C's block came from the other node.
        best = node.getbestblockhash()
        self.tip = int(best, 16)
        self.height = node.getblockcount()
        self.block_time = max(self.block_time, node.getblock(best)["time"]) + 1
        parent = self.build_block()
        self.tip = parent.sha256
        self.height += 1
        self.block_time += 1
        child = self.build_block([self.spend(self.coinbases.pop(0))])

        peer.send_message(msg_witness_block(child))
        peer.wait_for_reject(b"bad-prevblk", code=0)
        peer.sync_with_ping()
        assert not peer.closed, "the node disconnected the sender of a block that does not connect"
        assert_equal(self.peer_info(peer)["banscore"], 10)
        assert_equal([line for line in self.log_lines(child.hash) if "mutated block" in line], [])

        peer.send_and_ping(msg_witness_block(parent))
        assert_equal(node.getbestblockhash(), parent.hash)
        peer.send_and_ping(msg_witness_block(child))
        assert_equal(node.getbestblockhash(), child.hash)

    def run_test(self):
        node = self.nodes[0]
        self.tip = int(node.getbestblockhash(), 16)
        self.height = 0
        # Block times run ahead of the clock, inside the two hours a node
        # allows, so the tip stays recent enough for the node to fetch a new
        # block from its announcer for as long as the test runs.
        self.block_time = int(time.time()) + 600

        # Three coinbases to spend, and the blocks that mature them.
        self.coinbases = []
        for i in range(COINBASE_MATURITY + 3):
            block = self.build_block()
            self.accept(block)
            if i < 3:
                self.coinbases.append(block.vtx[0])

        def change_version(tx):
            tx.nVersion += 1

        def change_witness(tx):
            tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00\x01']

        failed = []
        for case, run in (("A", lambda: self.compact_case("A", b"bad-txnmrklroot", change_version)),
                          ("B", lambda: self.compact_case("B", b"bad-witness-merkle-match", change_witness)),
                          ("E", self.stored_case),
                          ("C", self.proof_case),
                          ("D", self.orphan_case)):
            try:
                run()
                print("Case %s: passed" % case)
            except AssertionError:
                print("Case %s: FAILED" % case)
                traceback.print_exc()
                failed.append(case)
        assert_equal(failed, [])


if __name__ == '__main__':
    MutatedBlocksTest().main()
