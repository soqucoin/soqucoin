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
# Node 0 is under test. Node 1 mines the merge-mined blocks of cases C, H and
# G and is never connected to node 0; it whitelists the one peer of case W. Each case
# has a first peer, from which the block is in flight, and other peers that
# send copies.
#
# A. The first peer announces a block by cmpctblock and the node asks it for
#    the one transaction it lacks. The second peer sends the block with that
#    transaction changed, so the merkle root no longer matches.
# B. As A, with the transaction's witness changed: the merkle root matches and
#    the witness commitment does not.
# E. The first peer announces a block by headers and the node asks it for the
#    block. The second peer sends the block as it is.
# F. As E, for a block beside the tip, with the tip's work: the node stores
#    such a block only because it asked for it.
# W. On node 1 a whitelisted peer announces a block, is asked for it and
#    sends a copy with a changed transaction. A whitelisted peer stays
#    connected whatever its score.
# C. The first peer announces a merge-mined block by headers and the node asks
#    it for the block. The third peer sends the block with a transaction
#    changed. The second peer then sends the block with its AuxPoW proof
#    changed: the transactions are the block's own.
# H. The first peer announces a merge-mined block and is asked for it. The
#    second peer sends the block and it becomes the tip. The first peer then
#    answers with the block. The third peer sends the block with its AuxPoW
#    proof changed.
# P. The first peer announces two blocks and is asked for both. The second
#    peer sends the upper one by cmpctblock with every transaction in it, and
#    the node stores it. The third peer sends the same block by a block
#    message. The first peer then sends the lower block, and the upper one
#    fails to connect: its coinbase pays one unit too many.
# G. Node 0 takes a block of its own as the tip, so the merge-mined block of
#    node 1 stands beside it. The first peer announces that block and is
#    asked for it. The second peer sends it and it is stored beside the tip.
#    The third peer sends it with its AuxPoW proof changed.
# D. One peer sends a valid block whose previous block the node does not
#    have. The check for a mutated block reads the witness rule from the
#    previous block, so it waits for a block that connects.
#
# Covered in A, B and C: the block is still in flight from the first peer
# after each copy, and the node has not asked that peer for it again; the
# sender of a copy is refused with the reason and the score the copy earns
# (100 and a disconnection for changed transactions or witnesses, 50 for a
# changed proof); the first peer's answer then makes the block the tip. A copy
# with changed transactions or witnesses is refused by the check for a mutated
# block, which the node's log names, and does not reach block validation. In A
# and B a third peer sends the same copy once the block is the tip and is
# refused as the second was: the check runs on a copy of a block the node
# holds as on any other. In C the refusal of the third peer's copy
# leaves no record of that peer as the block's source: the changed proof is
# charged to the peer that sent it.
#
# In E the block becomes the tip, the second peer scores nothing, and the
# request the first peer held is cleared: nothing is left to fetch. In F the
# block is stored beside the tip and the first peer's request is cleared. In W
# the peer's own request is cleared by its copy, so the node asks it again. In
# H the first peer's late answer leaves no record of it as the block's source:
# the changed proof is charged to the third peer, and the first keeps a score
# of 0 and its connection. In G the second peer's block is stored and never
# connected, so the node still holds the record of that peer as its source:
# the changed proof is charged to the third peer all the same, and the second
# keeps a score of 0. In P the record of the stored block's source is the
# second peer's, made by a cmpctblock and so without a score, and the third
# peer's copy leaves it as it was: the second peer gets the reject message,
# scores nothing and stays, and the third gets no answer. In D the block is handled as it was before the
# check existed: the sender scores 10 for a block that does not connect and
# stays, and the block becomes the tip once its previous block has come.
#
# Every case runs, and the test fails at its end if any of them did.
#

import copy
import os
import time
import traceback
from io import BytesIO
from test_framework.authproxy import JSONRPCException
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
                                 [["-bind=127.0.0.1", "-debug=net"], ["-bind=127.0.0.1", "-whitelist=127.0.0.1"]])
        self.first = {}
        self.second = {}
        self.third = {}
        for case in "ABCEFGHP":
            self.first[case] = self.connect()
            self.second[case] = self.connect()
        for case in "ABCGHP":
            self.third[case] = self.connect()
        self.first["D"] = self.connect()
        self.first["W"] = self.connect(1)
        NetworkThread().start()
        for peer in list(self.first.values()) + list(self.second.values()) + list(self.third.values()):
            peer.wait_for_verack()
            # Version 2 compact blocks, the witness form, without asking the
            # node to announce by them.
            sendcmpct = msg_sendcmpct()
            sendcmpct.version = 2
            sendcmpct.announce = False
            peer.send_and_ping(sendcmpct)

    def connect(self, node=0):
        peer = Peer()
        peer.add_connection(NodeConn('127.0.0.1', p2p_port(node), self.nodes[node], peer,
                                     services=NODE_NETWORK | NODE_WITNESS))
        return peer

    def peer_info(self, peer, node=0):
        port = peer.connection.socket.getsockname()[1]
        found = [info for info in self.nodes[node].getpeerinfo() if info["addr"].endswith(":%d" % port)]
        assert_equal(len(found), 1)
        return found[0]

    def build_block(self, txs=(), beside_tip=False):
        """A block on the tip, or one on the tip's previous block."""
        coinbase = create_coinbase(self.height if beside_tip else self.height + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.rehash()
        block = create_block(self.previous_tip if beside_tip else self.tip, coinbase, self.block_time)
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
        self.previous_tip = self.tip
        self.tip = block.sha256
        self.height += 1
        self.block_time += 1

    def read_tip(self):
        """The blocks node 1 mined are not counted in the test's own record of
        the tip, so a case that builds on them reads the tip from node 0."""
        node = self.nodes[0]
        best = node.getblock(node.getbestblockhash())
        self.previous_tip = int(best["previousblockhash"], 16)
        self.tip = int(best["hash"], 16)
        self.height = best["height"]
        self.block_time = max(self.block_time, best["time"]) + 1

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
        the first peer, and a copy that change() made, from the second peer
        while the block is in flight and from the third once it is stored."""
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

            # The node holds the block now. The same copy from a peer that
            # was asked for nothing is refused as it was.
            third = self.third[case]
            third.send_message(msg_witness_block(mutated))
            third.wait_for_reject(reason)
            third.wait_for_close()
            assert_equal(node.getbestblockhash(), block.hash)
        finally:
            self.accept(block)

    def mine_merge_mined(self):
        """Node 1 mines a block with an AuxPoW proof and keeps it to itself."""
        miner = self.nodes[1]
        template = miner.getauxblock()
        proof = scrypt_auxpow.computeAuxpowWithChainId(template["hash"], scrypt_auxpow.reverseHex(template["target"]),
                                                       "00", True)
        assert miner.getauxblock(template["hash"], proof)
        return template["hash"], hex_str_to_bytes(miner.getblock(template["hash"], False))

    def proof_case(self):
        """C: a merge-mined block in flight from the first peer, a copy from
        the third peer with a changed transaction, and a copy from the second
        peer with another AuxPoW proof."""
        node = self.nodes[0]
        first, second, third = self.first["C"], self.second["C"], self.third["C"]
        blockhash, raw = self.mine_merge_mined()
        try:
            proof_end, index_at = auxpow_layout(raw)
            assert proof_end > 80, "the miner's block carries no AuxPoW proof, so the case tests nothing"
            first.send_and_ping(msg_generic(b"headers", ser_compact_size(1) + raw[:proof_end] + b"\x00"))
            with mininode_lock:
                assert_equal(first.requested, [int(blockhash, 16)])
            assert_equal(self.peer_info(first)["inflight"], [self.height + 1])

            # The block ends with the lock time of its last transaction.
            third.send_message(msg_generic(b"block", raw[:-1] + bytes([raw[-1] ^ 1])))
            third.wait_for_reject(b"bad-txnmrklroot")
            third.wait_for_close()
            self.assert_request_kept(first, [int(blockhash, 16)])

            # The index of the parent block's coinbase must be 0. The header
            # and the transactions stay the block's own. The reject message
            # and the score go to the sender of this copy: the refusal above
            # left no record of the third peer as the block's source.
            assert_equal(raw[index_at:index_at + 4], b"\x00" * 4)
            changed = raw[:index_at] + b"\x01\x00\x00\x00" + raw[index_at + 4:]
            second.send_message(msg_generic(b"block", changed))
            second.wait_for_reject(b"high-hash")
            second.sync_with_ping()
            assert not second.closed
            assert_equal(self.peer_info(second)["banscore"], 50)

            self.assert_request_kept(first, [int(blockhash, 16)])
            assert node.getbestblockhash() != blockhash
            # The log names the third peer's copy as mutated and no other.
            refused = [line for line in self.log_lines(blockhash) if "mutated block" in line]
            assert_equal(len(refused), 1)
            assert "bad-txnmrklroot" in refused[0], refused[0]

            first.send_and_ping(msg_generic(b"block", raw))
            assert_equal(node.getbestblockhash(), blockhash)
        finally:
            self.submit(blockhash, raw)

    def late_answer_case(self):
        """H: a block the node holds comes again from the peer it was asked
        of, and then with another AuxPoW proof from a third peer."""
        node = self.nodes[0]
        first, second, third = self.first["H"], self.second["H"], self.third["H"]
        blockhash, raw = self.mine_merge_mined()
        try:
            proof_end, index_at = auxpow_layout(raw)
            first.send_and_ping(msg_generic(b"headers", ser_compact_size(1) + raw[:proof_end] + b"\x00"))
            with mininode_lock:
                assert_equal(first.requested, [int(blockhash, 16)])

            second.send_and_ping(msg_generic(b"block", raw))
            assert_equal(node.getbestblockhash(), blockhash)
            first.send_and_ping(msg_generic(b"block", raw))

            assert_equal(raw[index_at:index_at + 4], b"\x00" * 4)
            third.send_message(msg_generic(b"block", raw[:index_at] + b"\x01\x00\x00\x00" + raw[index_at + 4:]))
            # A reject message leaves the node at its next turn to the peer:
            # the second ping is answered after that turn.
            for peer in (third, first, third, first):
                peer.sync_with_ping()
            with mininode_lock:
                assert_equal(first.rejects, [])
                assert_equal(second.rejects, [])
                assert_equal(third.rejects, [(REJECT_INVALID, b"high-hash")])
            assert_equal(self.peer_info(first)["banscore"], 0)
            assert_equal(self.peer_info(third)["banscore"], 50)
            assert not first.closed
            assert_equal(node.getbestblockhash(), blockhash)
        finally:
            self.submit(blockhash, raw)

    def compact_source_case(self):
        """P: a block the node stored from a cmpctblock, before its previous
        block, comes again by a block message and then fails to connect."""
        node = self.nodes[0]
        first, second, third = self.first["P"], self.second["P"], self.third["P"]
        self.read_tip()
        lower = self.build_block()
        try:
            coinbase = create_coinbase(self.height + 2)
            coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
            coinbase.vout[0].nValue += 1
            coinbase.rehash()
            upper = create_block(lower.sha256, coinbase, self.block_time + 1)
            add_witness_commitment(upper)
            upper.solve()
            headers = msg_headers()
            headers.headers = [CBlockHeader(lower), CBlockHeader(upper)]
            first.send_and_ping(headers)
            with mininode_lock:
                assert_equal(sorted(first.requested), sorted([lower.sha256, upper.sha256]))

            # The block is in flight from the first peer, so the node rebuilds
            # it from the second peer's cmpctblock at once and stores it.
            announcement = HeaderAndShortIDs()
            announcement.initialize_from_block(upper, use_witness=True)
            second.send_and_ping(msg_cmpctblock(announcement.to_p2p()))
            try:
                node.getblock(upper.hash)
                stored = True
            except JSONRPCException:
                stored = False
            assert stored, "the node did not store the block it could rebuild from the cmpctblock"
            assert node.getbestblockhash() != lower.hash

            third.send_and_ping(msg_witness_block(upper))
            first.send_and_ping(msg_witness_block(lower))
            assert_equal(node.getbestblockhash(), lower.hash)
            assert_equal([entry["status"] for entry in node.getchaintips() if entry["hash"] == upper.hash], ["invalid"])
            # A reject message leaves the node at its next turn to the peer:
            # the second ping is answered after that turn.
            for peer in (second, third, second, third):
                try:
                    peer.sync_with_ping()
                except IOError:
                    pass  # a closed connection is found below
            with mininode_lock:
                assert_equal(second.rejects, [(REJECT_INVALID, b"bad-cb-amount")])
                assert_equal(third.rejects, [])
            assert not second.closed, "the node disconnected the sender of the cmpctblock"
            assert not third.closed
            assert_equal(self.peer_info(second)["banscore"], 0)
            assert_equal(self.peer_info(third)["banscore"], 0)
        finally:
            self.accept(lower)
            self.block_time += 1

    def stored_beside_tip_case(self):
        """G: a merge-mined block stored beside the tip from the second peer,
        and then with another AuxPoW proof from the third. From here on the
        two nodes have different tips."""
        node = self.nodes[0]
        first, second, third = self.first["G"], self.second["G"], self.third["G"]
        self.read_tip()
        blockhash, raw = self.mine_merge_mined()
        rival = self.build_block()
        assert_equal(node.submitblock(bytes_to_hex_str(rival.serialize(with_witness=True))), None)
        assert_equal(node.getbestblockhash(), rival.hash)

        def status():
            return [entry["status"] for entry in node.getchaintips() if entry["hash"] == blockhash]
        proof_end, index_at = auxpow_layout(raw)
        first.send_and_ping(msg_generic(b"headers", ser_compact_size(1) + raw[:proof_end] + b"\x00"))
        with mininode_lock:
            assert_equal(first.requested, [int(blockhash, 16)])
        second.send_and_ping(msg_generic(b"block", raw))
        assert_equal(status(), ["valid-headers"])
        assert_equal(node.getbestblockhash(), rival.hash)

        assert_equal(raw[index_at:index_at + 4], b"\x00" * 4)
        third.send_message(msg_generic(b"block", raw[:index_at] + b"\x01\x00\x00\x00" + raw[index_at + 4:]))
        # A reject message leaves the node at its next turn to the peer: the
        # second ping is answered after that turn.
        for peer in (third, second, third, second):
            peer.sync_with_ping()
        with mininode_lock:
            assert_equal(second.rejects, [])
            assert_equal(third.rejects, [(REJECT_INVALID, b"high-hash")])
        assert_equal(self.peer_info(second)["banscore"], 0)
        assert_equal(self.peer_info(third)["banscore"], 50)
        assert not second.closed
        assert_equal(status(), ["valid-headers"])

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

    def beside_tip_case(self):
        """F: a block beside the tip, in flight from the first peer, comes
        whole from the second. A block without more work than the tip is
        stored only when the node asked for it, whichever peer it asked."""
        node = self.nodes[0]
        first, second = self.first["F"], self.second["F"]
        tip = node.getbestblockhash()
        block = self.build_block(beside_tip=True)
        headers = msg_headers()
        headers.headers = [CBlockHeader(block)]
        first.send_and_ping(headers)
        with mininode_lock:
            assert_equal(first.requested, [block.sha256])
        assert_equal(self.peer_info(first)["inflight"], [self.height])

        def status():
            return [entry["status"] for entry in node.getchaintips() if entry["hash"] == block.hash]
        assert_equal(status(), ["headers-only"])
        second.send_and_ping(msg_witness_block(block))
        assert_equal(status(), ["valid-headers"])
        assert_equal(node.getbestblockhash(), tip)
        with mininode_lock:
            assert_equal(second.rejects, [])
        assert_equal(self.peer_info(second)["banscore"], 0)
        first.sync_with_ping()
        assert_equal(self.peer_info(first)["inflight"], [])

    def whitelisted_case(self):
        """W: the peer a block is in flight from sends a changed copy and
        stays connected. Its request is cleared with the copy, so the node
        asks it for the block again."""
        node = self.nodes[1]
        peer = self.first["W"]
        block = self.build_block()
        try:
            headers = msg_headers()
            headers.headers = [CBlockHeader(block)]
            peer.send_and_ping(headers)
            with mininode_lock:
                assert_equal(peer.requested, [block.sha256])
            assert_equal(self.peer_info(peer, 1)["inflight"], [self.height + 1])

            mutated = copy.deepcopy(block)
            mutated.vtx[0].nLockTime += 1
            mutated.vtx[0].rehash()
            assert_equal(mutated.rehash(), block.sha256)
            peer.send_message(msg_witness_block(mutated))
            peer.wait_for_reject(b"bad-txnmrklroot")
            peer.sync_with_ping()
            peer.sync_with_ping()
            assert not peer.closed
            with mininode_lock:
                assert_equal(peer.requested, [block.sha256, block.sha256])
            assert_equal(self.peer_info(peer, 1)["inflight"], [self.height + 1])

            peer.send_and_ping(msg_witness_block(block))
            assert_equal(node.getbestblockhash(), block.hash)
        finally:
            self.accept(block)

    def orphan_case(self):
        """D: a valid block with a witness spend, sent before its previous
        block."""
        node = self.nodes[0]
        peer = self.first["D"]
        self.read_tip()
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
                          ("F", self.beside_tip_case),
                          ("W", self.whitelisted_case),
                          ("C", self.proof_case),
                          ("H", self.late_answer_case),
                          ("P", self.compact_source_case),
                          ("G", self.stored_beside_tip_case),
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
