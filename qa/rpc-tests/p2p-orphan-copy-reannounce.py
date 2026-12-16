#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A copy of a child held as an orphan does not cost the node the child as
# signed. The orphan pool holds a transaction by its txid, which covers no
# witness, and while it holds one the node neither asks for nor takes another
# transaction with that txid. A copy whose witness fails is such an orphan
# until its parent comes, or until it leaves the pool in another way. A peer
# that announced the txid in that time, whose announcement the copy's arrival
# cleared before the node asked for it, or whose transaction the node dropped
# because the copy held the txid, is asked for the transaction once the copy
# is gone. Each such request is paid by one inv or one transaction message
# from that peer.
#
# One node with -acceptnonstdtxn=0, as mainnet does. The wallet signs spends of
# witness v1 outputs, the single-key form. The copy changes one byte of the
# signature: it passes CheckTransaction, which reads the key, and the scripts
# refuse it, which scores its sender 100.
#
# Covered:
# 1. A peer sends the copy before the parent. A second peer announces the
#    child. The parent arrives and the copy is refused. The node asks the
#    second peer for the child and accepts it.
# 2. The second peer announces the child and is asked for it, and the copy
#    arrives before its answer. Its answer, the child, is dropped while the
#    copy holds the txid. After the parent, the node asks that peer again and
#    accepts the child.
# 3. The copy's sender leaves before the parent comes, and its orphan goes
#    with it. The node asks the second peer for the child, holds the child
#    as an orphan, and accepts both once the parent has come.
# 4. One peer announces the child three times while another's copy is held,
#    and is asked for it once when that copy leaves. It answers with a copy of
#    its own, held as an orphan. When the parent comes that copy is refused,
#    the second peer, which announced the child meanwhile, is asked for it,
#    and the child is accepted. The first peer was asked once in all.
# 5. The sender of a copy is not asked. A child spends a witness v6 output
#    whose script the minimal-if rule of relay refuses on the copy's witness,
#    a refusal with no score. The sender holds the copy as an orphan and
#    announces the child three times. The parent comes, the copy is refused,
#    and the sender, still connected, is not asked for the child.
# 6. A peer announces the child, is asked for it, and answers notfound while
#    a copy is held. After the parent it is not asked again.
# 7. A peer sends an inv of a compact block whose hash is the child's txid
#    while a copy is held. It is not asked for the child after the parent.
# 8. A peer is asked for the child when the first copy's sender leaves, and
#    does not answer. Two more copies are held in turn and their senders
#    leave. The peer is asked once in all: its requests do not grow with the
#    copies.
# 9. A peer announces the child and the copy arrives before the node asks
#    for it. After the parent the node asks that peer and accepts the child.
#

from collections import Counter
from io import BytesIO
import hashlib
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (COIN, CInv, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, FromHex,
                                     NetworkThread, NodeConn, SingleNodeConnCB, ToHex, mininode_lock, msg_inv,
                                     msg_notfound, msg_witness_tx, wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.script import CScript, OP_1, OP_6, OP_ENDIF, OP_IF

# A witness v6 script that the minimal-if rule refuses when the item it reads
# is 0x02 and runs when it is 0x01, and the trailer of a v6 spend as the
# builders send it.
MINIMALIF_SCRIPT = CScript([OP_IF, OP_1, OP_ENDIF])
MINIMALIF_OUTPUT = CScript([OP_6, hashlib.sha256(bytes(MINIMALIF_SCRIPT)).digest()])
TRAILER = b'\x00' + b'\x11' * 1312
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.rejects = []
        self.closed = False
        self.requests = Counter()

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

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

    def wait_for_requests(self, txid, count, message):
        assert wait_until(lambda: self.request_count(txid) >= count, timeout=60), message

    def announce(self, tx):
        self.send_message(msg_inv(inv=[CInv(1, tx.sha256)]))


class OrphanCopyReannounceTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        # -bind=127.0.0.1 makes the peers' address a local one, which the node
        # disconnects and does not ban, so one scored peer does not close the others.
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [["-acceptnonstdtxn=0", "-bind=127.0.0.1"]])
        # One sender of a copy for each of cases 1 to 7, three for case 8 and
        # one for case 9, the peer that announces and answers in case 4, the
        # peers of cases 6 to 9, and the second peer.
        self.senders = [Peer() for _ in range(11)]
        self.repeater = Peer()
        self.notfound_peer = Peer()
        self.block_inv_peer = Peer()
        self.waiting_peer = Peer()
        self.early_peer = Peer()
        self.second = Peer()
        self.peers = self.senders + [self.repeater, self.notfound_peer, self.block_inv_peer, self.waiting_peer,
                                     self.early_peer, self.second]
        for peer in self.peers:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.peers:
            peer.wait_for_verack()

    def signed_spend(self, coin):
        """The wallet's spend of coin to a new address of its own. The output
        spent is named to the wallet, which does not know the output of a
        transaction that no node holds yet."""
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

    def failing_copy(self, tx, n):
        """The copy of tx with byte n of its signature changed: the same txid,
        another witness, and the key, the last witness item, unchanged."""
        copy = CTransaction()
        copy.deserialize(BytesIO(tx.serialize_with_witness()))
        stack = copy.wit.vtxinwit[0].scriptWitness.stack
        assert len(stack) >= 2 and stack[-1][0] == 0
        signature = bytearray(stack[0])
        signature[n] ^= 0xff
        stack[0] = bytes(signature)
        copy.rehash()
        assert_equal(copy.hash, tx.hash)
        assert copy.serialize_with_witness() != tx.serialize_with_witness()
        return copy

    def held_copy(self, sender, copy):
        """sender sends the copy before its parent: the node holds it as an
        orphan and answers nothing."""
        sender.send_and_ping(msg_witness_tx(copy))
        with mininode_lock:
            assert_equal(sender.rejects, [])
        assert not sender.closed

    def run_test(self):
        node = self.nodes[0]

        # Regtest's coinbase maturity is 60: after 70 blocks the wallet can
        # spend the coinbases of its first ten blocks, witness v1 outputs.
        node.generate(70)
        coins = node.listunspent()
        assert len(coins) >= 9

        # 1. The copy is held; the second peer announces the child; the
        #    parent arrives and the scripts refuse the copy.
        parent = self.signed_spend(coins[0])
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[0], self.failing_copy(child, 100))
        self.second.announce(child)
        assert self.second.sync_with_ping()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[0].wait_for_close()
        assert child.hash not in node.getrawmempool()
        self.second.wait_for_requests(child.sha256, 1,
                                      "the node did not ask for the child after the scripts refused its copy held as an orphan")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool(), \
            "the node did not accept the child after the scripts refused its copy held as an orphan"

        # 2. The second peer is asked first and the copy arrives before its
        #    answer: the copy's arrival clears the request, and the answer is
        #    dropped while the copy holds the txid.
        parent = self.signed_spend(coins[1])
        child = self.signed_spend(self.output_of(parent))
        self.second.announce(child)
        self.second.wait_for_requests(child.sha256, 1, "the node did not ask for an announced transaction")
        self.held_copy(self.senders[1], self.failing_copy(child, 100))
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash not in node.getrawmempool()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[1].wait_for_close()
        self.second.wait_for_requests(child.sha256, 2,
                                      "the node did not ask again a peer whose answer it dropped while a copy held the txid")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()

        # 3. The copy's sender leaves before the parent comes.
        parent = self.signed_spend(coins[2])
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[2], self.failing_copy(child, 100))
        self.second.announce(child)
        assert self.second.sync_with_ping()
        self.senders[2].connection.disconnect_node()
        self.senders[2].wait_for_close()
        self.second.wait_for_requests(child.sha256, 1,
                                      "the node did not ask for the child after its copy's sender left")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash not in node.getrawmempool()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        assert child.hash in node.getrawmempool(), \
            "the node did not accept the child held as an orphan from the peer it asked"

        # 4. The repeater announces the child three times while the first copy
        #    is held, and is asked for it once when that copy leaves.
        parent = self.signed_spend(coins[3])
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[3], self.failing_copy(child, 100))
        for _ in range(3):
            self.repeater.announce(child)
        assert self.repeater.sync_with_ping()
        assert_equal(self.repeater.request_count(child.sha256), 0)
        self.senders[3].connection.disconnect_node()
        self.senders[3].wait_for_close()
        self.repeater.wait_for_requests(child.sha256, 1,
                                        "the node did not ask the repeater for the child after the copy's sender left")
        # Its answer is a copy of its own, held as an orphan.
        self.held_copy(self.repeater, self.failing_copy(child, 200))
        self.second.announce(child)
        assert self.second.sync_with_ping()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.repeater.wait_for_close()
        self.second.wait_for_requests(child.sha256, 1,
                                      "the node did not ask the second peer for the child after the repeater's copy was refused")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()
        assert_equal(self.repeater.request_count(child.sha256), 1)

        # 5. The parent pays a v6 output of the minimal-if script; the child
        #    spends it. The copy reads 0x02 where the child reads 0x01.
        raw = node.createrawtransaction([{"txid": coins[4]["txid"], "vout": coins[4]["vout"]}],
                                        {node.getnewaddress(): coins[4]["amount"] - 1})
        parent = FromHex(CTransaction(), raw)
        parent.vout[0].scriptPubKey = MINIMALIF_OUTPUT
        signed = node.signrawtransaction(ToHex(parent))
        assert signed["complete"]
        parent = FromHex(CTransaction(), signed["hex"])
        parent.rehash()
        child, copy = [self.v6_spend(parent, item) for item in (b'\x01', b'\x02')]
        assert_equal(copy.hash, child.hash)
        sender = self.senders[4]
        self.held_copy(sender, copy)
        for _ in range(3):
            sender.announce(child)
        assert sender.sync_with_ping()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        assert child.hash not in node.getrawmempool()
        # Past the delay of a request to an inbound peer (2 s), with room.
        time.sleep(5)
        assert sender.sync_with_ping()
        assert not sender.closed
        assert_equal(sender.request_count(child.sha256), 0)
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()

        # 6. The peer asked for the child answers notfound while a copy is held.
        parent = self.signed_spend(coins[5])
        child = self.signed_spend(self.output_of(parent))
        self.notfound_peer.announce(child)
        self.notfound_peer.wait_for_requests(child.sha256, 1, "the node did not ask for an announced transaction")
        self.held_copy(self.senders[5], self.failing_copy(child, 100))
        self.notfound_peer.send_and_ping(msg_notfound(vec=[CInv(1, child.sha256)]))
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[5].wait_for_close()
        self.assert_not_asked_again(self.notfound_peer, child, 1,
                                    "the node asked again a peer that answered notfound")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()

        # 7. An inv of a compact block names the child's txid while a copy is
        #    held.
        parent = self.signed_spend(coins[6])
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[6], self.failing_copy(child, 100))
        self.block_inv_peer.send_message(msg_inv(inv=[CInv(4, child.sha256)]))
        assert self.block_inv_peer.sync_with_ping()
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[6].wait_for_close()
        self.assert_not_asked_again(self.block_inv_peer, child, 0,
                                    "the node asked for a transaction a peer named in an inv of another type")
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()

        # 8. The waiting peer is asked when the first copy's sender leaves and
        #    does not answer; two more copies come and go meanwhile.
        parent = self.signed_spend(coins[7])
        child = self.signed_spend(self.output_of(parent))
        self.held_copy(self.senders[7], self.failing_copy(child, 100))
        self.waiting_peer.announce(child)
        assert self.waiting_peer.sync_with_ping()
        self.senders[7].connection.disconnect_node()
        self.senders[7].wait_for_close()
        self.waiting_peer.wait_for_requests(child.sha256, 1,
                                            "the node did not ask for the child after its copy's sender left")
        for n, sender in zip((101, 102), self.senders[8:10]):
            self.held_copy(sender, self.failing_copy(child, n))
            sender.connection.disconnect_node()
            sender.wait_for_close()
        self.assert_not_asked_again(self.waiting_peer, child, 1,
                                    "the node asked a peer again for each copy held while its request was out")
        self.second.send_and_ping(msg_witness_tx(parent))
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()

        # 9. The copy arrives within the delay of a request to an inbound
        #    peer (2 s), so the announcement has not been requested yet. The
        #    node's clock is held still until the copy is held, so the delay
        #    cannot pass first.
        parent = self.signed_spend(coins[8])
        child = self.signed_spend(self.output_of(parent))
        node.setmocktime(int(time.time()))
        self.early_peer.announce(child)
        assert self.early_peer.sync_with_ping()
        self.held_copy(self.senders[10], self.failing_copy(child, 100))
        assert_equal(self.early_peer.request_count(child.sha256), 0)
        node.setmocktime(0)
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        self.senders[10].wait_for_close()
        self.early_peer.wait_for_requests(child.sha256, 1,
                                          "the node did not ask a peer whose announcement the copy's arrival cleared")
        self.early_peer.send_and_ping(msg_witness_tx(child))
        assert child.hash in node.getrawmempool()
        assert_equal(self.early_peer.request_count(child.sha256), 1)

    def assert_not_asked_again(self, peer, tx, count, message):
        """Past the delay of a request to an inbound peer (2 s), with room,
        peer has been asked for tx count times."""
        time.sleep(5)
        assert peer.sync_with_ping()
        asked = peer.request_count(tx.sha256)
        assert asked == count, "%s (%d requests, %d expected)" % (message, asked, count)

    def v6_spend(self, parent, item):
        """The spend of parent's output 0, a v6 output of the minimal-if
        script, whose witness gives the script item."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(parent.sha256, 0), b'', 0xffffffff))
        tx.vout.append(CTxOut(parent.vout[0].nValue - COIN, PLAIN_OUTPUT))
        witness = CTxInWitness()
        witness.scriptWitness.stack = [item, bytes(MINIMALIF_SCRIPT), TRAILER]
        tx.wit.vtxinwit = [witness]
        tx.rehash()
        return tx

if __name__ == '__main__':
    OrphanCopyReannounceTest().main()
