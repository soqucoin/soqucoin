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
# Two nodes that are not connected. The first runs with -acceptnonstdtxn=0, as
# mainnet does. The second runs with regtest's default and relays transactions
# that are not standard, and it takes transactions that pay no fee
# (-limitfreerelay, -relaypriority=0), so that case 8 reaches the check of
# the inputs' values. Each wallet signs spends of witness v1 outputs, the
# single-key form. Regtest holds witness v6 active from height 0.
#
# Covered, on the first node:
# 1. A peer sends the copy of a v1 spend without its witness. The node answers
#    with bad-txns-requires-dilithium and disconnects the peer. A second peer
#    sends the transaction as signed, and it is in the mempool.
# 2. After a copy, the second peer announces the id. The node asks for the
#    transaction and accepts it.
# 3. After a copy of a parent, the second peer sends a child of it. The node
#    asks that peer for the parent, and holds both once the parent has come.
# 4. A copy of a child without its witness arrives before the parent. The
#    parent and the child as signed are then both accepted.
# 5. The same as 1 for the spend of a witness v6 output.
# 6. A transaction with no witness and a scriptSig on its input is refused by
#    the rule for a scriptSig on the spend of a witness program, the peer
#    stays connected, and the transaction with its witness is refused for the
#    same reason: here the id is the thing refused.
# On the second node:
# 7. The copy of 6 reaches the scripts, which refuse it. The node disconnects
#    the peer, and accepts the transaction as signed from a second peer.
# 8. A copy whose outputs exceed its inputs. No witness makes it valid, and the
#    check of CheckInputs that runs no script refuses it too, so the refusal
#    is not marked and the id is recorded: the node does not ask for it when
#    the second peer announces it.
# 9. A copy of a child with a scriptSig and no witness arrives before its
#    parent and is held as an orphan. When the parent comes, the scripts
#    refuse the orphan, the node disconnects its sender, and the child as
#    signed is then accepted from the second peer.
#

import hashlib
from io import BytesIO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_jsonrpc, bytes_to_hex_str, p2p_port, start_nodes
from test_framework.mininode import (COIN, CInv, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, FromHex,
                                     NetworkThread, NodeConn, SingleNodeConnCB, ToHex, mininode_lock, msg_inv,
                                     msg_tx, msg_witness_tx, wait_until, NODE_NETWORK, NODE_WITNESS)
from test_framework.script import CScript, OP_1, OP_6

REJECT_INVALID = 16
REJECT_NONSTANDARD = 64
NO_KEY = b'bad-txns-requires-dilithium'
SCRIPTS = b'mandatory-script-verify-flag-failed'
SCRIPTSIG = b'witness-scriptsig-not-empty'

# A witness v6 output whose script needs no signature, and its spend's last
# two witness items: the script and the trailer as the builders send it.
WITNESS_SCRIPT = b'\x51'
V6_OUTPUT = CScript([OP_6, hashlib.sha256(WITNESS_SCRIPT).digest()])
TRAILER = b'\x00' + b'\x11' * 1312
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
# A scriptSig that pushes the one byte 0x00.
PUSH_ZERO = b'\x01\x00'


class Peer(SingleNodeConnCB):
    def __init__(self):
        super().__init__()
        self.rejects = []
        self.closed = False
        self.requested = set()

    def on_reject(self, conn, message):
        self.rejects.append((message.code, message.reason))

    def on_close(self, conn):
        self.closed = True

    def on_getdata(self, conn, message):
        for inv in message.inv:
            self.requested.add(inv.hash)

    def wait_for_verack(self):
        assert wait_until(lambda: self.verack_received, timeout=30)

    def wait_for_refusal(self, code, reason):
        """The node's answer to the one transaction this peer sent."""
        assert wait_until(lambda: self.rejects or self.closed, timeout=60), "the node gave no answer to the copy"
        with mininode_lock:
            assert_equal(len(self.rejects), 1)
            assert_equal(self.rejects[0][0], code)
            assert self.rejects[0][1].startswith(reason), self.rejects[0][1]

    def wait_for_close(self):
        assert wait_until(lambda: self.closed, timeout=60), "the node did not disconnect the peer"

    def wait_for_request(self, txid):
        assert wait_until(lambda: txid in self.requested, timeout=120), "the node did not ask for the transaction"


class WitnessStrippedCopyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        # -bind=127.0.0.1 makes the peers' address a local one, which the node
        # disconnects and does not ban, so one scored peer does not close the others.
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-acceptnonstdtxn=0", "-bind=127.0.0.1"],
                                  ["-bind=127.0.0.1", "-limitfreerelay=100000", "-relaypriority=0"]])
        # On the first node: one peer for each copy, and the second peer.
        self.senders = [Peer() for _ in range(6)]
        self.second = Peer()
        for peer in self.senders + [self.second]:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        # On the node that relays transactions that are not standard: one
        # peer for each copy, and the second peer.
        self.loose_senders = [Peer() for _ in range(3)]
        self.loose_second = Peer()
        for peer in self.loose_senders + [self.loose_second]:
            peer.add_connection(NodeConn('127.0.0.1', p2p_port(1), self.nodes[1], peer,
                                         services=NODE_NETWORK | NODE_WITNESS))
        NetworkThread().start()
        for peer in self.senders + [self.second] + self.loose_senders + [self.loose_second]:
            peer.wait_for_verack()

    def signed_spend(self, node, coin, script_sig=b''):
        """The wallet's spend of one of its coins to a new address of its
        own. With script_sig, the input carries it: no signature of a witness
        spend covers the scriptSig, so the witness stays the one signed."""
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        {node.getnewaddress(): coin["amount"] - 1})
        # The output spent is named to the wallet, which does not know the
        # output of a transaction that no node holds yet (cases 3 and 4).
        signed = node.signrawtransaction(raw, [{key: coin[key] for key in ("txid", "vout", "scriptPubKey", "amount")}])
        assert signed["complete"]
        tx = FromHex(CTransaction(), signed["hex"])
        tx.vin[0].scriptSig = script_sig
        tx.rehash()
        assert not tx.wit.is_null()
        return tx

    def output_of(self, node, tx, n=0):
        """Output n of tx as signrawtransaction takes an output it does not know."""
        decoded = node.decoderawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))
        out = decoded["vout"][n]
        return {"txid": tx.hash, "vout": n, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}

    def without_witness(self, tx):
        """The copy without the witness: other bytes, the same id."""
        assert tx.serialize_without_witness() != tx.serialize_with_witness()
        copy = CTransaction()
        copy.deserialize(BytesIO(tx.serialize_without_witness()))
        copy.rehash()
        assert copy.wit.is_null()
        assert_equal(copy.hash, tx.hash)
        return copy

    def refused_copy(self, node, sender, tx, reason=NO_KEY):
        """sender sends the copy of tx without its witness. The node refuses
        it with a score that disconnects the sender, and does not hold it."""
        sender.send_message(msg_tx(self.without_witness(tx)))
        sender.wait_for_refusal(REJECT_INVALID, reason)
        sender.wait_for_close()
        assert tx.hash not in node.getrawmempool()

    def run_test(self):
        node, loose = self.nodes

        # Regtest's coinbase maturity is 60: after 70 blocks each wallet can
        # spend the coinbases of its first ten blocks, witness v1 outputs.
        node.generate(70)
        loose.generate(70)
        coins = node.listunspent()
        assert len(coins) >= 8
        assert_equal(node.getblockchaininfo()['activation_heights']['p2wsh_dilithium'], 0)

        # A witness v6 output for case 5, paid by the wallet and mined.
        raw = node.createrawtransaction([{"txid": coins[0]["txid"], "vout": coins[0]["vout"]}],
                                        {node.getnewaddress(): coins[0]["amount"] - 1})
        funding = FromHex(CTransaction(), raw)
        funding.vout[0].scriptPubKey = V6_OUTPUT
        funding = FromHex(CTransaction(), node.signrawtransaction(ToHex(funding))["hex"])
        funding.rehash()
        assert_equal(node.sendrawtransaction(bytes_to_hex_str(funding.serialize_with_witness())), funding.hash)
        node.generate(1)
        assert_equal(node.getrawmempool(), [])

        # 1. The first peer sends the copy. The node refuses it. The second
        #    peer sends the transaction as signed. The node accepts it.
        tx = self.signed_spend(node, coins[1])
        self.refused_copy(node, self.senders[0], tx)
        assert_equal(node.getrawmempool(), [])
        self.second.send_and_ping(msg_witness_tx(tx))
        assert tx.hash in node.getrawmempool(), \
            "the node did not accept the transaction after it refused a copy without its witness"

        # 2. After a copy, the second peer announces the id. The node asks
        #    that peer for the transaction and accepts it.
        announced = self.signed_spend(node, coins[2])
        self.refused_copy(node, self.senders[1], announced)
        self.second.send_message(msg_inv(inv=[CInv(1, announced.sha256)]))
        self.second.wait_for_request(announced.sha256)
        self.second.send_and_ping(msg_witness_tx(announced))
        assert announced.hash in node.getrawmempool()

        # 3. After a copy of a parent, the second peer sends a child of it.
        #    The node keeps the child, asks that peer for the parent, and
        #    holds both once the parent has come.
        parent = self.signed_spend(node, coins[3])
        child = self.signed_spend(node, self.output_of(node, parent))
        self.refused_copy(node, self.senders[2], parent)
        self.second.send_and_ping(msg_witness_tx(child))
        assert child.hash not in node.getrawmempool()
        self.second.wait_for_request(parent.sha256)
        self.second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in node.getrawmempool()
        assert child.hash in node.getrawmempool(), \
            "the node did not accept the child of a transaction after it refused a copy of the parent"

        # 4. The copy of a child arrives before its parent. The rule that
        #    refuses it runs before the inputs are looked up. The parent and
        #    the child as signed are then accepted.
        parent = self.signed_spend(node, coins[4])
        child = self.signed_spend(node, self.output_of(node, parent))
        self.refused_copy(node, self.senders[3], child)
        self.second.send_and_ping(msg_witness_tx(parent))
        self.second.send_and_ping(msg_witness_tx(child))
        assert parent.hash in node.getrawmempool()
        assert child.hash in node.getrawmempool(), \
            "the node did not accept the child after it refused a copy of it without its witness"

        # 5. The spend of the witness v6 output.
        v6_spend = CTransaction()
        v6_spend.nVersion = 2
        v6_spend.vin.append(CTxIn(COutPoint(funding.sha256, 0), b'', 0xffffffff))
        v6_spend.vout.append(CTxOut(funding.vout[0].nValue - COIN, PLAIN_OUTPUT))
        witness = CTxInWitness()
        witness.scriptWitness.stack = [WITNESS_SCRIPT, TRAILER]
        v6_spend.wit.vtxinwit = [witness]
        v6_spend.rehash()
        self.refused_copy(node, self.senders[4], v6_spend)
        self.second.send_and_ping(msg_witness_tx(v6_spend))
        assert v6_spend.hash in node.getrawmempool(), \
            "the node did not accept the witness v6 spend after it refused a copy without its witness"

        # 6. A scriptSig on the input. The copy without the witness passes the
        #    rule of cases 1 to 5, which reads the scriptSig where an input
        #    has no witness, and the rule for a scriptSig on the spend of a
        #    witness program refuses it before any script runs. That rule
        #    reads what the id covers: the peer is not scored, and the
        #    transaction with its witness is refused for the same reason.
        with_script_sig = self.signed_spend(node, coins[5], PUSH_ZERO)
        peer = self.senders[5]
        peer.send_message(msg_tx(self.without_witness(with_script_sig)))
        peer.wait_for_refusal(REJECT_NONSTANDARD, SCRIPTSIG)
        assert peer.sync_with_ping()
        assert not peer.closed
        assert_raises_jsonrpc(-26, "64: witness-scriptsig-not-empty", node.sendrawtransaction,
                              bytes_to_hex_str(with_script_sig.serialize_with_witness()))

        # 7. The node that relays transactions that are not standard has no
        #    such rule, and the copy reaches the scripts, which refuse a
        #    witness v1 spend with no witness. The node accepts the
        #    transaction as signed from the second peer.
        loose_coins = loose.listunspent()
        with_script_sig = self.signed_spend(loose, loose_coins[0], PUSH_ZERO)
        self.refused_copy(loose, self.loose_senders[0], with_script_sig, SCRIPTS)
        self.loose_second.send_and_ping(msg_witness_tx(with_script_sig))
        assert with_script_sig.hash in loose.getrawmempool(), \
            "the node did not accept the transaction after its scripts refused a copy without its witness"

        # 8. Outputs above inputs. The second peer announces the refused id
        #    and then the id of a transaction the node does not hold. The two
        #    are asked for in the order announced, so once the second is asked
        #    for, a request for the first would have come.
        too_much = self.signed_spend(loose, loose_coins[1], PUSH_ZERO)
        too_much.vout[0].nValue = int(loose_coins[1]["amount"] * COIN) + COIN
        too_much.rehash()
        self.refused_copy(loose, self.loose_senders[1], too_much, b'bad-txns-in-belowout')
        unknown = self.signed_spend(loose, loose_coins[2])
        self.loose_second.send_message(msg_inv(inv=[CInv(1, too_much.sha256)]))
        self.loose_second.send_message(msg_inv(inv=[CInv(1, unknown.sha256)]))
        self.loose_second.wait_for_request(unknown.sha256)
        with mininode_lock:
            assert too_much.sha256 not in self.loose_second.requested, \
                "the node asked for a transaction whose inputs it had refused"
        self.loose_second.send_and_ping(msg_witness_tx(unknown))
        assert unknown.hash in loose.getrawmempool()

        # 9. The orphan path. The copy of the child passes CheckTransaction
        #    on its scriptSig and waits for its parent. The parent's
        #    acceptance runs the orphan, whose refusal by the scripts is of
        #    the missing witness.
        parent = self.signed_spend(loose, loose_coins[3])
        child = self.signed_spend(loose, self.output_of(loose, parent), PUSH_ZERO)
        orphan_sender = self.loose_senders[2]
        orphan_sender.send_and_ping(msg_tx(self.without_witness(child)))
        with mininode_lock:
            assert_equal(orphan_sender.rejects, [])
        self.loose_second.send_and_ping(msg_witness_tx(parent))
        assert parent.hash in loose.getrawmempool()
        orphan_sender.wait_for_close()
        assert child.hash not in loose.getrawmempool()
        self.loose_second.send_and_ping(msg_witness_tx(child))
        assert child.hash in loose.getrawmempool(), \
            "the node did not accept the child after the scripts refused its copy held as an orphan"


if __name__ == '__main__':
    WitnessStrippedCopyTest().main()
