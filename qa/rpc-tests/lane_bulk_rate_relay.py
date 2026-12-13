#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A transaction heavier than the standard lane that pays under the bulk rate.
#
# A default template takes a transaction that pays less than -blockbulktxfee
# only while the lane (-blocklaneweight, counted as four times the virtual
# size) has room for the whole of it, so it never takes one heavier than the
# lane. The mempool refuses such a transaction at acceptance, with the
# node's own two settings, so its sender is told at broadcast:
#
# 1. sendrawtransaction refuses one that pays one shor under the bulk rate
#    with "66: bulk fee not met".
# 2. The same inputs at the bulk rate are accepted, relayed and taken by a
#    default template.
# 3. A fee delta (prioritisetransaction) that brings the refused transaction
#    to the bulk rate lets it in.
# 4. A peer that opened its lane (-blocklaneweight=3000000) accepts one under
#    the bulk rate and relays it. The default node refuses it with a reject
#    message, keeps the peer and gives it no score.
# 5. The peer restarted at the default lane reloads its mempool and drops the
#    transaction under the bulk rate; the one at the bulk rate stays.
# 6. The plain sendrawtransaction call, with no second argument, so the
#    default -maxtxfee is its fee ceiling: one shor under the bulk rate is
#    refused with "66: bulk fee not met", at the bulk rate with
#    "256: absurdly-high-fee"; the same transaction with allowhighfees is
#    accepted.
# 7. A node with its wallet at the lowest lane the wallet allows (100,000):
#    a send the wallet would need 26 coins of 10 for is refused by the
#    wallet's bound, with no txid and nothing in the mempool; a send of 24 of
#    them is accepted and is in the mempool. Neither logs a transaction that
#    cannot be broadcast.
#

import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    JSONRPCException,
    connect_nodes_bi,
    log_filename,
    start_node,
    start_nodes,
    stop_node,
    sync_blocks,
    sync_mempools,
)

LANE = 200000
OPEN_LANE = ["-blocklaneweight=3000000"]
# The bulk rate, 10 per kB of virtual size, is one shor (1e-8) a virtual byte
# times 10^6, so its fee for a size is the size times 0.01.
BULK_PER_VBYTE = Decimal("0.01")
SHOR = Decimal("0.00000001")
INPUTS = 60
COIN_VALUE = 50
REFUSAL = "66: bulk fee not met"
HIGH_FEE = "256: absurdly-high-fee"
WALLET_LANE = ["-blocklaneweight=100000"]
WALLET_REFUSAL = "Transaction too large: it is heavier than the wallet builds in one transaction."
UNBROADCAST = "Transaction cannot be broadcast immediately"


class LaneBulkRateRelayTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        # Node 2 starts for case 7 only.
        self.nodes = start_nodes(2, self.options.tmpdir, [[], OPEN_LANE])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def heavy(self, node, coins, fee):
        """Signs a spend of coins into one output that pays fee."""
        total = sum(c["amount"] for c in coins)
        raw = node.createrawtransaction([{"txid": c["txid"], "vout": c["vout"]} for c in coins],
                                        {node.getnewaddress(): total - fee})
        signed = node.signrawtransaction(raw)
        assert signed["complete"]
        return signed["hex"]

    def at_rate(self, node, coins, below):
        """A spend of coins heavier than the lane that pays the bulk rate for
        its virtual size less `below` shors. Returns (hex, txid, vsize)."""
        vsize = node.decoderawtransaction(self.heavy(node, coins, Decimal(1)))["vsize"]
        assert 4 * vsize > LANE, "the case's transaction is not heavier than the lane: %d" % vsize
        tx = self.heavy(node, coins, vsize * BULK_PER_VBYTE - below * SHOR)
        decoded = node.decoderawtransaction(tx)
        assert decoded["vsize"] == vsize
        return tx, decoded["txid"], vsize

    def send(self, node, tx, allowhighfees=True):
        """None when the node accepts tx, else the error message. The bulk
        rate's fee on a transaction heavier than the lane is over the default
        -maxtxfee, so the high fee is allowed unless allowhighfees is False,
        which makes the plain call with no second argument."""
        try:
            if allowhighfees:
                node.sendrawtransaction(tx, True)
            else:
                node.sendrawtransaction(tx)
            return None
        except JSONRPCException as e:
            return e.error["message"]

    def log_lines(self, n, text):
        """How many lines of node n's debug.log hold text."""
        try:
            with open(log_filename(self.options.tmpdir, n, "debug.log"), encoding="utf-8") as f:
                return sum(1 for line in f if text in line)
        except FileNotFoundError:
            return 0

    def mempool_imports(self, n):
        """How many mempool imports node n's debug.log records."""
        return self.log_lines(n, "Imported mempool transactions from disk")

    def run_test(self):
        failures = []
        n0, n1 = self.nodes
        n0.generate(101)
        self.sync_all()
        sets = []
        for _ in range(5):
            addrs = [n0.getnewaddress() for _ in range(INPUTS)]
            n0.sendmany("", {a: COIN_VALUE for a in addrs})
            sets.append(addrs)
        n0.generate(1)
        self.sync_all()
        unspent = n0.listunspent()
        coins = [[u for u in unspent if u["address"] in set(addrs) and u["amount"] == COIN_VALUE] for addrs in sets]
        for c in coins:
            assert len(c) == INPUTS

        # 1. One shor under the bulk rate, at broadcast.
        under, under_id, vsize = self.at_rate(n0, coins[0], 1)
        error = self.send(n0, under)
        if error is None:
            failures.append("1. under the bulk rate at %d vbytes: accepted" % vsize)
        elif error != REFUSAL:
            failures.append("1. under the bulk rate: refused with %r" % error)

        # 2. The bulk rate.
        at, at_id, _ = self.at_rate(n0, coins[1], 0)
        error = self.send(n0, at)
        if error is not None:
            failures.append("2. at the bulk rate: refused with %r" % error)
        else:
            sync_mempools(self.nodes)

        # 3. A fee delta of one shor brings case 1 to the bulk rate.
        if under_id not in n0.getrawmempool():
            n0.prioritisetransaction(under_id, 0, 1)
            error = self.send(n0, under)
            if error is not None:
                failures.append("3. under the bulk rate with a delta of one shor: refused with %r" % error)
        # A default template takes both: the block mined from it holds them.
        mined = n0.getblock(n0.generate(1)[0])["tx"]
        if at_id not in mined:
            failures.append("2. at the bulk rate: left out of a default template")
        if under_id not in mined:
            failures.append("3. with the delta: left out of a default template")
        sync_blocks(self.nodes)

        # 4. A peer with an open lane relays one under the bulk rate.
        relayed, relayed_id, _ = self.at_rate(n0, coins[2], 1)
        peers_before = len(n0.getpeerinfo())
        rejects_before = sum(p["bytesrecv_per_msg"].get("reject", 0) for p in n1.getpeerinfo())
        error = self.send(n1, relayed)
        if error is not None:
            failures.append("4. the open peer refused it: %r" % error)
        else:
            deadline = time.time() + 30
            while (time.time() < deadline and relayed_id not in n0.getrawmempool() and
                   sum(p["bytesrecv_per_msg"].get("reject", 0) for p in n1.getpeerinfo()) == rejects_before):
                time.sleep(0.25)
            if relayed_id in n0.getrawmempool():
                failures.append("4. relayed under the bulk rate: the default node accepted it")
            elif sum(p["bytesrecv_per_msg"].get("reject", 0) for p in n1.getpeerinfo()) == rejects_before:
                failures.append("4. relayed under the bulk rate: no reject message came back")
            peers = n0.getpeerinfo()
            if len(peers) != peers_before:
                failures.append("4. the default node has %d connections after the refusal, %d before"
                                % (len(peers), peers_before))
            scores = [p["banscore"] for p in peers if p["banscore"] != 0]
            if scores:
                failures.append("4. the default node scored the peer: %s" % scores)

        # 5. The peer restarted at the default lane.
        kept, kept_id, _ = self.at_rate(n0, coins[3], 0)
        error = self.send(n1, kept)
        if error is not None:
            failures.append("5. the open peer refused one at the bulk rate: %r" % error)
        if relayed_id in n1.getrawmempool() and kept_id in n1.getrawmempool():
            stop_node(n1, 1)
            imports_before = self.mempool_imports(1)
            self.nodes[1] = start_node(1, self.options.tmpdir)
            n1 = self.nodes[1]
            # The mempool is reloaded on the import thread, which RPC does not
            # wait for. Read it only after this start logs its import.
            deadline = time.time() + 60
            while time.time() < deadline and self.mempool_imports(1) == imports_before:
                time.sleep(0.25)
            held = n1.getrawmempool()
            if self.mempool_imports(1) == imports_before:
                failures.append("5. the restarted peer logged no mempool import within 60 seconds")
            elif relayed_id in held:
                failures.append("5. restarted at the default lane, the peer kept the transaction under the bulk rate")
            if kept_id not in held:
                failures.append("5. restarted at the default lane, the peer dropped the transaction at the bulk rate")
        else:
            failures.append("5. the open peer does not hold both transactions before the restart")

        # 6. The plain call: the default -maxtxfee is the fee ceiling.
        plain_under, _, _ = self.at_rate(n0, coins[4], 1)
        error = self.send(n0, plain_under, allowhighfees=False)
        if error != REFUSAL:
            failures.append("6. plain call, under the bulk rate: %r" % error)
        plain_at, plain_at_id, _ = self.at_rate(n0, coins[4], 0)
        error = self.send(n0, plain_at, allowhighfees=False)
        if error != HIGH_FEE:
            failures.append("6. plain call, at the bulk rate: %r" % error)
        error = self.send(n0, plain_at)
        if error is not None:
            failures.append("6. at the bulk rate with allowhighfees: refused with %r" % error)
        elif plain_at_id not in n0.getrawmempool():
            failures.append("6. at the bulk rate with allowhighfees: not in the mempool")

        # 7. A wallet at the lowest lane it allows.
        self.nodes.append(start_node(2, self.options.tmpdir, WALLET_LANE))
        n2 = self.nodes[2]
        connect_nodes_bi(self.nodes, 0, 2)
        n0.sendmany("", {n2.getnewaddress(): 10 for _ in range(26)})
        n0.generate(1)
        sync_blocks([n0, n2])
        payee = n0.getnewaddress()
        try:
            built = n2.sendtoaddress(payee, 255)
            failures.append("7. 26 coins at lane 100,000: the wallet returned %s" % built)
        except JSONRPCException as e:
            if WALLET_REFUSAL not in e.error["message"]:
                failures.append("7. 26 coins at lane 100,000: refused with %r" % e.error["message"])
        if n2.getrawmempool() != []:
            failures.append("7. 26 coins at lane 100,000: the mempool holds %s" % n2.getrawmempool())
        sent = n2.sendtoaddress(payee, 235)
        if sent not in n2.getrawmempool():
            failures.append("7. 24 coins at lane 100,000: %s is not in the mempool" % sent)
        else:
            inputs = len(n2.decoderawtransaction(n2.gettransaction(sent)["hex"])["vin"])
            weight = 4 * n2.getrawmempool(True)[sent]["size"]
            if weight > 100000 or inputs < 24:
                failures.append("7. 24 coins at lane 100,000: %d inputs, lane weight %d" % (inputs, weight))
        if self.log_lines(2, UNBROADCAST):
            failures.append("7. the wallet logged a transaction that cannot be broadcast")

        assert not failures, "\n".join(failures)


if __name__ == '__main__':
    LaneBulkRateRelayTest().main()
