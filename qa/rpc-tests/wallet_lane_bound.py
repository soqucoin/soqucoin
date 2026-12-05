#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The wallet's bound on the weight of a transaction it builds.
#
# A default template takes a transaction that pays less than the bulk rate
# only while the standard lane (200,000 weight) has room for the whole of it.
# The wallet pays the floor rate, so it builds no transaction heavier than
# half the lane, counted as the lane counts it (four times the virtual size):
#
# 1. A send that needs 60 inputs is refused with a message to send in parts,
#    by sendtoaddress and by sendmany. Without the bound the wallet builds it,
#    and no default template takes it.
# 2. A send of 24 inputs enters a default template beside 20 payments.
# 3. When the coins the wallet chose are over the bound, it chooses again
#    largest-first: one coin of 1,000 in place of 26 coins of 10.
# 4. Coins the caller chose (fundrawtransaction inputs) are never swapped:
#    26 of them are refused with the same message.
# 5. The second choice goes on to coins of fewer confirmations: 60 coins of
#    10 at six confirmations and one of 1,000 at one cover 595 with the one.
# 6. The outputs alone can carry the weight: one coin of 2,000 pays 500
#    payees, and 600 are refused with a message that names no cause the
#    send does not have.
#

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    JSONRPCException,
    assert_equal,
    connect_nodes_bi,
    start_nodes,
    sync_mempools,
)

BOUND = 100000
REFUSAL = "Transaction too large: "
MESSAGE = ("Transaction too large: it is heavier than the wallet builds in one transaction. "
           "Send it in smaller parts, or to fewer recipients at once.")


class WalletLaneBoundTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 6

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        for i in range(1, self.num_nodes):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False
        self.sync_all()

    def fund(self, node, values):
        """Sends one output of each value to a new address of node."""
        self.nodes[0].sendmany("", {node.getnewaddress(): v for v in values})

    def lane_weight(self, node, txid):
        return 4 * node.getrawmempool(True)[txid]["size"]

    def in_template(self, txids):
        template = self.nodes[0].getblocktemplate()
        taken = set(t["txid"] for t in template["transactions"])
        return [txid for txid in txids if txid not in taken]

    def refused(self, call, *args):
        """Returns None when call(*args) is refused with the message to send in
        parts, and what happened otherwise."""
        try:
            result = call(*args)
        except JSONRPCException as e:
            if REFUSAL in e.error["message"]:
                return None
            return "refused with another message: %s" % e.error["message"]
        return result

    def run_test(self):
        failures = []
        self.nodes[0].generate(101)
        self.sync_all()
        self.fund(self.nodes[1], [10] * 60)
        self.fund(self.nodes[2], [10] * 30 + [1000])
        self.fund(self.nodes[3], [10] * 24)
        self.fund(self.nodes[5], [2000])
        self.nodes[0].generate(1)
        self.sync_all()

        # 1. Sixty inputs.
        payee = self.nodes[0].getnewaddress()
        built = self.refused(self.nodes[1].sendtoaddress, payee, 595)
        if built is not None:
            if isinstance(built, str) and built.startswith("refused"):
                failures.append("60 inputs: " + built)
            else:
                sync_mempools(self.nodes[:2])
                failures.append("60 inputs: the wallet built %s of lane weight %d; left out of a default template: %s"
                                % (built, self.lane_weight(self.nodes[0], built), bool(self.in_template([built]))))
        else:
            assert_equal(self.nodes[1].getrawmempool(), [])
        built = self.refused(self.nodes[1].sendmany, "", {payee: 595})
        if built is not None:
            failures.append("60 inputs by sendmany: %s" % built)

        # 2. Twenty-four inputs beside twenty payments.
        consolidation = self.nodes[3].sendtoaddress(payee, 230)
        weight = self.lane_weight(self.nodes[3], consolidation)
        if weight > BOUND:
            failures.append("24 inputs: lane weight %d over %d" % (weight, BOUND))
        payments = [self.nodes[0].sendtoaddress(self.nodes[0].getnewaddress(), 1) for _ in range(20)]
        sync_mempools(self.nodes)
        left_out = self.in_template([consolidation] + payments)
        if left_out:
            failures.append("24 inputs beside 20 payments: left out of a default template: %s" % left_out)
        self.nodes[0].generate(1)
        self.sync_all()

        # 4. Coins the caller chose are kept, and over the bound refused.
        small = [u for u in self.nodes[2].listunspent() if u["amount"] == 10][:26]
        assert_equal(len(small), 26)
        raw = self.nodes[2].createrawtransaction([{"txid": u["txid"], "vout": u["vout"]} for u in small], {payee: 255})
        funded = self.refused(self.nodes[2].fundrawtransaction, raw)
        if funded is not None:
            if isinstance(funded, str):
                failures.append("26 chosen inputs: " + funded)
            else:
                failures.append("26 chosen inputs: funded with %d inputs"
                                % len(self.nodes[2].decoderawtransaction(funded["hex"])["vin"]))

        # 3. Twenty-six coins chosen again as one.
        txid = self.nodes[2].sendtoaddress(payee, 255)
        vin = self.nodes[2].decoderawtransaction(self.nodes[2].gettransaction(txid)["hex"])["vin"]
        if len(vin) != 1:
            failures.append("255 from 30 coins of 10 and one of 1,000: %d inputs, lane weight %d"
                            % (len(vin), self.lane_weight(self.nodes[2], txid)))

        # 5. The 60 coins of case 1 at six confirmations or more, and one coin of 1,000 at one.
        self.nodes[0].generate(6)
        self.sync_all()
        self.fund(self.nodes[1], [1000])
        self.nodes[0].generate(1)
        self.sync_all()
        built = self.refused(self.nodes[1].sendtoaddress, payee, 595)
        if built is None or built.startswith("refused"):
            failures.append("595 from 60 coins of 10 and one of 1,000 at one confirmation: %s" % (built or "refused"))
        else:
            vin = self.nodes[1].decoderawtransaction(self.nodes[1].gettransaction(built)["hex"])["vin"]
            if len(vin) != 1:
                failures.append("595 from 60 coins of 10 and one of 1,000 at one confirmation: %d inputs" % len(vin))

        # 6. One input, and the outputs carry the weight.
        payees = [self.nodes[0].getnewaddress() for _ in range(600)]
        try:
            built = self.nodes[5].sendmany("", {a: 1 for a in payees})
            failures.append("600 payments from one coin: built %s of lane weight %d"
                            % (built, self.lane_weight(self.nodes[5], built)))
        except JSONRPCException as e:
            if e.error["message"] != MESSAGE:
                failures.append("600 payments from one coin: refused with %r" % e.error["message"])
        built = self.nodes[5].sendmany("", {a: 1 for a in payees[:500]})
        vin = self.nodes[5].decoderawtransaction(self.nodes[5].gettransaction(built)["hex"])["vin"]
        weight = self.lane_weight(self.nodes[5], built)
        if len(vin) != 1 or weight > BOUND:
            failures.append("500 payments from one coin: %d inputs, lane weight %d" % (len(vin), weight))

        assert_equal(failures, [])


if __name__ == '__main__':
    WalletLaneBoundTest().main()
