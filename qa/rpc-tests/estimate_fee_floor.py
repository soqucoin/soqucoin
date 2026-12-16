#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# estimatefee and estimatesmartfee never answer below -blockmintxfee.
#
# A default template takes a transaction that pays less than -blockmintxfee
# (0.01 per kB) only in the space it keeps for priority. The relay fee is lower
# (0.001 per kB), so a client that pays the relay fee when the node has no
# estimate is relayed and may wait for that space.
#
# 1. A node with no estimate answers the floor, 0.01, for every target from 1
#    to 25, and estimatesmartfee answers it for the target asked. The relay
#    fee getnetworkinfo reports is below it.
# 2. Node 0 mines with -blockmintxfee=0.001 and its wallet pays 0.002 per kB.
#    Its spends confirm in the next block for twelve blocks. Node 2, which
#    mines with the same lower floor, then answers an estimate below 0.01.
#    Node 1, at the default floor, saw the same transactions and answers 0.01
#    for every target.
# 3. Node 1 restarted with -blockmintxfee=0.05 answers 0.05 for every target.
#

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes_bi,
    start_node,
    start_nodes,
    stop_node,
    sync_blocks,
    sync_mempools,
)

FLOOR = Decimal("0.01")
RELAY = Decimal("0.001")
LOW_FLOOR = ["-blockmintxfee=0.001"]
TARGETS = range(1, 26)


class EstimateFeeFloorTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        self.nodes = start_nodes(3, self.options.tmpdir,
                                 [LOW_FLOOR + ["-paytxfee=0.002"], [], LOW_FLOOR])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 1, 2)
        self.is_network_split = False
        self.sync_all()

    def check_floor(self, node, floor):
        for n in TARGETS:
            assert_equal(node.estimatefee(n), floor)
            smart = node.estimatesmartfee(n)
            assert_equal(smart["feerate"], floor)
            assert_equal(smart["blocks"], n)

    def run_test(self):
        # 1. No estimate.
        self.nodes[0].generate(100)
        self.sync_all()
        self.check_floor(self.nodes[1], FLOOR)
        assert_equal(self.nodes[1].getnetworkinfo()["relayfee"], RELAY)

        # 2. Spends at 0.002 per kB confirm in the next block.
        address = self.nodes[1].getnewaddress()
        for _ in range(12):
            for _ in range(4):
                self.nodes[0].sendtoaddress(address, 1)
            sync_mempools(self.nodes)
            assert_equal(len(self.nodes[1].getrawmempool()), 4)
            self.nodes[0].generate(1)
            sync_blocks(self.nodes)
            assert_equal(len(self.nodes[1].getrawmempool()), 0)

        low = self.nodes[2].estimatefee(6)
        print("Node 2's estimate for 6 blocks: %s" % low)
        assert low > 0 and low < FLOOR, low
        smart = self.nodes[2].estimatesmartfee(6)
        assert smart["feerate"] > 0 and smart["feerate"] < FLOOR, smart
        self.check_floor(self.nodes[1], FLOOR)

        # 3. A floor set higher.
        stop_node(self.nodes[1], 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, ["-blockmintxfee=0.05"])
        self.check_floor(self.nodes[1], Decimal("0.05"))


if __name__ == '__main__':
    EstimateFeeFloorTest().main()
