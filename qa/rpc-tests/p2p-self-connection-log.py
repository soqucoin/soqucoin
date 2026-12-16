#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The line a node writes when it connects to itself is in the net category.

A node that reads its own nonce in an inbound version message drops the
connection. The test tells one node to connect to its own port, twice: once
with default logging and once with -debug=net. The line must be absent from
debug.log in the first run and present in the second.

Both runs check that the connection took place. The bytes the node received
grow, since it read the version message it sent to itself. The connection
count returns to zero, since the inbound end was dropped and the outbound end
closed with it. The node writes the line before it drops the connection, so
the log is complete when the count is zero.
"""

from test_framework.mininode import wait_until
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    log_filename,
    p2p_port,
    start_node,
    stop_node,
)

LINE = "connected to self at"


class SelfConnectionLogTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir)]
        self.is_network_split = False

    def lines_in_log(self):
        with open(log_filename(self.options.tmpdir, 0, "debug.log"), encoding="utf-8") as f:
            return f.read().count(LINE)

    def connect_to_self(self):
        node = self.nodes[0]
        assert_equal(node.getconnectioncount(), 0)
        received = node.getnettotals()["totalbytesrecv"]
        node.addnode("127.0.0.1:%d" % p2p_port(0), "onetry")
        assert wait_until(lambda: node.getnettotals()["totalbytesrecv"] > received, timeout=30)
        assert wait_until(lambda: node.getconnectioncount() == 0, timeout=30)

    def run_test(self):
        # Default logging: the connection is dropped and no line is written.
        self.connect_to_self()
        assert_equal(self.lines_in_log(), 0)

        # With the net category the same connection writes the line once.
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-debug=net"])
        self.connect_to_self()
        assert_equal(self.lines_in_log(), 1)


if __name__ == '__main__':
    SelfConnectionLogTest().main()
