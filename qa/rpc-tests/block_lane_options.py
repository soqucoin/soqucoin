#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The options of the standard lane at start-up.
#
# The node refuses to start, with an error that names the option, on a
# -blocklaneweight that is empty, negative or not a whole decimal number, on
# an empty -blockbulktxfee or one that parses to zero ("." and
# -noblockbulktxfee included), on a -blockbulktxfee below the floor
# (-blockmintxfee, or its default when unset), and on a -blockbulktxfee or
# -blockmintxfee above 10,000 per kB. It starts on a lane of 0, a lane as
# wide as the block or wider, a bulk rate at or above the floor, an empty
# -blockmintxfee, a lowered floor with the bulk rate unset, and either rate at
# 10,000 per kB.
#

import os
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

# Each refused start: its arguments and the option its error names.
REFUSED = [
    (["-blocklaneweight="], "-blocklaneweight"),
    (["-blocklaneweight=-1"], "-blocklaneweight"),
    (["-blocklaneweight=abc"], "-blocklaneweight"),
    (["-blocklaneweight=200k"], "-blocklaneweight"),
    (["-blocklaneweight=0x30d40"], "-blocklaneweight"),
    (["-blockbulktxfee="], "-blockbulktxfee"),
    (["-blockbulktxfee=."], "-blockbulktxfee"),
    (["-noblockbulktxfee"], "-blockbulktxfee"),
    (["-blockmintxfee=0", "-noblockbulktxfee"], "-blockbulktxfee"),
    (["-blockbulktxfee=0"], "-blockbulktxfee"),
    (["-blockbulktxfee=0.009"], "-blockbulktxfee"),
    (["-blockmintxfee=0.02", "-blockbulktxfee=0.01"], "-blockbulktxfee"),
    (["-blockbulktxfee=10000.00000001"], "-blockbulktxfee"),
    (["-blockmintxfee=10000.00000001"], "-blockmintxfee"),
]

ACCEPTED = [
    ["-blocklaneweight=0"],
    ["-blocklaneweight=3000000"],
    ["-blocklaneweight=99999999999999999999"],
    ["-blockbulktxfee=0.01"],
    ["-blockmintxfee="],
    ["-blockmintxfee=0.001", "-blockbulktxfee=0.005"],
    ["-blockmintxfee=0.05", "-blockbulktxfee=0.05"],
    ["-blockmintxfee=0.00001"],
    ["-blockbulktxfee=10000"],
    ["-blockmintxfee=10000"],
]

class BlockLaneOptionsTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        self.nodes = []
        self.is_network_split = False

    def start_refused(self, args, name):
        """Starts node 0 with args. Returns None when it exits with an error
        that names the option, and what happened otherwise."""
        datadir = os.path.join(self.options.tmpdir, "node0")
        proc = subprocess.Popen([os.getenv("SOQUCOIND", "soqucoind"), "-datadir=" + datadir] + args,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_for_soqucoind_start(proc, rpc_url(0), 0)
        except Exception:
            pass
        if proc.poll() is None:
            proc.terminate()
            proc.communicate(timeout=SOQUCOIND_PROC_WAIT_TIMEOUT)
            return "%s: the node started" % " ".join(args)
        err = proc.communicate()[1].decode("utf8")
        if proc.returncode != 0 and name in err:
            return None
        return "%s: exit %d: %s" % (" ".join(args), proc.returncode, err.strip())

    def start_accepted(self, args):
        """Starts node 0 with args, reads the block count and stops it.
        Returns None when that works, and the error otherwise."""
        try:
            node = start_node(0, self.options.tmpdir, args)
        except Exception as e:
            soqucoind_processes.pop(0, None)
            return "%s: %s" % (" ".join(args), e)
        assert_equal(node.getblockcount(), 0)
        stop_node(node, 0)
        return None

    def run_test(self):
        failures = []
        for args, name in REFUSED:
            failure = self.start_refused(args, name)
            if failure is not None:
                failures.append(failure)
        for args in ACCEPTED:
            failure = self.start_accepted(args)
            if failure is not None:
                failures.append(failure)
        assert_equal(failures, [])

if __name__ == '__main__':
    BlockLaneOptionsTest().main()
