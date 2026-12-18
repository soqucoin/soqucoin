#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# getprivacystatus and getdecoyoutputs while the SoquObscura deployment is not
# active, as on every network. Both read the active chain block by block when
# they answer; while the deployment is not active each refuses with
# RPC_MISC_ERROR before it reads a block.
#
# A block read is counted from the log. The node opens a block file with
# "rb+" even to read it, so with the file's write permission removed every
# block read fails to open the file and logs "Unable to open file". The test
# counts those lines across each call, and a getblock call in the same state
# shows that one read is seen.
#
# Covered: on a chain of BLOCKS blocks each RPC refuses with code -1 and a
# message that names the deployment, and logs no block read; getdecoyoutputs
# still checks its arguments first; getblock logs a read in the same state.
#

import os
import stat
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_jsonrpc, start_nodes

BLOCKS = 30
RPC_MISC_ERROR = -1
RPC_INVALID_PARAMETER = -8
REFUSAL = 'LATTICEBP deployment is not active'
READ_FAILED = 'Unable to open file'


class PrivacyRPCDeploymentGateTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        self.is_network_split = False

    def regtest_dir(self):
        return os.path.join(self.options.tmpdir, 'node0', 'regtest')

    def failed_reads(self):
        with open(os.path.join(self.regtest_dir(), 'debug.log'), encoding='utf-8', errors='replace') as f:
            return sum(1 for line in f if READ_FAILED in line and 'blk' in line)

    def reads_during(self, call):
        before = self.failed_reads()
        call()
        return self.failed_reads() - before

    def run_test(self):
        node = self.nodes[0]
        node.generate(BLOCKS)
        assert_equal(node.getblockcount(), BLOCKS)

        block_file = os.path.join(self.regtest_dir(), 'blocks', 'blk00000.dat')
        mode = os.stat(block_file).st_mode
        os.chmod(block_file, stat.S_IRUSR)
        try:
            # The observation sees a read: getblock reads one block and fails.
            reads = self.reads_during(lambda: assert_raises_jsonrpc(
                None, None, node.getblock, node.getbestblockhash()))
            assert reads >= 1, 'getblock logged no failed read'

            reads = self.reads_during(lambda: assert_raises_jsonrpc(
                RPC_MISC_ERROR, REFUSAL, node.getprivacystatus))
            assert_equal(reads, 0)

            reads = self.reads_during(lambda: assert_raises_jsonrpc(
                RPC_MISC_ERROR, REFUSAL, node.getdecoyoutputs, 10))
            assert_equal(reads, 0)

            reads = self.reads_during(lambda: assert_raises_jsonrpc(
                RPC_MISC_ERROR, REFUSAL, node.getdecoyoutputs, 11, 1))
            assert_equal(reads, 0)

            # The argument checks come before the refusal.
            assert_raises_jsonrpc(RPC_INVALID_PARAMETER, 'count must be between 1 and 50', node.getdecoyoutputs, 0)
            assert_raises_jsonrpc(RPC_INVALID_PARAMETER, 'asset_type must be 0', node.getdecoyoutputs, 1, 2)
        finally:
            os.chmod(block_file, mode)


if __name__ == '__main__':
    PrivacyRPCDeploymentGateTest().main()
