#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""submitblock and getblocktemplate run at the same time without deadlocking.

getblocktemplate takes cs_main and then cs_blocktemplate. submitblock used to
take cs_blocktemplate and then, inside ProcessNewBlock, cs_main. When one call
of each held its first lock, each waited for the other's lock forever: every
later RPC call was refused with "Work queue depth exceeded" and the node
stopped connecting blocks. A pool hits this when it submits a block it found
while its stratum servers keep polling getblocktemplate.

Node 1 mines the blocks. Node 0 is not connected to it and receives each block
only through submitblock, while several threads call getblocktemplate on node 0
in a loop. Each submitblock must return, accepted, within RPC_TIMEOUT seconds.
"""

import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    get_rpc_proxy,
    rpc_url,
    soqucoind_processes,
    start_nodes,
    stop_node,
)

NUM_BLOCKS = 300
GBT_THREADS = 6
RPC_TIMEOUT = 30


class SubmitblockGbtConcurrencyTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        # More HTTP worker threads than template threads, so a submitblock call
        # always finds a free worker. Not connected: node 0 sees each block only
        # through submitblock.
        args = ["-rpcthreads=%d" % (GBT_THREADS + 4), "-rpcworkqueue=64"]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [args, args])
        self.is_network_split = True

    def poll_templates(self, stop, errors, calls):
        rpc = get_rpc_proxy(rpc_url(0), 0, timeout=RPC_TIMEOUT)
        while not stop.is_set():
            try:
                rpc.getblocktemplate({"rules": ["segwit"]})
                calls[0] += 1
            except Exception as e:
                errors.append(repr(e))
                return

    def run_test(self):
        miner, node = self.nodes[1], self.nodes[0]

        print("Mining %d blocks on node 1" % NUM_BLOCKS)
        hashes = miner.generate(NUM_BLOCKS)
        blocks = [miner.getblock(h, False) for h in hashes]

        stop = threading.Event()
        errors = []
        calls = [0]
        threads = [threading.Thread(target=self.poll_templates,
                                    args=(stop, errors, calls))
                   for _ in range(GBT_THREADS)]
        for t in threads:
            t.start()

        submitter = get_rpc_proxy(rpc_url(0), 0, timeout=RPC_TIMEOUT)
        stalled_at = None
        start = time.time()
        try:
            for height, block in enumerate(blocks, start=1):
                try:
                    result = submitter.submitblock(block)
                except Exception as e:
                    # submitblock reports a rejected block in its result, so
                    # an exception means the node did not answer in time (the
                    # proxy turns a socket timeout into JSONRPCException) or
                    # refused the call because its work queue was full.
                    stalled_at = (height, repr(e))
                    break
                assert result is None, "block %d: submitblock returned %r" % (height, result)
        finally:
            stop.set()
            if stalled_at is not None:
                # A deadlocked node never answers stop, so end it here and
                # leave the framework no node to stop, instead of hanging in
                # shutdown.
                proc = soqucoind_processes.pop(0)
                proc.kill()
                proc.wait()
            for t in threads:
                t.join(RPC_TIMEOUT + 5)
            if stalled_at is not None:
                stop_node(miner, 1)
                self.nodes = []

        assert stalled_at is None, (
            "submitblock for block %d did not return within %ds (%s): the node "
            "deadlocked" % (stalled_at[0], RPC_TIMEOUT, stalled_at[1]))
        assert_equal(errors, [])
        print("Submitted %d blocks in %.1fs against %d getblocktemplate calls"
              % (NUM_BLOCKS, time.time() - start, calls[0]))
        assert_equal(node.getblockcount(), NUM_BLOCKS)
        assert_equal(node.getbestblockhash(), hashes[-1])


if __name__ == '__main__':
    SubmitblockGbtConcurrencyTest().main()
