#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The release mark (CPureBlockHeader::VERSION_RELEASE_MARK, bit 15 of the
# block version, bead zq1xc): the block template sets it so the blocks built
# by nodes of this release and later can be counted on the chain; no check
# reads it. The unit test (block_version_mark_tests) drives the header
# predicates and the miner in process; this covers what it cannot: a node on
# an earlier release accepting marked blocks over the network (node 0 runs the
# binary named by SOQUCOIND_PREVIOUS when the variable is set, otherwise the
# binary under test with the version pinned to the earlier shape), the mark
# through getblocktemplate and through the merge-mining path, the earlier
# node's own unmarked blocks accepted by the marked node, the regtest
# -blockversion override, and the count of marked blocks over the window,
# which is how the share of blocks from upgraded nodes is read.
#
# The 2.7.0 mark (bit 9, bead jujkk) sits beside it, so 2.7.0 blocks are
# counted apart from 2.6.x blocks. Bit 9 is the bit of the CSFS deployment;
# node 0 runs with that deployment started (-bip9params), the worst case, and
# after a full window of 2.7.0 blocks the deployment is still only started
# and node 0 shows no warning: a block carrying chain id 0x5351 never counts
# as a version-bits signal. SOQUCOIND_PREVIOUS names a 2.6.x binary.
#

import os
import subprocess
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, connect_nodes_bi, log_filename,
                                 start_node, start_nodes, stop_node, sync_blocks)
from test_framework import scrypt_auxpow as auxpow

CHAIN_ID = 0x5351
MARK = 1 << 15                         # the 2.6.0 mark
MARK_270 = 1 << 9                      # the 2.7.0 mark
AUXPOW_FLAG = 1 << 8
DIRECT = (CHAIN_ID << 16) | 4          # 0x53510004: base version 4, chain id 0x5351
MERGED = DIRECT | AUXPOW_FLAG          # 0x53510104: the same, merge-mined
EARLIER = DIRECT | MARK                # 0x53518004, what a 2.6.x template stamps
DIRECT_MARKED = EARLIER | MARK_270     # 0x53518204
MERGED_MARKED = MERGED | MARK | MARK_270  # 0x53518304
# The regtest version-bits window (chainparams.cpp, nMinerConfirmationWindow).
WINDOW = 720
# The CSFS deployment, on bit 9, started on node 0 from the first period.
CSFS_STARTED = "-bip9params=csfs:0:999999999999"
# A parent chain id for the merge-mining helper, distinct from ours.
PARENT_CHAIN_ID = "98"
# A regtest witness v1 address for the coinbase outputs; nothing spends them,
# so neither node needs a wallet.
MINER_ADDRESS = "sq1pn9ejf5l4ge2j9hu5tlwrhvazsq9x5w64tw2dlx83vjs2lnhtgmrqxs2w7h"


def version_line(binary):
    out = subprocess.check_output([binary, "--version"]).decode("utf-8", "replace")
    return out.splitlines()[0]


class BlockVersionMarkTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        self.previous = os.getenv("SOQUCOIND_PREVIOUS")
        # Node 0 stands for the earlier release. On the earlier binary its
        # template stamps the unmarked shape by itself; on the binary under
        # test the regtest override pins the same shape.
        node0_args = ["-debug", CSFS_STARTED]
        if not self.previous:
            node0_args.append("-blockversion=%d" % EARLIER)
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [node0_args, ["-debug"]],
                                 binary=[self.previous, None])
        connect_nodes_bi(self.nodes, 0, 1)

    def restart_marked_node(self, extra_args):
        stop_node(self.nodes[1], 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, ["-debug"] + extra_args)
        connect_nodes_bi(self.nodes, 0, 1)
        return self.nodes[1]

    def debug_log(self, i):
        with open(log_filename(self.options.tmpdir, i, "debug.log"), encoding="utf-8") as f:
            return f.read()

    def run_test(self):
        earlier, marked = self.nodes
        under_test = os.getenv("SOQUCOIND", "soqucoind")
        if self.previous:
            # Two binaries, and they are not the same build.
            previous_line = version_line(self.previous)
            under_test_line = version_line(under_test)
            print("node 0: %s (%s)" % (previous_line, self.previous))
            print("node 1: %s (%s)" % (under_test_line, under_test))
            assert previous_line != under_test_line, "SOQUCOIND_PREVIOUS names the binary under test"
        else:
            print("one binary: node 0 pins the 2.6.x shape with -blockversion")
        address = MINER_ADDRESS

        # 1. The marked node's direct blocks carry the mark, and the earlier
        #    node accepts them.
        marked.generatetoaddress(5, address)
        sync_blocks(self.nodes)
        assert_equal(earlier.getblockcount(), 5)
        assert_equal(earlier.getbestblockhash(), marked.getbestblockhash())
        for height in range(1, 6):
            block = earlier.getblock(earlier.getblockhash(height))
            assert_equal(block['version'], DIRECT_MARKED)
            assert_equal(block['versionHex'], "53518204")

        # 2. The template carries the mark.
        assert_equal(marked.getblocktemplate()['version'], DIRECT_MARKED)

        # 3. The earlier node's own blocks carry the 2.6.0 mark alone, and the
        #    marked node accepts them. This also carries the chain past the regtest AuxPoW
        #    start for step 4.
        earlier.generatetoaddress(20, address)
        sync_blocks(self.nodes)
        assert_equal(marked.getblockcount(), 25)
        for height in range(6, 26):
            assert_equal(marked.getblock(marked.getblockhash(height))['version'], EARLIER)

        # 4. The merge-mining path: the marked node's child block carries the
        #    merge-mining flag and the mark, and the earlier node accepts it.
        aux = marked.createauxblock(address)
        target = auxpow.reverseHex(aux['target'])
        proof = auxpow.computeAuxpowWithChainId(aux['hash'], target, PARENT_CHAIN_ID, True)
        assert_equal(marked.submitauxblock(aux['hash'], proof), True)
        assert_equal(marked.getbestblockhash(), aux['hash'])
        assert_equal(marked.getblock(aux['hash'])['version'], MERGED_MARKED)
        sync_blocks(self.nodes)
        assert_equal(earlier.getbestblockhash(), aux['hash'])
        assert_equal(earlier.getblock(aux['hash'])['versionHex'], "53518304")

        # 5. The regtest override replaces the whole version, mark included.
        marked = self.restart_marked_node(["-blockversion=4"])
        marked.generatetoaddress(1, address)
        sync_blocks(self.nodes)
        assert_equal(marked.getblock(marked.getbestblockhash())['version'], 4)
        assert_equal(earlier.getbestblockhash(), marked.getbestblockhash())
        marked = self.restart_marked_node([])
        marked.generatetoaddress(1, address)
        sync_blocks(self.nodes)
        assert_equal(marked.getblock(marked.getbestblockhash())['version'], DIRECT_MARKED)
        assert_equal(earlier.getbestblockhash(), marked.getbestblockhash())

        # 6. The count: the 2.7.0 mark is on exactly the blocks the marked
        #    node built without the override; the 2.6.0 mark is on those and
        #    on the earlier node's.
        tip = earlier.getblockcount()
        assert_equal(tip, 28)
        versions = {h: earlier.getblock(earlier.getblockhash(h))['version'] for h in range(1, tip + 1)}
        marked_heights = [h for h in versions if versions[h] & MARK_270]
        assert_equal(marked_heights, [1, 2, 3, 4, 5, 26, 28])
        assert_equal([h for h in versions if versions[h] & MARK], [h for h in versions if h != 27])
        print("2.7.0 blocks: %d of %d" % (len(marked_heights), tip))

        # 7. A full window of 2.7.0 blocks on bit 9, with node 0's deployment
        #    on bit 9 started: none counts as a signal, the deployment stays
        #    started, and node 0 raises no warning (unknown versionbit or
        #    unexpected block version). Within two windows a counted bit
        #    reaches LOCKED_IN at most, where the unknown-bit warning is a
        #    line of the log and not yet an RPC warning, so the log is read.
        assert_equal(earlier.getblockchaininfo()['bip9_softforks']['csfs']['status'], "defined")
        # A pre-release build carries its own notice; compare against it.
        warnings_before = earlier.getnetworkinfo()['warnings']
        while marked.getblockcount() < 2 * WINDOW:
            marked.generatetoaddress(min(200, 2 * WINDOW - marked.getblockcount()), address)
        sync_blocks(self.nodes)
        assert_equal(earlier.getblockcount(), 2 * WINDOW)
        for h in (WINDOW, 2 * WINDOW - 1):
            assert_equal(earlier.getblock(earlier.getblockhash(h))['version'], DIRECT_MARKED)
        info = earlier.getblockchaininfo()
        assert_equal(info['initialblockdownload'], False)
        log = self.debug_log(0)
        assert "unknown new rules" not in log, \
            [line for line in log.splitlines() if "unknown new rules" in line][:3]
        csfs = info['bip9_softforks']['csfs']
        assert_equal(csfs['status'], "started")
        assert_equal(csfs['bit'], 9)
        assert_equal(csfs['since'], WINDOW)
        for text in (earlier.getnetworkinfo()['warnings'], earlier.getmininginfo()['errors']):
            assert_equal(text, warnings_before)
            assert "versionbit" not in text and "nknown block versions" not in text, text
        print("after %d blocks: csfs %s since %d, no warning on node 0" % (2 * WINDOW, csfs['status'], csfs['since']))


if __name__ == '__main__':
    BlockVersionMarkTest().main()
