#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# The activation heights a node reports for its height-gated deployments
# (Consensus::BIP9Deployment::nActivationHeight): the "activation_heights"
# object of getblockchaininfo, one startup line per deployment, and the
# regtest argument -activationheight=<deployment>:<height>. A deployment is
# active for a block iff the block's height is at or above the stored number
# (Consensus::DeploymentActiveAtHeight); 2147483647 is the stored number of a
# deployment with no height (BIP9Deployment::NOT_SCHEDULED), which the JSON
# prints as it is. The three reported here are the deployments of witness
# version 6, and a node holds one height for the three.
#
# Covered: the number and the startup line for a height, for 2147483647, for
# regtest's default of 0 and for a given 0; the first block the rules are
# enforced in, with one witness v6 spend per deployment that only that
# deployment's rule refuses, each taken by the mempool and by a block at the
# height minus one and refused by both at the height, and the three connected
# in one block by a node that holds no height; the startup refusal of three
# heights that are not one number; and the argument's refusals: a name the
# node does not report, a malformed value, a height out of range, one
# deployment named twice, and any network other than regtest.
#

import hashlib
import os
import subprocess
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc,
                                 bytes_to_hex_str, initialize_datadir,
                                 soqucoind_processes, start_node, start_nodes,
                                 stop_node)
from test_framework.mininode import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.script import CScript, OP_1, OP_6

# The rows, in the order the node lists them.
DEPLOYMENTS = ['p2wsh_dilithium', 'dilithium_keyhash', 'v6_controlflow']
NOT_SCHEDULED = 2147483647
# The funding coinbase is in block 1 and regtest's coinbase maturity is 60, so
# its outputs are spendable from block 61; the two blocks that spend them are
# at HEIGHT - 1 and HEIGHT.
HEIGHT = 70

# One witness script per deployment, each the script of two outputs. Every
# spend below reveals a script and no other item. Before the height no script
# runs. From the height:
#   p2wsh_dilithium    the output commits to OP_1 and the spend reveals OP_2:
#                      the version gate compares the script with the program.
#   dilithium_keyhash  OP_1 OP_CHECKDILITHIUMKEYHASH (0xb6), revealed as
#                      committed: the opcode does nothing while its flag is
#                      clear, and leaves the 1; with the flag set it finds no
#                      operands.
#   v6_controlflow     OP_1 OP_DROP, revealed as committed: OP_DROP does
#                      nothing while its flag is clear, and leaves the 1; with
#                      the flag set the stack ends empty.
# activation_heights_tests (the_boundary_scripts_turn_on_their_own_flag) holds
# each verdict to its own flag.
COMMITTED_SCRIPT = b'\x51'
OTHER_SCRIPT = b'\x52'
KEYHASH_SCRIPT = b'\x51\xb6'
DROP_SCRIPT = b'\x51\x75'
# The outputs of the funding coinbase, in pairs: the first of a pair is spent
# at HEIGHT - 1 and the second at HEIGHT.
FUNDED_SCRIPTS = [COMMITTED_SCRIPT, COMMITTED_SCRIPT, KEYHASH_SCRIPT, KEYHASH_SCRIPT, DROP_SCRIPT, DROP_SCRIPT]
# A witness v1 output for the spends to pay.
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
MISMATCH = "mandatory-script-verify-flag-failed (Witness program hash mismatch)"
KEYHASH_REFUSAL = "mandatory-script-verify-flag-failed (Operation not valid with the current stack size)"
DROP_REFUSAL = "mandatory-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)"
# The deployment, the script revealed at each height, and the refusal at HEIGHT.
CASES = [('p2wsh_dilithium', OTHER_SCRIPT, MISMATCH),
         ('dilithium_keyhash', KEYHASH_SCRIPT, KEYHASH_REFUSAL),
         ('v6_controlflow', DROP_SCRIPT, DROP_REFUSAL)]
DIFFERENT_HEIGHTS = "The activation heights of p2wsh_dilithium (%d), dilithium_keyhash (%d) and v6_controlflow (%d) differ"


def v6_output(witness_script):
    return CScript([OP_6, hashlib.sha256(witness_script).digest()])


def heights(a, b, c):
    return dict(zip(DEPLOYMENTS, (a, b, c)))


def arguments(a, b, c):
    return ["-activationheight=%s:%d" % (name, height) for name, height in zip(DEPLOYMENTS, (a, b, c))]


def startup_lines(a, b, c):
    return ["Deployment %s: %s\n" % (name, "not scheduled" if height == NOT_SCHEDULED else "active from height %d" % height)
            for name, height in zip(DEPLOYMENTS, (a, b, c))]


def spend(funding, n, witness_script):
    """Spends output n of the funding transaction to a witness v1 output,
    revealing witness_script. The last witness item begins with 0x00, the
    shape CheckTransaction requires of every input."""
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin.append(CTxIn(COutPoint(funding.sha256, n), b'', 0xffffffff))
    tx.vout.append(CTxOut(funding.vout[n].nValue - COIN // 10, PLAIN_OUTPUT))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [witness_script, b'\x00']
    tx.wit.vtxinwit = [witness]
    tx.rehash()
    return tx


class ActivationHeightsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self, split=False):
        self.is_network_split = False
        # Node 0 holds the three at HEIGHT, as a release that schedules them
        # does. Node 1 holds no height (mainnet holds 131000). They are never
        # connected: each is given the other's blocks by submitblock. -par=1
        # checks scripts on the validation thread, where a block's refusal
        # keeps the script error (CheckInputs without a check queue).
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-par=1"] + arguments(HEIGHT, HEIGHT, HEIGHT),
                                  ["-par=1"] + arguments(NOT_SCHEDULED, NOT_SCHEDULED, NOT_SCHEDULED)])

    def debug_log(self, i):
        with open(os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "debug.log"), encoding="utf-8") as f:
            return f.read()

    def build_block(self, node, t, coinbase_outputs, txs=()):
        """The next block on node's tip, with the given coinbase outputs and
        transactions. Nothing is submitted."""
        tip = node.getblockheader(node.getbestblockhash())
        coinbase = create_coinbase(tip['height'] + 1)
        coinbase.vout = coinbase_outputs
        coinbase.rehash()
        block = create_block(int(tip['hash'], 16), coinbase, max(t, tip['mediantime'] + 1))
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.vtx.extend(txs)
        if txs:
            add_witness_commitment(block)
        block.solve()
        return block

    def started_then_stopped(self, i, args):
        """Starts a further node with args, reads what it reports, stops it,
        and returns the report and its log."""
        initialize_datadir(self.options.tmpdir, i)
        node = start_node(i, self.options.tmpdir, args)
        try:
            reported = node.getblockchaininfo()['activation_heights']
        finally:
            stop_node(node, i)
        return reported, self.debug_log(i)

    def refused(self, i, args, conf=()):
        """Starts a further node with args, and with the lines of conf added
        to its configuration file, which soqucoind must refuse during
        initialization, and returns what it printed. The refusal is printed
        on the daemon's stderr before its log opens, so stderr is captured to
        a file for the call (the test runner fails any test whose own stderr
        is not empty). No process of the node outlives the call: its entry
        leaves the process map, which the framework's teardown expects to be
        empty, and a process still alive is ended."""
        datadir = initialize_datadir(self.options.tmpdir, i)
        with open(os.path.join(datadir, "soqucoin.conf"), "a", encoding="utf8") as f:
            f.writelines(line + "\n" for line in conf)
        stderr_path = os.path.join(self.options.tmpdir, "node%d-stderr.txt" % i)
        started = False
        saved_stderr = os.dup(2)
        try:
            with open(stderr_path, "w") as captured:
                os.dup2(captured.fileno(), 2)
                try:
                    start_node(i, self.options.tmpdir, args)
                    started = True
                except Exception as e:
                    assert "exited with status 1 during initialization" in str(e), str(e)
        finally:
            os.dup2(saved_stderr, 2)
            os.close(saved_stderr)
            proc = soqucoind_processes.pop(i, None)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        assert not started, "a node started with %s" % args
        with open(stderr_path, encoding="utf-8") as f:
            return f.read()

    def run_test(self):
        scheduled, unscheduled = self.nodes
        t = int(time.time())
        for node in self.nodes:
            node.setmocktime(t)

        # 0. Each node reports the heights it holds: by RPC, one number per
        #    deployment in the node's order, and at startup, one line per
        #    deployment. A deployment with no height prints 2147483647 in the
        #    JSON and "not scheduled" in the log.
        reported = scheduled.getblockchaininfo()['activation_heights']
        assert_equal(reported, heights(HEIGHT, HEIGHT, HEIGHT))
        assert_equal(list(reported.keys()), DEPLOYMENTS)
        for line in startup_lines(HEIGHT, HEIGHT, HEIGHT):
            assert_equal(self.debug_log(0).count(line), 1)
        reported = unscheduled.getblockchaininfo()['activation_heights']
        assert_equal(reported, heights(NOT_SCHEDULED, NOT_SCHEDULED, NOT_SCHEDULED))
        assert all(type(height) is int for height in reported.values())
        for line in startup_lines(NOT_SCHEDULED, NOT_SCHEDULED, NOT_SCHEDULED):
            assert_equal(self.debug_log(1).count(line), 1)
        described = scheduled.help('getblockchaininfo')
        assert '"activation_heights"' in described
        assert "2147483647 = not scheduled" in described

        # 1. Block 1 pays six witness v6 outputs from its coinbase, two for
        #    each deployment's script (FUNDED_SCRIPTS). Both nodes connect it
        #    and the blocks that follow, up to HEIGHT - 2.
        funding_block = self.build_block(scheduled, t, [CTxOut(4 * COIN // 10, v6_output(script)) for script in FUNDED_SCRIPTS])
        funding = funding_block.vtx[0]
        for node in self.nodes:
            assert_equal(node.submitblock(bytes_to_hex_str(funding_block.serialize())), None)
        for block_hash in scheduled.generate(HEIGHT - 3):
            assert_equal(unscheduled.submitblock(scheduled.getblock(block_hash, False)), None)
        for node in self.nodes:
            assert_equal(node.getblockcount(), HEIGHT - 2)
            assert_equal(node.getbestblockhash(), scheduled.getbestblockhash())

        # 2. Below the height a witness v6 output is spendable by anyone and
        #    no script runs. One spend for each deployment, of the first
        #    output of its pair, enters the mempool at tip HEIGHT - 2, where
        #    the next block is HEIGHT - 1, and a block at HEIGHT - 1 that
        #    carries the three connects.
        early = [spend(funding, 2 * i, revealed) for i, (_, revealed, _) in enumerate(CASES)]
        for tx in early:
            assert_equal(scheduled.sendrawtransaction(bytes_to_hex_str(tx.serialize_with_witness())), tx.hash)
        assert_equal(sorted(scheduled.getrawmempool()), sorted(tx.hash for tx in early))
        below = self.build_block(scheduled, t, [CTxOut(COIN // 2, PLAIN_OUTPUT)], early)
        for node in self.nodes:
            assert_equal(node.submitblock(bytes_to_hex_str(below.serialize(True))), None)
            assert_equal(node.getblockcount(), HEIGHT - 1)
            assert_equal(node.getbestblockhash(), below.hash)
        for tx in early:
            assert tx.hash in scheduled.getblock(below.hash)['tx']
        assert_equal(scheduled.getrawmempool(), [])

        # 3. At the height the same spend of the second output of each pair
        #    is refused, each for its own deployment's reason: by the mempool
        #    at tip HEIGHT - 1, where the next block is HEIGHT, and in a block
        #    at HEIGHT that carries it alone, which the node does not connect.
        #    The three reasons differ, so the three rules begin in one block.
        late = [spend(funding, 2 * i + 1, revealed) for i, (_, revealed, _) in enumerate(CASES)]
        assert_equal(len(set(refusal for _, _, refusal in CASES)), len(CASES))
        for tx, (name, _, refusal) in zip(late, CASES):
            assert_raises_jsonrpc(-26, refusal, scheduled.sendrawtransaction, bytes_to_hex_str(tx.serialize_with_witness()))
            alone = self.build_block(scheduled, t, [CTxOut(COIN // 2, PLAIN_OUTPUT)], [tx])
            assert_equal(scheduled.submitblock(bytes_to_hex_str(alone.serialize(True))), refusal)
            assert_equal(scheduled.getblockcount(), HEIGHT - 1)
            assert_equal(scheduled.getbestblockhash(), below.hash)
        assert_equal(scheduled.getrawmempool(), [])

        # 4. The node that holds no height connects one block at HEIGHT with
        #    the three spends: nothing but the height separates the two
        #    nodes. The node that holds the height refuses that block.
        at_height = self.build_block(scheduled, t, [CTxOut(COIN // 2, PLAIN_OUTPUT)], late)
        assert_equal(scheduled.submitblock(bytes_to_hex_str(at_height.serialize(True))), MISMATCH)
        assert_equal(scheduled.getblockcount(), HEIGHT - 1)
        assert_equal(unscheduled.submitblock(bytes_to_hex_str(at_height.serialize(True))), None)
        assert_equal(unscheduled.getblockcount(), HEIGHT)
        assert_equal(unscheduled.getbestblockhash(), at_height.hash)

        # 5. At the height the committed script still spends the output: the
        #    block at HEIGHT that reveals COMMITTED_SCRIPT connects.
        rightful = spend(funding, 1, COMMITTED_SCRIPT)
        enforced = self.build_block(scheduled, t, [CTxOut(COIN // 2, PLAIN_OUTPUT)], [rightful])
        assert_equal(scheduled.submitblock(bytes_to_hex_str(enforced.serialize(True))), None)
        assert_equal(scheduled.getblockcount(), HEIGHT)
        assert_equal(scheduled.getbestblockhash(), enforced.hash)
        assert rightful.hash in scheduled.getblock(enforced.hash)['tx']

        # 6. A node with no argument reports regtest's own heights, 0 for the
        #    three. 0 is the lowest height the argument takes: a node given 0
        #    for the three starts and reports 0, and so does a node given 0
        #    for one of them, which is the number the other two hold.
        for i, args in ((2, []), (5, arguments(0, 0, 0)), (6, ["-activationheight=dilithium_keyhash:0"])):
            reported, log = self.started_then_stopped(i, args)
            assert_equal(reported, heights(0, 0, 0))
            for line in startup_lines(0, 0, 0):
                assert_equal(log.count(line), 1)

        # 6a. A node holds one height for the three deployments of witness
        #    version 6. Each value of the argument sets one deployment, and a
        #    node whose three heights are not one number once its values are
        #    read does not start: three different heights, one that differs
        #    from the other two in each position, and no height beside two.
        for a, b, c in ((11, NOT_SCHEDULED, 13), (HEIGHT + 1, HEIGHT, HEIGHT), (HEIGHT, HEIGHT - 1, HEIGHT),
                        (HEIGHT, HEIGHT, HEIGHT + 1), (NOT_SCHEDULED, 0, 0), (HEIGHT, HEIGHT, NOT_SCHEDULED)):
            printed = self.refused(3, arguments(a, b, c))
            assert DIFFERENT_HEIGHTS % (a, b, c) in printed, printed
        #    One deployment named alone leaves the other two at regtest's 0.
        for i, name in enumerate(DEPLOYMENTS):
            expected = [0, 0, 0]
            expected[i] = HEIGHT
            printed = self.refused(3, ["-activationheight=%s:%d" % (name, HEIGHT)])
            assert DIFFERENT_HEIGHTS % tuple(expected) in printed, printed
        #    The command line and the configuration file are read together.
        printed = self.refused(3, arguments(HEIGHT, HEIGHT, HEIGHT)[:2], conf=["activationheight=v6_controlflow:%d" % (HEIGHT + 1)])
        assert DIFFERENT_HEIGHTS % (HEIGHT, HEIGHT, HEIGHT + 1) in printed, printed

        # 7. The argument's refusals on regtest. A name must be one the node
        #    reports: "usdsoq" and "segwit" are deployments, and are refused
        #    with the name that is none.
        for value in ("nosuchdeployment:5", "usdsoq:5", "segwit:5", ":5"):
            assert "Invalid -activationheight (%s): the deployment is not one listed under activation_heights" % value in self.refused(4, ["-activationheight=" + value])
        #    A value is <deployment>:<height> with a decimal height from 0 to
        #    2147483647. -1 is the stored number of a deployment that has no
        #    height gate at all, and is refused with every negative height.
        for value in ("p2wsh_dilithium", "p2wsh_dilithium:", "p2wsh_dilithium:5:6", "p2wsh_dilithium: 5",
                      "p2wsh_dilithium:5 ", "p2wsh_dilithium:0x5", "p2wsh_dilithium:five", "p2wsh_dilithium=5",
                      "p2wsh_dilithium:-1", "p2wsh_dilithium:-2147483648", "p2wsh_dilithium:2147483648", ""):
            assert "Invalid -activationheight (%s): expected <deployment>:<height>" % value in self.refused(4, ["-activationheight=" + value])
        assert "Invalid -activationheight (0): expected <deployment>:<height>" in self.refused(4, ["-noactivationheight"])
        #    One deployment is named once, on the command line and in the
        #    configuration file together. The file's values are read after
        #    the command line's, so the refusal names the file's.
        assert ("Invalid -activationheight (p2wsh_dilithium:6): the deployment is named more than once"
                in self.refused(4, ["-activationheight=p2wsh_dilithium:5", "-activationheight=p2wsh_dilithium:6"]))
        assert ("Invalid -activationheight (p2wsh_dilithium:5): the deployment is named more than once"
                in self.refused(4, ["-activationheight=p2wsh_dilithium:6"], conf=["activationheight=p2wsh_dilithium:5"]))

        # 8. The argument is refused on every other network, before any value
        #    is read. Each of these processes also carries
        #    -chainidrequiredheight, a regtest-only argument that is refused
        #    later in the same function, and -connect=0: a binary without this
        #    refusal stops at that one, so no process here gets as far as a
        #    data directory lock, a port or a connection.
        for network in ([], ["-testnet=1"], ["-stagenet=1"]):
            printed = self.refused(4, ["-regtest=0"] + network +
                                   ["-activationheight=p2wsh_dilithium:%d" % HEIGHT, "-chainidrequiredheight=1", "-connect=0"])
            assert "-activationheight may only be set on regtest." in printed, printed


if __name__ == '__main__':
    ActivationHeightsTest().main()
