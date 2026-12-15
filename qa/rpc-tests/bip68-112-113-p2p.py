#!/usr/bin/env python3
# Copyright (c) 2015-2016 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import ComparisonTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness, NetworkThread, COIN
from test_framework.blocktools import create_coinbase, create_block, add_witness_commitment
from test_framework.comptool import TestInstance, TestManager, RejectResult
from test_framework.script import CScript, OP_1, OP_11, OP_12, OP_CHECKSEQUENCEVERIFY, OP_DROP, sha256
import copy
import time

'''
BIP68, BIP112 and BIP113 on this chain, enforced from genesis.

Every network has DEPLOYMENT_CSV ALWAYS_ACTIVE, regtest included
(src/chainparams.cpp:1041-1043), so the rules are tested from the first
spendable height with no activation phase:
- BIP68: a version 2 or higher transaction's input sequence numbers are
  relative locks, enforced in ConnectBlock (LOCKTIME_VERIFY_SEQUENCE,
  src/validation.cpp:3811-3814; CalculateSequenceLocks, :327-376).
- BIP113: a block's transactions are final against the median time past of
  the previous block (LOCKTIME_MEDIAN_TIME_PAST, src/validation.cpp:7762-7764).
- BIP112: OP_CHECKSEQUENCEVERIFY runs in witness version 6 and 11 scripts
  (EvalScript, src/script/interpreter.cpp:1133-1144; CheckSequence,
  :2825-2863). Version 11 needs no signature: the program is the SHA-256 of
  the sub-version byte 0xc0 and the script, the witness that item and the
  one-byte trailer 0x00.

Constants from the inherited test, checked against this tree:
SEQUENCE_LOCKTIME_DISABLE_FLAG 1<<31, SEQUENCE_LOCKTIME_TYPE_FLAG 1<<22,
SEQUENCE_LOCKTIME_MASK 0xffff, SEQUENCE_LOCKTIME_GRANULARITY 9, so a time
lock of 10 is 5,120 seconds (src/primitives/transaction.h:86,91,95,104);
bits 25 and 18 lie outside the mask and the type flag, so they carry no
meaning. Coinbase maturity on regtest is 60 (src/chainparams.cpp:1169).

The bead's probe comes first: a version 2 transaction whose input carries
an unmet relative lock of 10 blocks, mined by submitblock in the block after
its input, is refused bad-txns-nonfinal. Then the inherited matrix: 16
sequence numbers (the lock 10 with each mix of bits 31, 25, 22 and 18) in
version 1 and version 2 transactions, for BIP68 and for BIP112 with the
sequence or the OP_CHECKSEQUENCEVERIFY argument varied, and BIP113 at the
median time past. Blocks are 600 seconds apart, so the median time past of a
block is the time of the block five below it.
'''

base_relative_locktime = 10
seq_disable_flag = 1<<31
seq_random_high_bit = 1<<25
seq_type_flag = 1<<22
seq_random_low_bit = 1<<18

# b31,b25,b22,b18 represent the 31st, 25th, 22nd and 18th bits respectively in the nSequence field
# relative_locktimes[b31][b25][b22][b18] is a base_relative_locktime with the indicated bits set if their indices are 1
relative_locktimes = []
for b31 in range(2):
    b25times = []
    for b25 in range(2):
        b22times = []
        for b22 in range(2):
            b18times = []
            for b18 in range(2):
                rlt = base_relative_locktime
                if (b31):
                    rlt = rlt | seq_disable_flag
                if (b25):
                    rlt = rlt | seq_random_high_bit
                if (b22):
                    rlt = rlt | seq_type_flag
                if (b18):
                    rlt = rlt | seq_random_low_bit
                b18times.append(rlt)
            b22times.append(b18times)
        b25times.append(b22times)
    relative_locktimes.append(b25times)

def all_rlt_txs(txarray):
    txs = []
    for b31 in range(2):
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    txs.append(txarray[b31][b25][b22][b18])
    return txs

# A witness program of a version no rule assigns (12 to 16) is anyone-can-spend
# by consensus (VerifyScript).
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])
ANYONE_CAN_SPEND_WITNESS = [b'\x00']

def v11_committed(script):
    return b'\xc0' + bytes(script)

def v11_output(script):
    return CScript([OP_11, sha256(v11_committed(script))])

def csv_script(arg):
    return CScript([arg, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_1])

NONFINAL = RejectResult(16, b'bad-txns-nonfinal')
CSV_FAILED = RejectResult(16, b'mandatory-script-verify-flag-failed (Locktime requirement not satisfied)')
CSV_NEGATIVE = RejectResult(16, b'mandatory-script-verify-flag-failed (Negative locktime)')

CHAIN_ID_BITS = 0x620000  # create_block's chain id
BLOCK_SPACING = 600
NEGATIVE_ARG = -2
INPUT_VALUE = 1000 * COIN
SPEND_VALUE = INPUT_VALUE - COIN

class BIP68_112_113Test(ComparisonTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 # -par=1: scripts checked in one thread, so the
                                 # block's reject message carries the script error.
                                 extra_args=[['-debug', '-whitelist=127.0.0.1', '-par=1']],
                                 binary=[self.options.testbinary])

    def run_test(self):
        test = TestManager(self, self.options.tmpdir)
        test.add_all_connections(self.nodes)
        NetworkThread().start() # Start up network handling in another thread
        test.run()

    def create_test_block(self, txs, fees=0):
        coinbase = create_coinbase(self.tipheight + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.vout[0].nValue += fees
        coinbase.rehash()
        block = create_block(self.tip, coinbase, self.last_block_time + BLOCK_SPACING)
        block.nVersion = CHAIN_ID_BITS | 4
        block.vtx.extend(txs)
        if txs:
            add_witness_commitment(block)
        else:
            block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def accepted(self, block):
        self.tip = block.sha256
        self.tipheight += 1
        self.last_block_time += BLOCK_SPACING

    def generate_blocks(self, number):
        test_blocks = []
        for i in range(number):
            block = self.create_test_block([])
            test_blocks.append([block, True])
            self.accepted(block)
        return TestInstance(test_blocks, sync_every_block=False)

    def spend(self, outpoint, txversion, nsequence, witness_stack, nlocktime=0):
        tx = CTransaction()
        tx.nVersion = txversion
        tx.vin.append(CTxIn(outpoint, b'', nsequence))
        tx.vout.append(CTxOut(SPEND_VALUE, ANYONE_CAN_SPEND))
        tx.nLockTime = nlocktime
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness_stack
        tx.rehash()
        return tx

    def take_output(self, script):
        n = len(self.funding_outputs)
        self.funding_outputs.append(CTxOut(INPUT_VALUE, script))
        return n

    def create_bip68txs(self, bip68inputs, txversion, locktime_delta = 0):
        txs = []
        assert(len(bip68inputs) >= 16)
        i = 0
        for b31 in range(2):
            b25txs = []
            for b25 in range(2):
                b22txs = []
                for b22 in range(2):
                    b18txs = []
                    for b18 in range(2):
                        b18txs.append(self.spend(bip68inputs[i], txversion,
                                                 relative_locktimes[b31][b25][b22][b18] + locktime_delta,
                                                 ANYONE_CAN_SPEND_WITNESS))
                        i += 1
                    b22txs.append(b18txs)
                b25txs.append(b22txs)
            txs.append(b25txs)
        return txs

    def create_bip112txs(self, bip112inputs, varyOP_CSV, txversion, locktime_delta = 0):
        txs = []
        assert(len(bip112inputs) >= 16)
        i = 0
        for b31 in range(2):
            b25txs = []
            for b25 in range(2):
                b22txs = []
                for b22 in range(2):
                    b18txs = []
                    for b18 in range(2):
                        if (varyOP_CSV): # if varying OP_CSV, nSequence is fixed
                            nsequence = base_relative_locktime + locktime_delta
                            script = csv_script(relative_locktimes[b31][b25][b22][b18])
                        else: # vary nSequence instead, OP_CSV is fixed
                            nsequence = relative_locktimes[b31][b25][b22][b18] + locktime_delta
                            script = csv_script(base_relative_locktime)
                        b18txs.append(self.spend(bip112inputs[i], txversion, nsequence,
                                                 [v11_committed(script), b'\x00']))
                        i += 1
                    b22txs.append(b18txs)
                b25txs.append(b22txs)
            txs.append(b25txs)
        return txs

    def median_time_past(self):
        return self.nodes[0].getblockheader('%064x' % self.tip)['mediantime']

    def get_tests(self):
        # 600-second blocks from about 17 hours ago: the last block stays in the
        # past and the tip is never older than the node's 24-hour tip age.
        self.last_block_time = int(time.time()) - BLOCK_SPACING * 100
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.tipheight = self.nodes[0].getblockcount()
        assert_equal(self.tipheight, 0)

        # Block 1's coinbase matures at block 61.
        block1 = self.create_test_block([])
        yield TestInstance([[block1, True]])
        self.accepted(block1)
        yield self.generate_blocks(60)

        # One funding transaction at height 62 holds every input of the test.
        # Inputs are shared by the version 1 and version 2 transactions, which
        # are tested in separate blocks.
        self.funding_outputs = []
        # 16 anyone-can-spend inputs
        bip68outputs = [self.take_output(ANYONE_CAN_SPEND) for i in range(16)]
        # 2 sets of 16 inputs under 10 OP_CSV OP_DROP OP_1
        bip112basicoutputs = [[self.take_output(v11_output(csv_script(base_relative_locktime))) for i in range(16)]
                              for j in range(2)]
        # 2 sets of 16 inputs under (relative_lock_time) OP_CSV OP_DROP OP_1
        bip112diverseoutputs = [[self.take_output(v11_output(csv_script(rlt))) for rlt in
                                 [relative_locktimes[b31][b25][b22][b18]
                                  for b31 in range(2) for b25 in range(2) for b22 in range(2) for b18 in range(2)]]
                                for j in range(2)]
        # 1 input under -2 OP_CSV OP_DROP OP_1. The inherited test used -1, which
        # encodes as OP_1NEGATE, an opcode outside the witness v6 and v11 script set
        # (src/script/interpreter.cpp:2020); -2 is a one-byte data push.
        bip112specialoutput = self.take_output(v11_output(csv_script(NEGATIVE_ARG)))
        # 1 anyone-can-spend input
        bip113output = self.take_output(ANYONE_CAN_SPEND)

        funding_tx = CTransaction()
        funding_tx.vin.append(CTxIn(COutPoint(block1.vtx[0].sha256, 0), b'', 0xffffffff))
        funding_tx.vout = self.funding_outputs
        funding_tx.wit.vtxinwit = [CTxInWitness()]
        funding_tx.wit.vtxinwit[0].scriptWitness.stack = ANYONE_CAN_SPEND_WITNESS
        funding_tx.rehash()
        funded = INPUT_VALUE * len(self.funding_outputs)
        input_block = self.create_test_block([funding_tx], fees=block1.vtx[0].vout[0].nValue - funded)
        yield TestInstance([[input_block, True]])
        self.accepted(input_block)
        input_height = self.tipheight
        assert_equal(input_height, 62)

        def outpoints(ns):
            return [COutPoint(funding_tx.sha256, n) for n in ns]
        bip68inputs = outpoints(bip68outputs)
        bip112basicinputs = [outpoints(ns) for ns in bip112basicoutputs]
        bip112diverseinputs = [outpoints(ns) for ns in bip112diverseoutputs]
        bip112specialinput = COutPoint(funding_tx.sha256, bip112specialoutput)
        bip113input = COutPoint(funding_tx.sha256, bip113output)

        # For BIP68 test all 16 relative sequence locktimes
        bip68txs_v1 = self.create_bip68txs(bip68inputs, 1)
        bip68txs_v2 = self.create_bip68txs(bip68inputs, 2)

        # For BIP112 test:
        # 16 relative sequence locktimes of 10 against 10 OP_CSV OP_DROP inputs
        bip112txs_vary_nSequence_v1 = self.create_bip112txs(bip112basicinputs[0], False, 1)
        bip112txs_vary_nSequence_v2 = self.create_bip112txs(bip112basicinputs[0], False, 2)
        # 16 relative sequence locktimes of 9 against 10 OP_CSV OP_DROP inputs
        bip112txs_vary_nSequence_9_v1 = self.create_bip112txs(bip112basicinputs[1], False, 1, -1)
        bip112txs_vary_nSequence_9_v2 = self.create_bip112txs(bip112basicinputs[1], False, 2, -1)
        # sequence lock time of 10 against 16 (relative_lock_time) OP_CSV OP_DROP inputs
        bip112txs_vary_OP_CSV_v1 = self.create_bip112txs(bip112diverseinputs[0], True, 1)
        bip112txs_vary_OP_CSV_v2 = self.create_bip112txs(bip112diverseinputs[0], True, 2)
        # sequence lock time of 9 against 16 (relative_lock_time) OP_CSV OP_DROP inputs
        bip112txs_vary_OP_CSV_9_v1 = self.create_bip112txs(bip112diverseinputs[1], True, 1, -1)
        bip112txs_vary_OP_CSV_9_v2 = self.create_bip112txs(bip112diverseinputs[1], True, 2, -1)
        # -2 OP_CSV OP_DROP input
        special_witness = [v11_committed(csv_script(NEGATIVE_ARG)), b'\x00']
        bip112tx_special_v1 = self.spend(bip112specialinput, 1, 0xffffffff, special_witness)
        bip112tx_special_v2 = self.spend(bip112specialinput, 2, 0xffffffff, special_witness)

        ### The bead's probe ###
        # A version 2 transaction with a relative lock of 10 blocks on an input
        # one block deep, mined by submitblock: refused.
        probe = self.create_test_block([bip68txs_v2[0][0][0][0]])
        assert_equal(self.nodes[0].submitblock(bytes_to_hex_str(probe.serialize(True))), 'bad-txns-nonfinal')
        assert_equal(self.nodes[0].getbestblockhash(), '%064x' % self.tip)

        ### BIP 113 ###
        # Not final when nLockTime is the median time past of the previous block,
        # though below the block's own time; final one second earlier. Both versions.
        mtp = self.median_time_past()
        assert(mtp < self.last_block_time + BLOCK_SPACING)
        for txversion in [1, 2]:
            tx = self.spend(bip113input, txversion, 0xfffffffe, ANYONE_CAN_SPEND_WITNESS, nlocktime=mtp)
            yield TestInstance([[self.create_test_block([tx]), NONFINAL]]) # 4, 5
        for txversion in [1, 2]:
            tx = self.spend(bip113input, txversion, 0xfffffffe, ANYONE_CAN_SPEND_WITNESS, nlocktime=mtp - 1)
            yield TestInstance([[self.create_test_block([tx]), True]]) # 6, 7
            self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        # Next block height = input_height + 8
        yield self.generate_blocks(7) # 8

        ### BIP 68 ###
        ### Version 1 txs ###
        # All pass
        success_txs = []
        success_txs.extend(all_rlt_txs(bip68txs_v1))
        yield TestInstance([[self.create_test_block(success_txs), True]]) # 9
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        ### Version 2 txs ###
        bip68success_txs = []
        # All txs with SEQUENCE_LOCKTIME_DISABLE_FLAG set pass
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    bip68success_txs.append(bip68txs_v2[1][b25][b22][b18])
        yield TestInstance([[self.create_test_block(bip68success_txs), True]]) # 10
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())
        # All txs without flag fail as we are at delta height = 8 < 10 and delta time = 8 * 600 < 10 * 512
        bip68timetxs = []
        for b25 in range(2):
            for b18 in range(2):
                bip68timetxs.append(bip68txs_v2[0][b25][1][b18])
        for tx in bip68timetxs:
            yield TestInstance([[self.create_test_block([tx]), NONFINAL]]) # 11 - 14
        bip68heighttxs = []
        for b25 in range(2):
            for b18 in range(2):
                bip68heighttxs.append(bip68txs_v2[0][b25][0][b18])
        for tx in bip68heighttxs:
            yield TestInstance([[self.create_test_block([tx]), NONFINAL]]) # 15 - 18

        # Advance one block to input_height + 9
        yield self.generate_blocks(1) # 19

        # Height txs should fail and time txs should now pass 9 * 600 > 10 * 512
        bip68success_txs.extend(bip68timetxs)
        yield TestInstance([[self.create_test_block(bip68success_txs), True]]) # 20
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())
        for tx in bip68heighttxs:
            yield TestInstance([[self.create_test_block([tx]), NONFINAL]]) # 21 - 24

        # Advance one block to input_height + 10
        yield self.generate_blocks(1) # 25

        # All BIP 68 txs should pass
        bip68success_txs.extend(bip68heighttxs)
        yield TestInstance([[self.create_test_block(bip68success_txs), True]]) # 26
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())


        ### BIP 112 ###
        # Next block height = input_height + 11: every sequence lock of 10 is met.
        yield self.generate_blocks(1) # 27

        ### Version 1 txs ###
        # -2 OP_CSV tx should fail
        yield TestInstance([[self.create_test_block([bip112tx_special_v1]), CSV_NEGATIVE]]) # 28
        # If SEQUENCE_LOCKTIME_DISABLE_FLAG is set in argument to OP_CSV, version 1 txs should still pass
        success_txs = []
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    success_txs.append(bip112txs_vary_OP_CSV_v1[1][b25][b22][b18])
                    success_txs.append(bip112txs_vary_OP_CSV_9_v1[1][b25][b22][b18])
        yield TestInstance([[self.create_test_block(success_txs), True]]) # 29
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        # If SEQUENCE_LOCKTIME_DISABLE_FLAG is unset in argument to OP_CSV, version 1 txs should now fail
        fail_txs = []
        fail_txs.extend(all_rlt_txs(bip112txs_vary_nSequence_v1))
        fail_txs.extend(all_rlt_txs(bip112txs_vary_nSequence_9_v1))
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    fail_txs.append(bip112txs_vary_OP_CSV_v1[0][b25][b22][b18])
                    fail_txs.append(bip112txs_vary_OP_CSV_9_v1[0][b25][b22][b18])

        for tx in fail_txs:
            yield TestInstance([[self.create_test_block([tx]), CSV_FAILED]]) # 30 - 77

        ### Version 2 txs ###
        # -2 OP_CSV tx should fail
        yield TestInstance([[self.create_test_block([bip112tx_special_v2]), CSV_NEGATIVE]]) # 78

        # If SEQUENCE_LOCKTIME_DISABLE_FLAG is set in argument to OP_CSV, version 2 txs should pass (all sequence locks are met)
        success_txs = []
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    success_txs.append(bip112txs_vary_OP_CSV_v2[1][b25][b22][b18]) # 8/16 of vary_OP_CSV
                    success_txs.append(bip112txs_vary_OP_CSV_9_v2[1][b25][b22][b18]) # 8/16 of vary_OP_CSV_9

        yield TestInstance([[self.create_test_block(success_txs), True]]) # 79
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        ## SEQUENCE_LOCKTIME_DISABLE_FLAG is unset in argument to OP_CSV for all remaining txs ##
        # All txs with nSequence 9 should fail either due to earlier mismatch or failing the CSV check
        fail_txs = []
        fail_txs.extend(all_rlt_txs(bip112txs_vary_nSequence_9_v2)) # 16/16 of vary_nSequence_9
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    fail_txs.append(bip112txs_vary_OP_CSV_9_v2[0][b25][b22][b18]) # 16/16 of vary_OP_CSV_9

        for tx in fail_txs:
            yield TestInstance([[self.create_test_block([tx]), CSV_FAILED]]) # 80 - 103

        # If SEQUENCE_LOCKTIME_DISABLE_FLAG is set in nSequence, tx should fail
        fail_txs = []
        for b25 in range(2):
            for b22 in range(2):
                for b18 in range(2):
                    fail_txs.append(bip112txs_vary_nSequence_v2[1][b25][b22][b18]) # 8/16 of vary_nSequence
        for tx in fail_txs:
            yield TestInstance([[self.create_test_block([tx]), CSV_FAILED]]) # 104 - 111

        # If sequencelock types mismatch, tx should fail
        fail_txs = []
        for b25 in range(2):
            for b18 in range(2):
                fail_txs.append(bip112txs_vary_nSequence_v2[0][b25][1][b18]) # 12/16 of vary_nSequence
                fail_txs.append(bip112txs_vary_OP_CSV_v2[0][b25][1][b18]) # 12/16 of vary_OP_CSV
        for tx in fail_txs:
            yield TestInstance([[self.create_test_block([tx]), CSV_FAILED]]) # 112 - 119

        # Remaining txs should pass, just test masking works properly
        success_txs = []
        for b25 in range(2):
            for b18 in range(2):
                success_txs.append(bip112txs_vary_nSequence_v2[0][b25][0][b18]) # 16/16 of vary_nSequence
                success_txs.append(bip112txs_vary_OP_CSV_v2[0][b25][0][b18]) # 16/16 of vary_OP_CSV
        yield TestInstance([[self.create_test_block(success_txs), True]]) # 120
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        # Additional test, of checking that comparison of two time types works properly
        time_txs = []
        for b25 in range(2):
            for b18 in range(2):
                tx = copy.deepcopy(bip112txs_vary_OP_CSV_v2[0][b25][1][b18])
                tx.vin[0].nSequence = base_relative_locktime | seq_type_flag
                tx.rehash()
                time_txs.append(tx)
        yield TestInstance([[self.create_test_block(time_txs), True]]) # 121
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())

        ### Missing aspects of test
        ##  Testing empty stack fails


if __name__ == '__main__':
    BIP68_112_113Test().main()
