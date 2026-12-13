#!/usr/bin/env python3
# Copyright (c) 2015-2016 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from test_framework.test_framework import ComparisonTestFramework
from test_framework.comptool import TestManager, TestInstance, RejectResult
from test_framework.blocktools import *
from test_framework.mininode import CTxInWitness
from test_framework.script import CScript, OP_11, OP_12, OP_NOTIF, sha256
import time

# Witness version 11 (VerifyScript, src/script/interpreter.cpp), which regtest
# runs from height 0: the program is the SHA-256 of the committed item, the
# sub-version byte 0xc0 followed by the script; the witness is the committed
# item and the one-byte trailer 0x00. Here the script is a lone OP_NOTIF, which
# fails, so a spend of the output is refused by script verification.
FAILING_SCRIPT = CScript([OP_NOTIF])
FAILING_COMMITTED = b'\xc0' + bytes(FAILING_SCRIPT)
FAILING_OUTPUT = CScript([OP_11, sha256(FAILING_COMMITTED)])

# A witness program of a version no rule assigns (12 to 16) is anyone-can-spend.
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])


'''
In this test we connect to one node over p2p, and test tx requests.
'''

# Use the ComparisonTestFramework with 1 node: only use --testbinary.
class InvalidTxRequestTest(ComparisonTestFramework):

    ''' Can either run this test as 1 node with expected answers, or two and compare them. 
        Change the "outcome" variable from each TestInstance object to only do the comparison. '''
    def __init__(self):
        super().__init__()
        self.num_nodes = 1

    def run_test(self):
        test = TestManager(self, self.options.tmpdir)
        test.add_all_connections(self.nodes)
        self.tip = None
        self.block_time = None
        NetworkThread().start() # Start up network handling in another thread
        test.run()

    def get_tests(self):
        if self.tip is None:
            self.tip = int("0x" + self.nodes[0].getbestblockhash(), 0)
        self.block_time = int(time.time())+1

        '''
        Create a new block whose coinbase pays the failing version-11 output
        '''
        height = 1
        coinbase = create_coinbase(height)
        coinbase.vout[0].scriptPubKey = FAILING_OUTPUT
        coinbase.rehash()
        block = create_block(self.tip, coinbase, self.block_time)
        self.block_time += 1
        block.solve()
        # Save the coinbase for later
        self.block1 = block
        self.tip = block.sha256
        height += 1
        yield TestInstance([[block, True]])

        '''
        Now we need that block to mature so we can spend the coinbase.
        '''
        test = TestInstance(sync_every_block=False)
        for i in range(100):
            block = create_block(self.tip, create_coinbase(height), self.block_time)
            block.solve()
            self.tip = block.sha256
            self.block_time += 1
            test.blocks_and_transactions.append([block, True])
            height += 1
        yield test

        # The spend's script fails: rejected with code 16 (REJECT_INVALID)
        tx1 = create_transaction(self.block1.vtx[0], 0, b'', self.block1.vtx[0].vout[0].nValue - COIN, ANYONE_CAN_SPEND)
        tx1.wit.vtxinwit = [CTxInWitness()]
        tx1.wit.vtxinwit[0].scriptWitness.stack = [FAILING_COMMITTED, b'\x00']
        tx1.rehash()
        yield TestInstance([[tx1, RejectResult(16, b'mandatory-script-verify-flag-failed')]])

        # TODO: test further transactions...

if __name__ == '__main__':
    InvalidTxRequestTest().main()
