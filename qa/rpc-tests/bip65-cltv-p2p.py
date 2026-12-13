#!/usr/bin/env python3
# Copyright (c) 2015 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#

from test_framework.test_framework import ComparisonTestFramework
from test_framework.util import *
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness, NetworkThread, COIN
from test_framework.blocktools import create_coinbase, create_block, add_witness_commitment
from test_framework.comptool import TestInstance, TestManager, RejectResult
from test_framework.script import CScript, OP_1, OP_11, OP_12, OP_CHECKLOCKTIMEVERIFY, OP_DROP, sha256
import time

'''
BIP65 on this chain: OP_CHECKLOCKTIMEVERIFY, and the block version floors.

OP_CHECKLOCKTIMEVERIFY runs in witness version 6 and 11 scripts
(EvalScript, src/script/interpreter.cpp:1122-1131); regtest runs version 11
from height 0 (src/chainparams.cpp:1139-1141), which needs no signature.
A block spending a version-11 output whose script is
<LOCK> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_1 is refused when the spend's
nLockTime is below LOCK or its input is final, and accepted otherwise.

The version floors (ContextualCheckBlockHeader, src/validation.cpp:7722-7726):
a block whose base version is below 3 is refused from BIP66Height and below 4
from BIP65Height, 1,251 and 1,351 on regtest (src/chainparams.cpp:1021-1022).
Each floor is tested at the block before its height and at its height. The
blocks keep create_block's chain id: a version-2 block with chain id 0 is a
legacy block (CPureBlockHeader::IsLegacy), refused for another reason.
'''

# A witness program of a version no rule assigns (12 to 16) is anyone-can-spend
# by consensus (VerifyScript).
ANYONE_CAN_SPEND = CScript([OP_12, b'\x00' * 32])

# Witness version 11: the program is the SHA-256 of the committed item, the
# sub-version byte 0xc0 followed by the script; the witness is the committed
# item and the one-byte trailer 0x00.
def v11_committed(script):
    return b'\xc0' + bytes(script)

def v11_output(script):
    return CScript([OP_11, sha256(v11_committed(script))])

LOCK = 50
CLTV_SCRIPT = CScript([LOCK, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_1])

CLTV_FAILED = b'mandatory-script-verify-flag-failed (Locktime requirement not satisfied)'

BIP66_HEIGHT = 1251
BIP65_HEIGHT = 1351
CHAIN_ID_BITS = 0x620000  # create_block's chain id

class BIP65Test(ComparisonTestFramework):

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

    def next_block(self, base_version=4, txs=(), fees=0):
        coinbase = create_coinbase(self.height + 1)
        coinbase.vout[0].scriptPubKey = ANYONE_CAN_SPEND
        coinbase.vout[0].nValue += fees
        coinbase.rehash()
        self.last_block_time += 1
        block = create_block(self.tip, coinbase, self.last_block_time)
        block.nVersion = CHAIN_ID_BITS | base_version
        block.vtx.extend(txs)
        if txs:
            add_witness_commitment(block)
        else:
            block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def accepted(self, block):
        self.tip = block.sha256
        self.height += 1

    def blocks_to(self, height):
        test_blocks = []
        while self.height < height:
            block = self.next_block()
            test_blocks.append([block, True])
            self.accepted(block)
        return TestInstance(test_blocks, sync_every_block=False)

    def spend(self, prev, n, value, nlocktime, nsequence, witness_stack, script=ANYONE_CAN_SPEND):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(prev.sha256, n), b'', nsequence))
        tx.vout.append(CTxOut(value, script))
        tx.nLockTime = nlocktime
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness_stack
        tx.rehash()
        return tx

    def get_tests(self):
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.height = self.nodes[0].getblockcount()
        self.last_block_time = int(time.time())

        # Block 1's coinbase matures at block 61 (coinbase maturity 60 on regtest).
        block1 = self.next_block()
        yield TestInstance([[block1, True]])
        self.accepted(block1)
        yield self.blocks_to(61)

        # Lock most of block 1's coinbase in a version-11 output under CLTV_SCRIPT.
        locked_value = 1000 * COIN
        lock_tx = self.spend(block1.vtx[0], 0, locked_value, 0, 0xffffffff, [b'\x00'],
                             script=v11_output(CLTV_SCRIPT))
        block = self.next_block(txs=[lock_tx], fees=block1.vtx[0].vout[0].nValue - locked_value)
        yield TestInstance([[block, True]])
        self.accepted(block)

        unlock = [v11_committed(CLTV_SCRIPT), b'\x00']
        value = locked_value - COIN

        # nLockTime one below LOCK: the script fails.
        early = self.spend(lock_tx, 0, value, LOCK - 1, 0xfffffffe, unlock)
        yield TestInstance([[self.next_block(txs=[early]), RejectResult(16, CLTV_FAILED)]])

        # nLockTime at LOCK, but the input is final: the script fails.
        final_input = self.spend(lock_tx, 0, value, LOCK, 0xffffffff, unlock)
        yield TestInstance([[self.next_block(txs=[final_input]), RejectResult(16, CLTV_FAILED)]])

        # nLockTime at LOCK and a non-final input: accepted.
        satisfied = self.spend(lock_tx, 0, value, LOCK, 0xfffffffe, unlock)
        block = self.next_block(txs=[satisfied])
        yield TestInstance([[block, True]])
        self.accepted(block)

        # The BIP66 floor: base version 2 is accepted at the block before
        # BIP66Height and refused at it; base version 3 is accepted there.
        yield self.blocks_to(BIP66_HEIGHT - 2)
        block = self.next_block(base_version=2)
        yield TestInstance([[block, True]])
        self.accepted(block)
        yield TestInstance([[self.next_block(base_version=2), RejectResult(17, b'bad-version(0x00000002)')]])
        block = self.next_block(base_version=3)
        yield TestInstance([[block, True]])
        self.accepted(block)
        assert_equal(self.height, BIP66_HEIGHT)

        # The BIP65 floor: base version 3 is accepted at the block before
        # BIP65Height and refused at it; base version 4 is accepted there.
        yield self.blocks_to(BIP65_HEIGHT - 2)
        block = self.next_block(base_version=3)
        yield TestInstance([[block, True]])
        self.accepted(block)
        yield TestInstance([[self.next_block(base_version=3), RejectResult(17, b'bad-version(0x00000003)')]])
        block = self.next_block(base_version=4)
        yield TestInstance([[block, True]])
        self.accepted(block)
        assert_equal(self.height, BIP65_HEIGHT)


if __name__ == '__main__':
    BIP65Test().main()
