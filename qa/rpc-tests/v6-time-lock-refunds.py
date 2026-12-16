#!/usr/bin/env python3
# Copyright (c) 2026 The Soqucoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# A witness v6 hashed time-lock contract whose refund waits for a time, not a
# height, in the two forms a swap client uses:
#
#   CSV by time   the refund branch runs <type flag | units> CHECKSEQUENCEVERIFY,
#                 and the refund's input carries that sequence (BIP68 type flag,
#                 512-second units) with a lock time of zero.
#   CLTV by time  the refund branch runs <timestamp> CHECKLOCKTIMEVERIFY, and
#                 the refund sets that timestamp as its lock time with a
#                 sequence of 1, which is not final.
#
# The claim branch takes a 32-byte secret whose SHA-256 the script holds. The
# claim sets no lock time and has a sequence of 0, except the claim of the
# replacement case that does not signal, which has 0xfffffffe. The contract needs no
# signature: the branches and the lock times are what is tested. Each witness
# ends with the standard trailer, 0x00 and 1,312 bytes.
#
# One node with -acceptnonstdtxn=0, as mainnet runs. Regtest holds witness v6
# and CSV active from height 0. The test builds its own blocks to set the
# median time past (MTP) to the second.
#
# For each form:
#   1. Before the lock the refund is refused, by the mempool (non-BIP68-final
#      or non-final) and in a block; the claim is taken and mined.
#   2. The boundary, as the code computes it. CSV by time
#      (CalculateSequenceLocks and EvaluateSequenceLocks, src/validation.cpp):
#      the refund is final once the tip's MTP reaches the MTP of the block
#      before the funding block plus units * 512. CLTV by time (IsFinalTx and
#      CheckFinalTx, BIP113): the refund is final once the tip's MTP is above
#      the lock time. One second before, the mempool and a block refuse it;
#      at the boundary the mempool takes it and the next block holds it.
#   3. Once the script's lock has passed, a refund whose own lock is one unit
#      or one second short of the script's, of the other type, or (CSV) carries
#      the disable flag is refused by the script. Before that the mempool and a
#      block refuse it as not final, and the script does not run.
#   4. The claim-versus-refund replacement of qa/rpc-tests/v6-replacement.py
#      sections 1 to 4 and 16, for the time form. The rules there read the
#      transaction's lock time: a refund by CLTV sets one and a refund by CSV
#      does not. For CLTV the outcomes are those of the height form. For CSV
#      the fee rules of replacement decide between a claim and a refund, as
#      for any two spends with a lock time of zero, and a refund by CSV that
#      sets a lock time is refused (v6-locktime-unchecked).
#

import hashlib
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, bytes_to_hex_str, start_nodes
from test_framework.mininode import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, FromHex
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.script import (CScript, OP_1, OP_6, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_DROP,
                                   OP_ELSE, OP_ENDIF, OP_EQUALVERIFY, OP_IF, OP_SHA256, OP_SIZE)

SECRET = b'\x5a' * 32
SECRET_HASH = hashlib.sha256(SECRET).digest()
# BIP68 (src/primitives/transaction.h).
TYPE_FLAG = 1 << 22
DISABLE_FLAG = 1 << 31
GRANULARITY = 9
# The refund by CSV waits two units, 1,024 seconds.
UNITS = 2
# The refund by CLTV waits this long past the MTP at which its output is funded.
CLTV_DELAY = 3000
# The witness's last item as the builders send it: 0x00 and 1,312 bytes.
TRAILER = b'\x00' + b'\x11' * 1312
PLAIN_OUTPUT = CScript([OP_1, b'\x11' * 32])
OTHER_OUTPUT = CScript([OP_1, b'\x22' * 32])
FUNDED = 10 * COIN
OUTPUTS = 12
LOW = COIN // 100
HIGH = COIN // 10
# Base units a virtual byte: the relay floor, and a refund above the
# template's floor of 1,000.
FLOOR_RATE = 100
REFUND_RATE = 1201

# A claim's sequence (BasicSwap's redeem input): it signals replacement and
# carries no relative lock.
CLAIM_SEQUENCE = 0
# A sequence that does not signal and leaves a lock time in force.
NO_SIGNAL = 0xfffffffe
# BasicSwap's refund sequence where the lock is a lock time.
CLTV_REFUND_SEQUENCE = 1

NON_BIP68_FINAL = "64: non-BIP68-final"
NON_FINAL = "64: non-final"
LOCKTIME_UNSATISFIED = "16: mandatory-script-verify-flag-failed (Locktime requirement not satisfied)"
CONFLICT = "258: txn-mempool-conflict"
INSUFFICIENT_FEE = "66: insufficient fee"
UNCHECKED = "64: v6-locktime-unchecked"
BLOCK_NONFINAL = "bad-txns-nonfinal"
ARGS = ["-acceptnonstdtxn=0", "-debug=mempoolrej"]


class Contract(object):
    """A v6 contract of one form, the funding transaction that pays its
    outputs, and the spends of them."""

    def __init__(self, test, form, lock):
        self.test = test
        self.form = form
        self.lock = lock
        timelock = OP_CHECKSEQUENCEVERIFY if form == "csv" else OP_CHECKLOCKTIMEVERIFY
        self.script = bytes(CScript([OP_IF, OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, SECRET_HASH, OP_EQUALVERIFY, OP_1,
                                     OP_ELSE, lock, timelock, OP_DROP, OP_1, OP_ENDIF]))
        self.output_script = CScript([OP_6, hashlib.sha256(self.script).digest()])
        self.used = 0

    def output(self):
        self.used += 1
        assert self.used <= OUTPUTS
        return self.used - 1

    def spend(self, n, items, fee, lock_time, sequence, pay_to=PLAIN_OUTPUT):
        tx = CTransaction()
        tx.nVersion = 2
        tx.nLockTime = lock_time
        tx.vin.append(CTxIn(COutPoint(self.funding.sha256, n), b'', sequence))
        tx.vout.append(CTxOut(FUNDED - fee, pay_to))
        witness = CTxInWitness()
        witness.scriptWitness.stack = items + [self.script, TRAILER]
        tx.wit.vtxinwit = [witness]
        tx.rehash()
        return tx

    def claim(self, n, fee, sequence=CLAIM_SEQUENCE):
        return self.spend(n, [SECRET, b'\x01'], fee, 0, sequence)

    def refund(self, n, fee, lock=None, lock_time=None, pay_to=PLAIN_OUTPUT):
        """The refund in its form. `lock` replaces the sequence (CSV) or the
        lock time (CLTV) the script asks for; `lock_time` sets the lock time
        of a refund by CSV."""
        lock = self.lock if lock is None else lock
        if self.form == "csv":
            return self.spend(n, [b''], fee, lock_time or 0, lock, pay_to)
        return self.spend(n, [b''], fee, lock, CLTV_REFUND_SEQUENCE, pay_to)

    def at(self, build, rate):
        """The transaction `build(fee)` makes, priced at `rate` base units a
        virtual byte of its own size."""
        return build(rate * self.test.vsize(build(LOW)))


class V6TimeLockRefundsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self, split=False):
        self.is_network_split = False
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [ARGS])

    # The chain and its clock.

    def tip(self):
        node = self.nodes[0]
        return node.getblockheader(node.getbestblockhash())

    def mtp(self):
        return self.tip()['mediantime']

    def block(self, ntime, txs=()):
        """A block on the tip at `ntime` that holds `txs`."""
        tip = self.tip()
        block = create_block(int(tip['hash'], 16), create_coinbase(tip['height'] + 1), ntime)
        block.nVersion = 4
        block.nBits = int(tip['bits'], 16)
        block.vtx.extend(txs)
        block.hashMerkleRoot = block.calc_merkle_root()
        if txs:
            add_witness_commitment(block)
        block.solve()
        return block

    def add_block(self, ntime, txs=()):
        node = self.nodes[0]
        node.setmocktime(ntime)
        block = self.block(ntime, txs)
        assert_equal(node.submitblock(bytes_to_hex_str(block.serialize(True))), None)
        assert_equal(node.getbestblockhash(), block.hash)
        return block

    def set_mtp(self, target):
        """Eleven blocks one second apart around `target`, so the tip's MTP is
        `target` and each block after at one second past the tip raises it by
        one second."""
        assert target - 5 > self.tip()['time']
        for ntime in range(target - 5, target + 6):
            self.add_block(ntime)
        assert_equal(self.mtp(), target)

    def step_mtp(self):
        before = self.mtp()
        self.add_block(self.tip()['time'] + 1)
        assert_equal(self.mtp(), before + 1)

    def refused_in_block(self, tx):
        """A block on the tip at one second past it that holds `tx` is refused
        as non-final, and the tip stays."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = self.block(self.tip()['time'] + 1, [tx])
        assert_equal(node.submitblock(bytes_to_hex_str(block.serialize(True))), BLOCK_NONFINAL)
        assert_equal(node.getbestblockhash(), tip)

    def mine(self, expected, left=(), template=True):
        """A block at one second past the tip holds `expected`, and the
        mempool then holds `left`. The node's own template makes it, or,
        where a spend pays below the template's floor of 1,000 base units a
        virtual byte, the test builds it with `expected`."""
        node = self.nodes[0]
        if template:
            node.setmocktime(self.tip()['time'] + 1)
            mined = node.generate(1)[0]
        else:
            mined = self.add_block(self.tip()['time'] + 1, expected).hash
        held = node.getblock(mined)['tx']
        for tx in expected:
            assert tx.hash in held, "the block does not hold %s" % tx.hash
        assert_equal(sorted(node.getrawmempool()), sorted(tx.hash for tx in left))

    # The transactions.

    def vsize(self, tx):
        return self.nodes[0].decoderawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))['vsize']

    def send(self, tx):
        assert_equal(self.nodes[0].sendrawtransaction(bytes_to_hex_str(tx.serialize_with_witness())), tx.hash)

    def refused(self, tx, reason):
        try:
            self.nodes[0].sendrawtransaction(bytes_to_hex_str(tx.serialize_with_witness()))
        except JSONRPCException as e:
            assert_equal((e.error['code'], e.error['message']), (-26, reason))
        else:
            raise AssertionError("%s was not refused" % tx.hash)

    def pool(self, expected):
        assert_equal(sorted(self.nodes[0].getrawmempool()), sorted(tx.hash for tx in expected))

    def fund(self, contract):
        """A wallet spend that pays OUTPUTS outputs of the contract, mined in a
        block of its own. Returns that block's height."""
        node = self.nodes[0]
        coin = max(node.listunspent(), key=lambda c: c['amount'])
        unsigned = CTransaction()
        unsigned.nVersion = 2
        unsigned.vin.append(CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']), b'', 0xffffffff))
        unsigned.vout = [CTxOut(FUNDED, contract.output_script) for _ in range(OUTPUTS)]
        change = int(coin['amount'] * COIN) - OUTPUTS * FUNDED - HIGH
        assert change > 0
        unsigned.vout.append(CTxOut(change, CScript(bytes.fromhex(
            node.validateaddress(node.getnewaddress())['scriptPubKey']))))
        signed = node.signrawtransaction(bytes_to_hex_str(unsigned.serialize()))
        assert signed['complete']
        funding = FromHex(CTransaction(), signed['hex'])
        funding.rehash()
        self.send(funding)
        self.add_block(self.tip()['time'] + 1, [funding])
        contract.funding = funding
        return self.tip()['height']

    def run_test(self):
        node = self.nodes[0]
        start = int(time.time())
        node.setmocktime(start)
        node.generate(70)
        assert_equal(node.getblockchaininfo()['activation_heights']['p2wsh_dilithium'], 0)

        csv = Contract(self, "csv", TYPE_FLAG | UNITS)
        self.set_mtp(self.tip()['time'] + 100)
        height = self.fund(csv)
        # BIP68 measures a time lock from the MTP of the block before the
        # block that holds the output (CalculateSequenceLocks).
        base = node.getblockheader(node.getblockhash(height - 1))['mediantime']
        self.lock_paths(csv, base + (UNITS << GRANULARITY), NON_BIP68_FINAL)

        cltv_lock = self.mtp() + CLTV_DELAY
        cltv = Contract(self, "cltv", cltv_lock)
        self.fund(cltv)
        # IsFinalTx: a lock time is final when it is below the MTP the next
        # block is judged against (BIP113), so the first MTP that frees the
        # refund is the lock time plus one second.
        self.lock_paths(cltv, cltv_lock + 1, NON_FINAL)

        self.script_checks(csv, cltv)
        self.replacement(cltv)
        self.replacement_csv(csv)

    def lock_paths(self, contract, free_at, reason):
        """free_at is the first MTP of the tip at which the refund is final."""
        print("%s: refused before the lock, the claim taken" % contract.form)
        assert self.mtp() < free_at - 1
        n = contract.output()
        early = contract.refund(n, LOW)
        self.refused(early, reason)
        self.refused_in_block(early)
        claim = contract.claim(n, LOW)
        self.send(claim)
        self.mine([claim])

        print("%s: the boundary" % contract.form)
        self.set_mtp(free_at - 1)
        refund = contract.refund(contract.output(), LOW)
        self.refused(refund, reason)
        self.refused_in_block(refund)
        self.pool([])
        self.step_mtp()
        assert_equal(self.mtp(), free_at)
        self.send(refund)
        self.pool([refund])
        self.mine([refund])

    def script_checks(self, csv, cltv):
        print("script: a lock short of the script's or of the other type")
        # Both refunds are final by their own locks; the scripts refuse them.
        # CSV: one unit short; a height lock of the same units; the disable
        # flag on the script's units.
        n = csv.output()
        for lock in (TYPE_FLAG | (UNITS - 1), UNITS, DISABLE_FLAG | TYPE_FLAG | UNITS):
            self.refused(csv.refund(n, LOW, lock=lock), LOCKTIME_UNSATISFIED)
        # CLTV: one second short; a height as the lock time.
        n = cltv.output()
        for lock in (cltv.lock - 1, self.tip()['height']):
            self.refused(cltv.refund(n, LOW, lock=lock), LOCKTIME_UNSATISFIED)
        self.pool([])

    def replacement(self, contract):
        """v6-replacement.py sections 1 to 4 and 16 for a refund that sets a
        lock time, here a timestamp."""
        print("%s: replacement as for a lock height" % contract.form)
        # Section 1. A refund waits; a claim that pays more takes its place.
        n = contract.output()
        refund = contract.refund(n, LOW)
        self.send(refund)
        claim = contract.claim(n, HIGH)
        self.send(claim)
        self.pool([claim])
        self.mine([claim])

        # Section 2. A claim that does not signal waits; a refund that pays
        # more is refused as a conflict.
        n = contract.output()
        waiting_claim = contract.claim(n, LOW, NO_SIGNAL)
        self.send(waiting_claim)
        self.refused(contract.refund(n, HIGH), CONFLICT)
        self.pool([waiting_claim])

        # Section 3. Between two refunds the fee rules decide: one at the same
        # rate is refused. A claim at the relay floor takes a refund's place.
        n = contract.output()
        cheap_refund = contract.refund(n, LOW)
        self.send(cheap_refund)
        self.refused(contract.refund(n, LOW, pay_to=OTHER_OUTPUT), INSUFFICIENT_FEE)
        floor_claim = contract.at(lambda fee: contract.claim(n, fee), FLOOR_RATE)
        self.send(floor_claim)
        self.pool([waiting_claim, floor_claim])

        # Section 4. Mined.
        self.mine([waiting_claim, floor_claim], template=False)

        # Section 16. A claim that signals takes a refund's place at the
        # floor; a refund that pays more is refused; a claim that pays more
        # takes the first claim's place, and a refund is refused again.
        n = contract.output()
        refund = contract.at(lambda fee: contract.refund(n, fee), REFUND_RATE)
        self.send(refund)
        claim = contract.at(lambda fee: contract.claim(n, fee), FLOOR_RATE)
        self.send(claim)
        self.pool([claim])
        self.refused(contract.refund(n, LOW), CONFLICT)
        second_claim = contract.claim(n, HIGH)
        self.send(second_claim)
        self.pool([second_claim])
        self.refused(contract.refund(n, 2 * HIGH), CONFLICT)
        self.mine([second_claim])

    def replacement_csv(self, contract):
        """The same sections for a refund by CSV, which sets no lock time.
        The v6 rules that read a lock time do not apply to it; the fee rules
        of replacement decide (src/validation.cpp, the conflict and fee
        checks of AcceptToMemoryPoolWorker). Its sequence signals
        replacement, as every BIP68 sequence does."""
        print("%s: replacement by the fee rules" % contract.form)
        # Section 1. A refund waits; a claim that pays more takes its place.
        n = contract.output()
        refund = contract.refund(n, LOW)
        self.send(refund)
        claim = contract.claim(n, HIGH)
        self.send(claim)
        self.pool([claim])
        self.mine([claim])

        # Section 2. A claim that does not signal waits; a refund that pays
        # more is refused as a conflict.
        n = contract.output()
        waiting_claim = contract.claim(n, LOW, NO_SIGNAL)
        self.send(waiting_claim)
        self.refused(contract.refund(n, HIGH), CONFLICT)
        self.pool([waiting_claim])

        # Section 3. A second refund at the same rate is refused. A claim at
        # the relay floor is refused too: it pays a lower rate than the
        # refund. A claim at twice the refund's fee takes its place.
        n = contract.output()
        cheap_refund = contract.refund(n, LOW)
        self.send(cheap_refund)
        self.refused(contract.refund(n, LOW, pay_to=OTHER_OUTPUT), INSUFFICIENT_FEE)
        self.refused(contract.at(lambda fee: contract.claim(n, fee), FLOOR_RATE), INSUFFICIENT_FEE)
        self.pool([waiting_claim, cheap_refund])
        claim = contract.claim(n, 2 * LOW)
        self.send(claim)
        self.pool([waiting_claim, claim])

        # Section 4. Mined.
        self.mine([waiting_claim, claim])

        # Section 16. A claim that signals and a refund take each other's
        # place in turn, each paying more than the last.
        n = contract.output()
        refund = contract.at(lambda fee: contract.refund(n, fee), REFUND_RATE)
        self.send(refund)
        self.refused(contract.at(lambda fee: contract.claim(n, fee), FLOOR_RATE), INSUFFICIENT_FEE)
        claim = contract.claim(n, HIGH)
        self.send(claim)
        self.pool([claim])
        next_refund = contract.refund(n, 2 * HIGH)
        self.send(next_refund)
        self.pool([next_refund])
        second_claim = contract.claim(n, 3 * HIGH)
        self.send(second_claim)
        self.pool([second_claim])
        self.mine([second_claim])

        # A refund by CSV that sets a lock time is refused after its script
        # ran: the script checked no lock time (v6-locktime-unchecked).
        n = contract.output()
        self.refused(contract.refund(n, LOW, lock_time=self.tip()['height']), UNCHECKED)
        self.pool([])


if __name__ == '__main__':
    V6TimeLockRefundsTest().main()
