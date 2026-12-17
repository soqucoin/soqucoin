// Copyright (c) 2026 The Soqucoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * IsBlockMutated: whether a block's transactions are the ones its header
 * commits to. The node runs it on a block message before any download state
 * changes, and on a compact block once its transactions are in place, so two
 * things are held here. What it refuses: the known ways to keep a header and
 * change the transactions or the witnesses under it. The AuxPoW proof is a
 * third part that travels beside the header and that the check does not read;
 * CheckBlock judges it. What it never refuses: a block that CheckBlock and
 * ContextualCheckBlock accept, since a refusal here keeps the block out
 * whichever peer sends it.
 */

#include "chainparams.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "hash.h"
#include "primitives/block.h"
#include "script/script.h"
#include "validation.h"
#include "versionbits.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

namespace {

struct RegtestChainSetup : public TestingSetup {
    RegtestChainSetup() : TestingSetup(CBaseChainParams::REGTEST) {}
};

bool Mutated(const CBlock& block, bool fExpectWitnessCommitment, std::string* reason = nullptr)
{
    CValidationState state;
    const bool mutated = IsBlockMutated(block, fExpectWitnessCommitment, state);
    // A refusal carries a reason, the score 100 and the corruption mark; a
    // pass leaves the state untouched.
    int nDoS = 0;
    BOOST_CHECK_EQUAL(state.IsInvalid(nDoS), mutated);
    BOOST_CHECK_EQUAL(state.CorruptionPossible(), mutated);
    BOOST_CHECK_EQUAL(nDoS, mutated ? 100 : 0);
    if (reason) *reason = state.GetRejectReason();
    return mutated;
}

//! A coinbase with a witness commitment output, and the 32-byte item the
//! commitment needs when with_witness is set.
CTransactionRef CommittingCoinbase(bool with_witness)
{
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig = CScript() << 1 << OP_0;
    if (with_witness) {
        coinbase.vin[0].scriptWitness.stack.resize(1);
        coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
    }
    coinbase.vout.resize(2);
    coinbase.vout[0].nValue = 1 * COIN;
    coinbase.vout[0].scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0x11);
    coinbase.vout[1].nValue = 0;
    coinbase.vout[1].scriptPubKey.resize(38);
    coinbase.vout[1].scriptPubKey[0] = OP_RETURN;
    coinbase.vout[1].scriptPubKey[1] = 0x24;
    coinbase.vout[1].scriptPubKey[2] = 0xaa;
    coinbase.vout[1].scriptPubKey[3] = 0x21;
    coinbase.vout[1].scriptPubKey[4] = 0xa9;
    coinbase.vout[1].scriptPubKey[5] = 0xed;
    CTransactionRef tx = MakeTransactionRef(coinbase);
    assert(tx->IsCoinBase());
    return tx;
}

//! A spend whose one witness item begins 0x00, as CheckTransaction requires of
//! every input's last item.
CTransactionRef WitnessSpend(unsigned char salt)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("11"), salt);
    mtx.vin[0].scriptWitness.stack.resize(1);
    mtx.vin[0].scriptWitness.stack[0] = {0x00, salt};
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1 * COIN;
    mtx.vout[0].scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0x22);
    return MakeTransactionRef(mtx);
}

//! Writes the commitment to the block's witnesses into the coinbase's last
//! output and sets the merkle root.
void Commit(CBlock& block)
{
    CMutableTransaction mtx(*block.vtx[0]);
    uint256 commitment = BlockWitnessMerkleRoot(block, NULL);
    const std::vector<unsigned char> nonce(32, 0x00);
    CHash256().Write(commitment.begin(), 32).Write(&nonce[0], 32).Finalize(commitment.begin());
    memcpy(&mtx.vout.back().scriptPubKey[6], commitment.begin(), 32);
    block.vtx[0] = MakeTransactionRef(mtx);
    block.hashMerkleRoot = BlockMerkleRoot(block);
}

//! A block on the regtest tip with a committing coinbase and two witness
//! spends, which CheckBlock (proof of work aside) and ContextualCheckBlock accept.
CBlock ValidWitnessBlock()
{
    CBlock block;
    block.nVersion = 4;
    block.hashPrevBlock = chainActive.Tip()->GetBlockHash();
    block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
    block.nBits = 0x207fffff;
    block.vtx.push_back(CommittingCoinbase(true));
    block.vtx.push_back(WitnessSpend(1));
    block.vtx.push_back(WitnessSpend(2));
    Commit(block);
    return block;
}

//! What CheckBlock (proof of work aside) and then ContextualCheckBlock say of
//! the block, in the order AcceptBlock runs them: the reject reason of the first
//! refusal, empty when both accept, and whether that refusal carries the
//! corruption mark, which is how the two name a finding about the block's
//! contents against its header.
std::string BlockChecksRefusal(const CBlock& block, const CBlockIndex* pindexPrev, bool& marked)
{
    CValidationState state;
    marked = false;
    if (CheckBlock(block, state, false, true) && ContextualCheckBlock(block, state, pindexPrev))
        return "";
    marked = state.CorruptionPossible();
    return state.GetRejectReason();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mutated_block_tests, RegtestChainSetup)

// The merkle root: a mismatch, a repeated pair, and the 64-byte transaction
// that stands for an inner node.
BOOST_AUTO_TEST_CASE(merkle_root_mutations)
{
    std::string reason;
    CBlock block;

    // An empty block has the merkle root zero.
    block.hashMerkleRoot = uint256S("1");
    BOOST_CHECK(Mutated(block, false, &reason));
    BOOST_CHECK_EQUAL(reason, "bad-txnmrklroot");
    block.hashMerkleRoot.SetNull();
    BOOST_CHECK(!Mutated(block, false));

    // A coinbase alone: the root is its id.
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.resize(1);
    block.vtx.push_back(MakeTransactionRef(coinbase));
    BOOST_CHECK(block.vtx[0]->IsCoinBase());
    BOOST_CHECK(Mutated(block, false, &reason));
    BOOST_CHECK_EQUAL(reason, "bad-txnmrklroot");
    block.hashMerkleRoot = block.vtx[0]->GetHash();
    BOOST_CHECK(!Mutated(block, false));
    BOOST_CHECK(!Mutated(block, true));

    // Two transactions: the root is the hash of the two ids.
    CMutableTransaction other;
    other.vin.resize(1);
    other.vin[0].prevout = COutPoint(uint256S("22"), 0);
    other.vout.resize(1);
    block.vtx.push_back(MakeTransactionRef(other));
    BOOST_CHECK(Mutated(block, false));
    const uint256 id0 = block.vtx[0]->GetHash(), id1 = block.vtx[1]->GetHash();
    block.hashMerkleRoot = Hash(id0.begin(), id0.end(), id1.begin(), id1.end());
    BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block).ToString());
    BOOST_CHECK(!Mutated(block, false));

    // Three transactions and the third again: the root is unchanged and the
    // block is another.
    CMutableTransaction third;
    third.vin.resize(1);
    third.vin[0].prevout = COutPoint(uint256S("33"), 0);
    third.vout.resize(1);
    block.vtx.push_back(MakeTransactionRef(third));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    BOOST_CHECK(!Mutated(block, false));
    block.vtx.push_back(block.vtx.back());
    BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block).ToString());
    BOOST_CHECK(Mutated(block, false, &reason));
    BOOST_CHECK_EQUAL(reason, "bad-txns-duplicate");

    // A coinbase of 64 bytes is no mutation.
    block.vtx.clear();
    CMutableTransaction small;
    small.vin.resize(1);
    small.vout.resize(1);
    small.vout[0].scriptPubKey.resize(4);
    block.vtx.push_back(MakeTransactionRef(small));
    BOOST_CHECK(block.vtx[0]->IsCoinBase());
    BOOST_CHECK_EQUAL(::GetSerializeSize(*block.vtx[0], SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS), 64U);
    block.hashMerkleRoot = block.vtx[0]->GetHash();
    BOOST_CHECK(!Mutated(block, false));
}

// Two transactions, and one 64-byte transaction whose bytes are their two ids
// (the three of Bitcoin Core's block_malleation test): the 64-byte one alone
// has the merkle root of the two.
BOOST_AUTO_TEST_CASE(a_64_byte_transaction_in_place_of_two)
{
    CMutableTransaction tx1, tx2, tx3;
    BOOST_REQUIRE(DecodeHexTx(tx1, "ff204bd0000000000000", true));
    BOOST_REQUIRE(DecodeHexTx(tx2, "8ae53c92000000000000", true));
    BOOST_REQUIRE(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", true));
    const uint256 id1 = tx1.GetHash(), id2 = tx2.GetHash();
    BOOST_REQUIRE(Hash(id1.begin(), id1.end(), id2.begin(), id2.end()) == tx3.GetHash());
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(CTransaction(tx3), SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS), 64U);

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(tx1));
    block.vtx.push_back(MakeTransactionRef(tx2));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    const uint256 root = block.hashMerkleRoot;
    // No coinbase and no 64-byte transaction: the check has no finding, and
    // CheckBlock refuses the block for its missing coinbase.
    BOOST_CHECK(!Mutated(block, false));
    BOOST_CHECK(!Mutated(block, true));

    block.vtx.clear();
    block.vtx.push_back(MakeTransactionRef(tx3));
    BOOST_CHECK(!block.vtx[0]->IsCoinBase());
    BOOST_CHECK(BlockMerkleRoot(block) == root);
    std::string reason;
    BOOST_CHECK(Mutated(block, false, &reason));
    BOOST_CHECK_EQUAL(reason, "bad-cb-missing");
    BOOST_CHECK(Mutated(block, true));
}

// The witness commitment.
BOOST_AUTO_TEST_CASE(witness_mutations)
{
    std::string reason;
    CBlock block = ValidWitnessBlock();
    BOOST_CHECK(!Mutated(block, true));

    // Where no commitment is expected, a witness is not allowed.
    BOOST_CHECK(Mutated(block, false, &reason));
    BOOST_CHECK_EQUAL(reason, "unexpected-witness");

    // A spend's witness changed: the same id, so the same merkle root.
    {
        CBlock changed = block;
        CMutableTransaction mtx(*changed.vtx[1]);
        mtx.vin[0].scriptWitness.stack[0].push_back(0x07);
        changed.vtx[1] = MakeTransactionRef(mtx);
        BOOST_CHECK(changed.vtx[1]->GetHash() == block.vtx[1]->GetHash());
        BOOST_CHECK(changed.hashMerkleRoot == BlockMerkleRoot(changed));
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-witness-merkle-match");
        // Committed to again, it is a block of its own.
        Commit(changed);
        BOOST_CHECK(!Mutated(changed, true));
    }

    // A spend's witness removed.
    {
        CBlock changed = block;
        CMutableTransaction mtx(*changed.vtx[2]);
        mtx.vin[0].scriptWitness.SetNull();
        changed.vtx[2] = MakeTransactionRef(mtx);
        BOOST_CHECK(changed.hashMerkleRoot == BlockMerkleRoot(changed));
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-witness-merkle-match");
    }

    // The coinbase's witness item: absent, of another size, or two of them.
    for (int form = 0; form < 3; form++) {
        CBlock changed = block;
        CMutableTransaction mtx(*changed.vtx[0]);
        if (form == 0) mtx.vin[0].scriptWitness.stack.clear();
        if (form == 1) mtx.vin[0].scriptWitness.stack[0].resize(31);
        if (form == 2) mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(32, 0x00));
        changed.vtx[0] = MakeTransactionRef(mtx);
        BOOST_CHECK(changed.hashMerkleRoot == BlockMerkleRoot(changed));
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-witness-nonce-size");
    }

    // Every witness removed, the coinbase's too: the form a peer serves when
    // asked without the witness flag.
    {
        CBlock changed = block;
        for (auto& tx : changed.vtx) {
            CMutableTransaction mtx(*tx);
            for (auto& in : mtx.vin) in.scriptWitness.SetNull();
            tx = MakeTransactionRef(mtx);
        }
        BOOST_CHECK(changed.hashMerkleRoot == BlockMerkleRoot(changed));
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-witness-nonce-size");
    }

    // No commitment output and a witness on a spend.
    {
        CBlock changed = block;
        CMutableTransaction mtx(*changed.vtx[0]);
        mtx.vout.pop_back();
        mtx.vin[0].scriptWitness.SetNull();
        changed.vtx[0] = MakeTransactionRef(mtx);
        changed.hashMerkleRoot = BlockMerkleRoot(changed);
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "unexpected-witness");
    }

    // Of two commitment outputs the last is the one read.
    {
        CBlock changed = block;
        CMutableTransaction mtx(*changed.vtx[0]);
        mtx.vout.push_back(mtx.vout.back());
        memset(&mtx.vout[1].scriptPubKey[6], 0x5a, 32);
        changed.vtx[0] = MakeTransactionRef(mtx);
        changed.hashMerkleRoot = BlockMerkleRoot(changed);
        BOOST_CHECK(!Mutated(changed, true));
        std::swap(mtx.vout[1], mtx.vout[2]);
        changed.vtx[0] = MakeTransactionRef(mtx);
        changed.hashMerkleRoot = BlockMerkleRoot(changed);
        BOOST_CHECK(Mutated(changed, true, &reason));
        BOOST_CHECK_EQUAL(reason, "bad-witness-merkle-match");
    }
}

// The check against CheckBlock and ContextualCheckBlock, which AcceptBlock
// runs on every block before it stores it. Three things hold for every case:
// a block the two accept is never refused by the check; a block the check
// refuses is one the two refuse; and where the two refuse a block with the
// corruption mark, the check refuses it with the same reason. One case shows
// where the reasons part: CheckBlock's transaction rules read the witness, so
// a witness changed past them is refused there first, without the mark, and
// by the check for its commitment.
BOOST_AUTO_TEST_CASE(agrees_with_the_block_checks)
{
    const CBlockIndex* pindexPrev = chainActive.Tip();
    BOOST_REQUIRE(pindexPrev != NULL);
    const bool fExpect = IsWitnessCommitmentExpected(pindexPrev);
    BOOST_CHECK(fExpect);

    struct Case {
        std::string name;
        CBlock block;
        std::string checks;  //!< the block checks' reason, empty when they accept
        std::string check;   //!< IsBlockMutated's reason, empty when it has no finding
    };
    std::vector<Case> cases;
    const CBlock valid = ValidWitnessBlock();
    cases.push_back({"two witness spends", valid, "", ""});
    {
        CBlock b;
        b.nVersion = 4;
        b.hashPrevBlock = valid.hashPrevBlock;
        b.nTime = valid.nTime;
        b.nBits = valid.nBits;
        b.vtx.push_back(CommittingCoinbase(true));
        Commit(b);
        cases.push_back({"coinbase alone with a commitment", b, "", ""});
        CMutableTransaction mtx(*b.vtx[0]);
        mtx.vout.pop_back();
        mtx.vin[0].scriptWitness.SetNull();
        b.vtx[0] = MakeTransactionRef(mtx);
        b.hashMerkleRoot = BlockMerkleRoot(b);
        cases.push_back({"coinbase alone with no commitment and no witness", b, "", ""});
    }
    {
        CBlock b = valid;
        b.hashMerkleRoot = uint256S("77");
        cases.push_back({"merkle root of another block", b, "bad-txnmrklroot", "bad-txnmrklroot"});
    }
    {
        CBlock b = valid;
        b.vtx.push_back(b.vtx.back());
        cases.push_back({"last transaction repeated", b, "bad-txns-duplicate", "bad-txns-duplicate"});
    }
    {
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[1]);
        mtx.vin[0].scriptWitness.stack[0].push_back(0x07);
        b.vtx[1] = MakeTransactionRef(mtx);
        cases.push_back({"a spend's witness changed", b, "bad-witness-merkle-match", "bad-witness-merkle-match"});
    }
    {
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[0]);
        mtx.vin[0].scriptWitness.stack.clear();
        b.vtx[0] = MakeTransactionRef(mtx);
        cases.push_back({"coinbase witness item removed", b, "bad-witness-nonce-size", "bad-witness-nonce-size"});
    }
    {
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[0]);
        mtx.vin[0].scriptWitness.stack[0].resize(33);
        b.vtx[0] = MakeTransactionRef(mtx);
        cases.push_back({"coinbase witness item of 33 bytes", b, "bad-witness-nonce-size", "bad-witness-nonce-size"});
    }
    {
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[0]);
        mtx.vout.pop_back();
        mtx.vin[0].scriptWitness.SetNull();
        b.vtx[0] = MakeTransactionRef(mtx);
        b.hashMerkleRoot = BlockMerkleRoot(b);
        cases.push_back({"witness spends and no commitment", b, "unexpected-witness", "unexpected-witness"});
    }
    {
        // The last witness item of an input must begin 0x00 (CheckTransaction,
        // inside CheckBlock). A witness changed past that rule fails there,
        // ahead of the commitment, and without the mark.
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[1]);
        mtx.vin[0].scriptWitness.stack[0][0] = 0x01;
        b.vtx[1] = MakeTransactionRef(mtx);
        cases.push_back({"a spend's witness changed so that its last item begins 0x01", b, "bad-txns-requires-dilithium", "bad-witness-merkle-match"});
        mtx.vin[0].scriptWitness.SetNull();
        b.vtx[1] = MakeTransactionRef(mtx);
        cases.push_back({"a spend's witness removed", b, "bad-txns-requires-dilithium", "bad-witness-merkle-match"});
    }
    {
        // A finding of another kind: the contents are the block's own and a
        // transaction is not final. The check has no finding.
        CBlock b = valid;
        CMutableTransaction mtx(*b.vtx[1]);
        mtx.nLockTime = 2000000000;
        mtx.vin[0].nSequence = 0;
        b.vtx[1] = MakeTransactionRef(mtx);
        Commit(b);
        cases.push_back({"a transaction that is not final", b, "bad-txns-nonfinal", ""});
    }

    for (const Case& c : cases) {
        bool marked = false;
        const std::string checks = BlockChecksRefusal(c.block, pindexPrev, marked);
        std::string check;
        const bool mutated = Mutated(c.block, fExpect, &check);
        BOOST_CHECK_MESSAGE(checks == c.checks, c.name << ": the block checks say \"" << checks << "\"");
        BOOST_CHECK_MESSAGE(check == c.check, c.name << ": IsBlockMutated says \"" << check << "\"");
        // Accepted by the two: never refused by the check.
        if (checks.empty())
            BOOST_CHECK_MESSAGE(!mutated, c.name << ": the check refuses a block the block checks accept");
        // Refused by the check: refused by the two.
        if (mutated)
            BOOST_CHECK_MESSAGE(!checks.empty(), c.name << ": the check refuses a block the block checks accept");
        // Marked by the two: refused by the check, for the same reason.
        if (marked)
            BOOST_CHECK_MESSAGE(mutated && check == checks, c.name << ": \"" << check << "\" against \"" << checks << "\"");
    }
}

// The condition under which the commitment rule applies holds from the first
// block on every network: SegWit is always active in every height tier, and
// that state is given before the previous block is read. A block of any
// height is therefore judged with the commitment expected, by
// ContextualCheckBlock and by the check alike.
BOOST_FIXTURE_TEST_CASE(the_commitment_is_expected_on_every_network, BasicTestingSetup)
{
    for (const std::string& net : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::STAGENET, CBaseChainParams::REGTEST}) {
        const CChainParams& params = Params(net);
        BOOST_CHECK(!params.ConsensusTiers().empty());
        for (const Consensus::Params* tier : params.ConsensusTiers()) {
            BOOST_CHECK_MESSAGE(tier->vDeployments[Consensus::DEPLOYMENT_SEGWIT].nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                net << ": a tier where SegWit is not always active");
            VersionBitsCache cache;
            BOOST_CHECK_MESSAGE(VersionBitsState(NULL, *tier, Consensus::DEPLOYMENT_SEGWIT, cache) == THRESHOLD_ACTIVE, net);
        }
    }
    // The selected network, as the node asks it, for the genesis position.
    BOOST_CHECK(IsWitnessCommitmentExpected(NULL));
}

BOOST_AUTO_TEST_SUITE_END()
