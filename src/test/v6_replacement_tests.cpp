// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// v6_replacement_tests.cpp — the mempool's replacement rule for a spend of a
// witness v6 (P2WSH-Dilithium) output that carries a lock time.
//
// A mempool transaction opts out of replacement when every one of its inputs
// has a sequence of 0xfffffffe or above. While the v6 rules are active, a
// transaction with a lock time other than zero has no such opt-out against a
// transaction that spends the same v6 output: the fee rules alone decide.
// A spend by a branch with OP_CHECKLOCKTIMEVERIFY and an operand above zero
// has to set a lock time, so the refund of a hashed time-lock contract cannot
// hold its place by its sequence numbers against a claim that pays more. A
// branch with an operand of zero has no time lock. A spend with a lock time
// of zero keeps the opt-out, so a claim that waits is not replaced by a
// refund.
// The rule is the mempool's alone: a block may hold either spend.
//
// The suite funds the hashed time-lock template in a mined regtest block and
// gives the mempool its refund and its claim in both orders, with the fee
// rules at their edges, with inputs of another witness version beside the
// contract's, with the v6 deployment dormant and with replacement switched
// off.

#include "amount.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/params.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "key.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "test/dilithium_chain_setup.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

//! The height the refund branch waits for, below the fixture's tip.
const int64_t REFUND_HEIGHT = 100;

//! A sequence that leaves a lock time in force and does not signal replacement.
const uint32_t NO_SIGNAL = 0xfffffffe;
//! The highest sequence that signals replacement.
const uint32_t SIGNAL = 0xfffffffd;

//! The fee of the spend that waits, and of one that pays well above it.
const CAmount LOW = COIN / 100;
const CAmount HIGH = COIN;

const std::string CONFLICT = "txn-mempool-conflict";

valtype Sha256(const valtype& m)
{
    valtype h(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(m.data(), m.size()).Finalize(h.data());
    return h;
}

CScript V6ProgramFor(const CScript& witnessScript)
{
    return CScript() << OP_6 << Sha256(valtype(witnessScript.begin(), witnessScript.end()));
}

//! A party to the contract: an ML-DSA-44 key and the key hash the script
//! commits to.
struct Party {
    CKey key;
    valtype pub;      //!< the raw 1,312-byte key, as the witness carries it
    valtype keyhash;  //!< SHA256 of it, the script literal

    Party()
    {
        key.MakeNewKey(true);
        const CPubKey pk = key.GetPubKey();  // a local first: begin() and end() of one object
        pub.assign(pk.begin(), pk.end());
        keyhash = Sha256(pub);
    }

    //! SIGHASH_ALL over the witnessScript as scriptCode, input nIn.
    valtype Sign(const CScript& ws, const CMutableTransaction& mtx, unsigned int nIn, CAmount amount) const
    {
        const CTransaction tx(mtx);
        const uint256 sighash = SignatureHash(ws, tx, nIn, SIGHASH_ALL, amount, SIGVERSION_WITNESS_V0, nullptr);
        valtype sig;
        BOOST_REQUIRE(key.Sign(sighash, sig));
        sig.push_back((unsigned char)SIGHASH_ALL);
        return sig;
    }
};

//! The hashed time-lock template: the claim on the IF branch, the refund on
//! the ELSE branch.
CScript HtlcScript(const valtype& H, const Party& payee, const Party& payer)
{
    CScript s;
    s << OP_IF
        << OP_SIZE << CScriptNum(32) << OP_EQUALVERIFY
        << OP_SHA256 << H << OP_EQUALVERIFY << payee.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ELSE
        << CScriptNum(REFUND_HEIGHT) << OP_CHECKLOCKTIMEVERIFY << OP_DROP
        << payer.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ENDIF;
    return s;
}

//! What AcceptToMemoryPool said of a transaction.
struct RelayVerdict {
    bool accepted;
    std::string reason;
};

//! Moves the regtest activation height of the v6 deployment, on every consensus
//! tier, for the life of the object, and puts back the height it found.
struct ScopedV6ActivationHeight {
    const int previous;
    explicit ScopedV6ActivationHeight(int nHeight)
        : previous(Params().GetConsensus(0).vDeployments[Consensus::DEPLOYMENT_P2WSH_DILITHIUM].nActivationHeight)
    {
        UpdateRegtestActivationHeight(Consensus::DEPLOYMENT_P2WSH_DILITHIUM, nHeight);
        SelectParams(CBaseChainParams::REGTEST);
    }
    ~ScopedV6ActivationHeight()
    {
        UpdateRegtestActivationHeight(Consensus::DEPLOYMENT_P2WSH_DILITHIUM, previous);
        SelectParams(CBaseChainParams::REGTEST);
    }
};

//! Sets fEnableReplacement, the value of -mempoolreplacement, for the life of
//! the object and puts back what it found.
struct ScopedReplacement {
    const bool previous;
    explicit ScopedReplacement(bool value) : previous(fEnableReplacement) { fEnableReplacement = value; }
    ~ScopedReplacement() { fEnableReplacement = previous; }
};

enum Branch { CLAIM, REFUND };

struct ReplacementSetup : public DilithiumChainSetup {
    const Party payee, payer;
    const valtype secret;
    const CScript ws;
    CMutableTransaction F;
    unsigned int nContracts;
    CAmount each;

    ReplacementSetup() : secret(32, 0x07), ws(HtlcScript(Sha256(secret), payee, payer)), nContracts(0), each(0) {}

    ~ReplacementSetup() { mempool.clear(); }

    //! F: coinbase[0] to `contracts` outputs of the contract and then `plain`
    //! witness v1 outputs of the fixture's key. F is mined, or with `mined`
    //! false it waits in the mempool.
    void Fund(unsigned int contracts, unsigned int plain = 0, bool mined = true)
    {
        BOOST_REQUIRE_MESSAGE(fRequireStandard,
            "unit tests must run with fRequireStandard set, as mainnet and stagenet do");
        BOOST_REQUIRE_MESSAGE(fEnableReplacement, "replacement is on by default");
        nContracts = contracts;
        const CAmount cbValue = coinbaseTxns[0].vout[0].nValue;
        each = (cbValue - HIGH) / (CAmount)(contracts + plain);
        BOOST_REQUIRE(each > 100 * HIGH);
        F.nVersion = 2;
        F.vin.push_back(CTxIn(COutPoint(coinbaseTxns[0].GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        for (unsigned int i = 0; i < contracts; ++i)
            F.vout.push_back(CTxOut(each, V6ProgramFor(ws)));
        for (unsigned int i = 0; i < plain; ++i)
            F.vout.push_back(CTxOut(each, coinbaseSpk));
        SignInput(F, 0, coinbaseSpk, cbValue);
        BOOST_REQUIRE(chainActive.Height() > REFUND_HEIGHT);
        if (!mined) {
            Waits(F);
            return;
        }
        const CBlock bF = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, F), coinbaseSpk);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == bF.GetHash(), "the funding block must connect");
    }

    //! The index in F of plain output j.
    unsigned int Plain(unsigned int j) const { return nContracts + j; }

    //! A transaction that spends the outputs `outs` of F in that order, each
    //! input with `sequence`, and pays everything but `fee` to one witness v1
    //! output. A contract output is spent by `branch`, as the builders send
    //! it: [sig] [key] [secret] [true selector] [witnessScript] [0x00 and the
    //! key] for a claim, [sig] [key] [false selector] [witnessScript] [0x00
    //! and the key] for a refund. A plain output is spent by the fixture's
    //! key.
    CMutableTransaction Spend(Branch branch, const std::vector<unsigned int>& outs, CAmount fee, uint32_t sequence, uint32_t lockTime) const
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = lockTime;
        for (const unsigned int n : outs)
            S.vin.push_back(CTxIn(COutPoint(F.GetHash(), n), CScript(), sequence));
        S.vout.push_back(CTxOut(each * (CAmount)outs.size() - fee, coinbaseSpk));
        for (unsigned int i = 0; i < outs.size(); ++i) {
            if (outs[i] >= nContracts) {
                const_cast<ReplacementSetup*>(this)->SignInput(S, i, coinbaseSpk, each);
                continue;
            }
            const Party& signer = branch == CLAIM ? payee : payer;
            std::vector<valtype>& stack = S.vin[i].scriptWitness.stack;
            stack.clear();
            stack.push_back(signer.Sign(ws, S, i, each));
            stack.push_back(signer.pub);
            if (branch == CLAIM) {
                stack.push_back(secret);
                stack.push_back(valtype(1, 0x01));
            } else {
                stack.push_back(valtype());
            }
            stack.push_back(valtype(ws.begin(), ws.end()));
            stack.push_back(PrefixedPubkey(signer.pub));
        }
        return S;
    }

    //! The claim of contract output n as the builders send it: no lock time,
    //! and a sequence that does not signal replacement.
    CMutableTransaction Claim(unsigned int n, CAmount fee) const { return Spend(CLAIM, {n}, fee, NO_SIGNAL, 0); }

    //! A refund of contract output n at the refund height whose sequence does
    //! not signal replacement.
    CMutableTransaction Refund(unsigned int n, CAmount fee) const { return Spend(REFUND, {n}, fee, NO_SIGNAL, REFUND_HEIGHT); }

    //! A transaction that spends output 0 of `parent`, a witness v1 output of
    //! the fixture's key, and pays `fee`.
    CMutableTransaction Child(const CMutableTransaction& parent, CAmount fee)
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.vin.push_back(CTxIn(COutPoint(parent.GetHash(), 0), CScript(), CTxIn::SEQUENCE_FINAL));
        S.vout.push_back(CTxOut(parent.vout[0].nValue - fee, coinbaseSpk));
        SignInput(S, 0, coinbaseSpk, parent.vout[0].nValue);
        return S;
    }

    //! Gives the transaction to the mempool, which keeps it when it accepts.
    RelayVerdict Relay(const CMutableTransaction& S)
    {
        LOCK(cs_main);
        CValidationState st;
        RelayVerdict v;
        v.accepted = AcceptToMemoryPool(mempool, st, MakeTransactionRef(S), false, nullptr, nullptr, true, 0);
        v.reason = v.accepted ? std::string("accepted") : FormatStateMessage(st);
        BOOST_TEST_MESSAGE("relay: " << v.reason);
        return v;
    }

    //! The transaction enters an empty place in the mempool.
    void Waits(const CMutableTransaction& S)
    {
        const RelayVerdict v = Relay(S);
        BOOST_REQUIRE_MESSAGE(v.accepted, "the spend that waits must be accepted; got: " << v.reason);
        BOOST_REQUIRE(Pending(S));
    }

    bool Pending(const CMutableTransaction& S) const { return mempool.exists(S.GetHash()); }

    //! The size the mempool prices a transaction it holds at.
    size_t SizeInPool(const CMutableTransaction& S) const
    {
        LOCK(mempool.cs);
        const CTxMemPool::txiter it = mempool.mapTx.find(S.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        return it->GetTxSize();
    }

    bool Unspent(unsigned int n) const
    {
        LOCK(cs_main);
        const CCoins* coins = pcoinsTip->AccessCoins(F.GetHash());
        return coins != nullptr && coins->IsAvailable(n);
    }

    //! `S` is refused as a conflict and `waiting` keeps its place.
    void CheckRefusedAsConflict(const CMutableTransaction& S, const CMutableTransaction& waiting, const std::string& what)
    {
        const RelayVerdict v = Relay(S);
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find(CONFLICT) != std::string::npos,
            what << " must be refused as a conflict; got: " << v.reason);
        BOOST_CHECK_MESSAGE(Pending(waiting) && !Pending(S), what << " must leave the waiting spend in the mempool");
    }

    //! `S` is accepted and `replaced` leaves the mempool.
    void CheckReplaces(const CMutableTransaction& S, const CMutableTransaction& replaced, const std::string& what)
    {
        const RelayVerdict v = Relay(S);
        BOOST_CHECK_MESSAGE(v.accepted, what << " must replace the waiting spend; got: " << v.reason);
        BOOST_CHECK_MESSAGE(Pending(S) && !Pending(replaced), what << " must take the place of the waiting spend");
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(v6_replacement_tests, ReplacementSetup)

// The case the rule is for. After the lock height the payer sends a refund
// whose one input has sequence 0xfffffffe: the lock time holds, as
// OP_CHECKLOCKTIMEVERIFY asks, and no input signals replacement. The payee's
// claim, which shows the preimage and pays more, takes its place and is mined.
BOOST_AUTO_TEST_CASE(a_claim_that_pays_more_replaces_a_refund_that_does_not_signal)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    BOOST_CHECK_EQUAL(refund.nLockTime, (uint32_t)REFUND_HEIGHT);
    BOOST_CHECK_EQUAL(refund.vin[0].nSequence, NO_SIGNAL);
    Waits(refund);

    const CMutableTransaction claim = Claim(0, HIGH);
    CheckReplaces(claim, refund, "a claim that pays more than a refund without a signal");

    BOOST_CHECK(Unspent(0));
    const CBlock block = CreateAndProcessBlock({claim}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the claim must connect");
    BOOST_CHECK(!Unspent(0));
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// The payer's own second refund at a higher fee replaces the first too: the
// rule reads the waiting transaction's lock time and the output contested,
// and no more of the transaction that arrives than the fee rules read.
BOOST_AUTO_TEST_CASE(a_refund_that_pays_more_replaces_a_refund_that_does_not_signal)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    CheckReplaces(Refund(0, HIGH), refund, "a refund that pays more than a refund without a signal");
}

// The other order. A claim as the builders send it has no lock time and a
// sequence that does not signal, and it keeps its place: against a refund
// that pays more, with either sequence, and against a second claim that pays
// more. A claim's fee is raised by a child.
BOOST_AUTO_TEST_CASE(a_claim_that_waits_is_not_replaced)
{
    Fund(1);
    const CMutableTransaction claim = Claim(0, LOW);
    BOOST_CHECK_EQUAL(claim.nLockTime, 0u);
    BOOST_CHECK_EQUAL(claim.vin[0].nSequence, NO_SIGNAL);
    Waits(claim);

    CheckRefusedAsConflict(Refund(0, HIGH), claim, "a refund that pays more than a waiting claim");
    CheckRefusedAsConflict(Spend(REFUND, {0}, HIGH, SIGNAL, REFUND_HEIGHT), claim,
        "a refund that signals and pays more than a waiting claim");
    CheckRefusedAsConflict(Claim(0, HIGH), claim, "a second claim that pays more than a waiting claim");

    // The same with every sequence final and no lock time.
    mempool.clear();
    const CMutableTransaction final = Spend(CLAIM, {0}, LOW, CTxIn::SEQUENCE_FINAL, 0);
    Waits(final);
    CheckRefusedAsConflict(Refund(0, HIGH), final, "a refund that pays more than a waiting claim of final sequence");
}

// The lock time of the waiting transaction is what the rule reads, in every
// form a transaction can carry one: a spend that sets a lock time has no
// opt-out, whether its sequences leave the lock time in force (0xfffffffe) or
// switch it off (0xffffffff).
BOOST_AUTO_TEST_CASE(a_waiting_spend_with_a_lock_time_has_no_opt_out)
{
    Fund(1);
    for (const uint32_t sequence : {NO_SIGNAL, CTxIn::SEQUENCE_FINAL}) {
        const CMutableTransaction locked = Spend(CLAIM, {0}, LOW, sequence, 1);
        Waits(locked);
        CheckReplaces(Refund(0, HIGH), locked, "a refund that pays more than a claim that set a lock time");
        mempool.clear();
    }
}

// Every fee rule of replacement still decides. The claim is the larger
// transaction, so at the refund's fee its rate is lower; a claim at a higher
// rate that adds less than the relay increment for its size is refused, and
// one that adds the increment is taken.
BOOST_AUTO_TEST_CASE(the_fee_rules_refuse_a_replacement_that_does_not_pay_for_it)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    const size_t refundSize = SizeInPool(refund);

    // A lower fee, and the same fee: the rate of the replacement is not higher.
    for (const CAmount fee : {LOW / 2, LOW}) {
        const RelayVerdict v = Relay(Claim(0, fee));
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("insufficient fee") != std::string::npos &&
                            v.reason.find("new feerate") != std::string::npos,
            "a claim paying " << fee << " over a refund paying " << LOW << " must be refused on its rate; got: " << v.reason);
        BOOST_CHECK(Pending(refund));
    }

    // A higher rate, and less than the increment above the refund's fee.
    const size_t claimSize = (size_t)GetVirtualTransactionSize(CTransaction(Claim(0, LOW)));
    BOOST_REQUIRE(claimSize > refundSize);
    const CAmount increment = ::incrementalRelayFee.GetFee(claimSize);
    BOOST_REQUIRE(increment > 1);
    const CAmount short1 = LOW + increment - 1;
    BOOST_REQUIRE_MESSAGE(CFeeRate(short1, claimSize) > CFeeRate(LOW, refundSize),
        "the claim one unit short of the increment must already pay the higher rate");
    const RelayVerdict shortBy1 = Relay(Claim(0, short1));
    BOOST_CHECK_MESSAGE(!shortBy1.accepted && shortBy1.reason.find("not enough additional fees to relay") != std::string::npos,
        "a claim one unit short of the increment must be refused; got: " << shortBy1.reason);
    BOOST_CHECK(Pending(refund));

    CheckReplaces(Claim(0, LOW + increment), refund, "a claim that adds the increment");
}

// What waits below the refund counts. The claim pays at least the fees of the
// refund and of its descendants together, and takes the place of all of them.
BOOST_AUTO_TEST_CASE(a_claim_pays_for_the_descendants_of_the_refund_it_replaces)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    const CMutableTransaction child = Child(refund, 2 * HIGH);
    Waits(refund);
    Waits(child);

    const RelayVerdict v = Relay(Claim(0, HIGH));
    BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("less fees than conflicting txs") != std::string::npos,
        "a claim that pays more than the refund and less than the refund and its child must be refused; got: " << v.reason);
    BOOST_CHECK(Pending(refund) && Pending(child));

    const CMutableTransaction claim = Claim(0, 4 * HIGH);
    CheckReplaces(claim, refund, "a claim that pays more than the refund and its child");
    BOOST_CHECK_MESSAGE(!Pending(child), "the child of the replaced refund leaves the mempool with it");
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// The rule is for a v6 output. A spend of a witness v1 output that sets a
// lock time and does not signal keeps its opt-out, and so does a spend of
// two such outputs against a transaction that contests both.
BOOST_AUTO_TEST_CASE(a_spend_of_no_v6_output_keeps_its_opt_out)
{
    Fund(1, 2);
    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    Waits(plain);
    CheckRefusedAsConflict(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, REFUND_HEIGHT), plain,
        "a second spend of a witness v1 output that pays more");
    mempool.clear();

    const CMutableTransaction two = Spend(REFUND, {Plain(0), Plain(1)}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    Waits(two);
    const std::vector<unsigned int> orders[] = {{Plain(0), Plain(1)}, {Plain(1), Plain(0)}};
    for (const std::vector<unsigned int>& order : orders) {
        CheckRefusedAsConflict(Spend(REFUND, order, HIGH, NO_SIGNAL, 0), two,
            "a spend of both witness v1 outputs of a waiting transaction");
    }
}

// A waiting refund with an input of another kind beside the contract's. The
// output contested is what the rule reads: a transaction that spends the
// contract output replaces the refund, whatever the order of its own inputs,
// and one that spends only the other input does not.
BOOST_AUTO_TEST_CASE(with_mixed_inputs_the_contested_output_decides)
{
    Fund(1, 2);
    const std::vector<unsigned int> orders[] = {{0, Plain(0)}, {Plain(0), 0}};

    for (const std::vector<unsigned int>& waitingOrder : orders) {
        const CMutableTransaction refund = Spend(REFUND, waitingOrder, LOW, NO_SIGNAL, REFUND_HEIGHT);

        // The contract output alone.
        Waits(refund);
        CheckReplaces(Claim(0, HIGH), refund, "a claim of the contract output over a refund with a second input");
        mempool.clear();

        // The other input alone.
        Waits(refund);
        CheckRefusedAsConflict(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), refund,
            "a spend of the refund's witness v1 input alone");
        mempool.clear();

        // Both, in each order of the arriving transaction's inputs.
        for (const std::vector<unsigned int>& arrivingOrder : orders) {
            Waits(refund);
            CheckReplaces(Spend(CLAIM, arrivingOrder, HIGH, NO_SIGNAL, 0), refund,
                "a claim that spends both inputs of the refund");
            mempool.clear();
        }
    }
}

// Two waiting transactions. The arriving one contests the contract output of
// the refund and a witness v1 output of a second transaction that opts out.
// The second keeps its opt-out, so the arriving transaction is refused, in
// each order of its inputs, and both waiting transactions stay.
BOOST_AUTO_TEST_CASE(each_conflict_is_judged_by_its_own_contested_output)
{
    Fund(1, 1);
    const CMutableTransaction refund = Refund(0, LOW);
    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    Waits(refund);
    Waits(plain);

    const std::vector<unsigned int> orders[] = {{0, Plain(0)}, {Plain(0), 0}};
    for (const std::vector<unsigned int>& order : orders) {
        CheckRefusedAsConflict(Spend(CLAIM, order, 4 * HIGH, NO_SIGNAL, 0), plain,
            "a transaction that also contests a witness v1 output of a spend that opts out");
        BOOST_CHECK(Pending(refund));
    }
}

// Two refunds of two contract outputs wait. One transaction that claims both
// replaces both.
BOOST_AUTO_TEST_CASE(one_claim_replaces_the_refunds_of_two_contract_outputs)
{
    Fund(2);
    const CMutableTransaction refund0 = Refund(0, LOW);
    const CMutableTransaction refund1 = Refund(1, LOW);
    Waits(refund0);
    Waits(refund1);

    const CMutableTransaction claim = Spend(CLAIM, {0, 1}, HIGH, NO_SIGNAL, 0);
    CheckReplaces(claim, refund0, "a claim of two contract outputs");
    BOOST_CHECK(!Pending(refund1));
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// The contract output need not be in a block. With the funding transaction
// in the mempool, the output contested is read from it: the claim replaces
// the refund, the funding transaction stays, and a block holds both.
BOOST_AUTO_TEST_CASE(a_claim_replaces_a_refund_of_an_output_that_waits_in_the_mempool)
{
    Fund(1, 0, false);
    BOOST_REQUIRE(Pending(F) && !Unspent(0));
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    const CMutableTransaction claim = Claim(0, HIGH);
    CheckReplaces(claim, refund, "a claim that pays more than a refund of an unconfirmed contract output");
    BOOST_CHECK(Pending(F));
    BOOST_CHECK_EQUAL(mempool.size(), 2u);

    // A claim with no lock time keeps its place there too.
    CheckRefusedAsConflict(Refund(0, 4 * HIGH), claim, "a refund that pays more than a waiting claim of an unconfirmed output");

    const CBlock block = CreateAndProcessBlock({F, claim}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the funding transaction and the claim must connect");
    BOOST_CHECK(!Unspent(0));
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// The rule follows the v6 deployment. A refund taken while v6 was active
// waits; with the next block below the v6 height, the claim is refused as a
// conflict, as it was before the rule.
BOOST_AUTO_TEST_CASE(the_rule_waits_for_the_v6_height)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefusedAsConflict(Claim(0, HIGH), refund, "a claim while the v6 deployment is dormant");
}

// -mempoolreplacement=0 is the operator's switch for every replacement, and
// the rule sits under it.
BOOST_AUTO_TEST_CASE(nothing_is_replaced_with_replacement_switched_off)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    ScopedReplacement off(false);
    CheckRefusedAsConflict(Claim(0, HIGH), refund, "a claim with -mempoolreplacement=0");
}

// A waiting refund that signals was replaceable before the rule and is still.
BOOST_AUTO_TEST_CASE(a_refund_that_signals_is_replaced_as_before)
{
    Fund(1);
    const CMutableTransaction refund = Spend(REFUND, {0}, LOW, SIGNAL, REFUND_HEIGHT);
    Waits(refund);
    CheckReplaces(Claim(0, HIGH), refund, "a claim that pays more than a refund that signals");
}

// The rule reads the output contested from the chain state. A transaction it
// then refuses leaves no entry in the coins cache that was not there before:
// the cache is emptied, a spend with a lock time waits, and a refused
// conflict leaves the funding transaction out of the cache.
BOOST_AUTO_TEST_CASE(a_refused_conflict_leaves_no_entry_in_the_coins_cache)
{
    Fund(1, 1);
    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    Waits(plain);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->Flush());
        BOOST_REQUIRE(!pcoinsTip->HaveCoinsInCache(F.GetHash()));
    }
    CheckRefusedAsConflict(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, REFUND_HEIGHT), plain,
        "a second spend of a witness v1 output, with the cache empty,");
    LOCK(cs_main);
    BOOST_CHECK_MESSAGE(!pcoinsTip->HaveCoinsInCache(F.GetHash()),
        "a refused conflict must leave the funding transaction out of the coins cache");
}

// A refund that does not signal waits after the lock height. A second
// transaction spends the contract output by the claim branch with a witness
// v1 output beside it, signals replacement and pays more. A third spends that
// witness v1 output alone and pays more again. After the three, a spend of
// the contract output still waits in the mempool.
BOOST_AUTO_TEST_CASE(a_spend_of_the_contract_output_waits_after_the_claim_that_replaced_a_refund_is_replaced)
{
    Fund(1, 1);
    const COutPoint contract(F.GetHash(), 0);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, 10 * LOW, SIGNAL, 0);
    const RelayVerdict first = Relay(claim);
    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0);
    const RelayVerdict second = Relay(plain);

    bool fSpendWaits = false;
    {
        LOCK(mempool.cs);
        fSpendWaits = mempool.mapNextTx.find(contract) != mempool.mapNextTx.end();
    }
    BOOST_CHECK_MESSAGE(fSpendWaits,
        "a spend of the contract output must still wait in the mempool. The claim with a second input: " << first.reason
        << "; the spend of that input alone: " << second.reason
        << "; the refund waits: " << Pending(refund) << "; the claim waits: " << Pending(claim)
        << "; transactions in the mempool: " << mempool.size());
}

BOOST_AUTO_TEST_SUITE_END()
