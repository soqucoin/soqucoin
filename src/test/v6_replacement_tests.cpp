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
// Three rules stand beside it, under the same v6 height. A transaction that
// takes the place of a waiting spend of a v6 output spends that output too:
// one that reaches the waiting spend through an input of another kind is
// refused, so after a replacement a spend of the v6 output still waits. A
// transaction that spends two or more v6 outputs is taken only with a lock
// time of zero and no replacement signal, the form that is never replaced.
// And a transaction that spends a v6 output spends no output of a waiting
// transaction, unless that transaction made every v6 output it spends.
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

//! The whole verdict of the three refusals, as FormatStateMessage prints it.
const std::string OPTED_OUT = "txn-mempool-conflict (code 258)";
const std::string KEPT = "txn-mempool-conflict-v6-spend-kept (code 258)";
std::string Bound(unsigned int inputs)
{
    return strprintf("v6-multi-input-replaceable, %u witness v6 inputs with a lock time or a replacement signal (code 64)", inputs);
}
std::string Unconfirmed(unsigned int input)
{
    return strprintf("v6-unconfirmed-input, input %u spends an output of a waiting transaction that did not make each witness v6 output spent (code 64)", input);
}

//! Counts what a coins cache asks of the view below it.
struct CountingView : public CCoinsViewBacked {
    mutable unsigned int nReads;
    explicit CountingView(CCoinsView* base) : CCoinsViewBacked(base), nReads(0) {}
    bool GetCoins(const uint256& txid, CCoins& coins) const
    {
        ++nReads;
        return CCoinsViewBacked::GetCoins(txid, coins);
    }
    bool HaveCoins(const uint256& txid) const
    {
        ++nReads;
        return CCoinsViewBacked::HaveCoins(txid);
    }
};

//! Empties the chain state's cache and puts a counting view below it for the
//! life of the object.
struct ScopedCountedChainState {
    CountingView counting;
    ScopedCountedChainState() : counting(pcoinsdbview)
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->Flush());
        pcoinsTip->SetBackend(counting);
    }
    ~ScopedCountedChainState()
    {
        LOCK(cs_main);
        pcoinsTip->SetBackend(*pcoinsdbview);
    }
};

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
    //! The score a refusal gives the sender, 0 when it gives none.
    int score;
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

//! Sets fRequireStandard for the life of the object and puts back what it
//! found.
struct ScopedRequireStandard {
    const bool previous;
    explicit ScopedRequireStandard(bool value) : previous(fRequireStandard) { fRequireStandard = value; }
    ~ScopedRequireStandard() { fRequireStandard = previous; }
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
            SignContract(S, i, each, branch);
        }
        return S;
    }

    //! Puts on input i of `S` the witness that spends a contract output of
    //! `value` by `branch`.
    void SignContract(CMutableTransaction& S, unsigned int i, CAmount value, Branch branch) const
    {
        const Party& signer = branch == CLAIM ? payee : payer;
        std::vector<valtype>& stack = S.vin[i].scriptWitness.stack;
        stack.clear();
        stack.push_back(signer.Sign(ws, S, i, value));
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

    //! An output to spend: where it is, what it holds, and whether it is an
    //! output of the contract or a witness v1 output of the fixture's key.
    struct Coin {
        COutPoint out;
        CAmount value;
        bool contract;
    };

    Coin Contract(unsigned int n) const { return Coin{COutPoint(F.GetHash(), n), each, true}; }
    Coin PlainCoin(unsigned int j) const { return Coin{COutPoint(F.GetHash(), Plain(j)), each, false}; }
    //! Output 0 of `tx`.
    static Coin OutputOf(const CMutableTransaction& tx, bool contract = false)
    {
        return Coin{COutPoint(tx.GetHash(), 0), tx.vout[0].nValue, contract};
    }
    //! `a` and `b`, in that order or the other.
    static std::vector<Coin> Ordered(const Coin& a, const Coin& b, bool aFirst)
    {
        return aFirst ? std::vector<Coin>{a, b} : std::vector<Coin>{b, a};
    }

    //! A transaction that spends `coins` in that order, each input with
    //! `sequence`, and pays everything but `fee` to one output: a witness v1
    //! output of the fixture's key, or with `toContract` an output of the
    //! contract. A contract output is spent by `branch`.
    CMutableTransaction SpendCoins(Branch branch, const std::vector<Coin>& coins, CAmount fee, uint32_t sequence, uint32_t lockTime, bool toContract = false)
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = lockTime;
        CAmount total = 0;
        for (const Coin& coin : coins) {
            S.vin.push_back(CTxIn(coin.out, CScript(), sequence));
            total += coin.value;
        }
        S.vout.push_back(CTxOut(total - fee, toContract ? V6ProgramFor(ws) : coinbaseSpk));
        for (unsigned int i = 0; i < coins.size(); ++i) {
            if (coins[i].contract)
                SignContract(S, i, coins[i].value, branch);
            else
                SignInput(S, i, coinbaseSpk, coins[i].value);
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
    //! the fixture's key, with `sequence`, and pays `fee`.
    CMutableTransaction Child(const CMutableTransaction& parent, CAmount fee, uint32_t sequence = CTxIn::SEQUENCE_FINAL)
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.vin.push_back(CTxIn(COutPoint(parent.GetHash(), 0), CScript(), sequence));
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
        v.score = 0;
        st.IsInvalid(v.score);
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

    //! `S` is refused with exactly `verdict` and does not enter the mempool.
    void CheckRefusedWith(const CMutableTransaction& S, const std::string& verdict, const std::string& what)
    {
        const RelayVerdict v = Relay(S);
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason == verdict,
            what << " must be refused with \"" << verdict << "\"; got: " << v.reason);
        BOOST_CHECK_MESSAGE(!Pending(S), what << " must not enter the mempool");
    }

    //! `S` is refused with exactly `verdict`, the sender is not scored, and
    //! `S` does not enter the mempool.
    void CheckRefusedUnscored(const CMutableTransaction& S, const std::string& verdict, const std::string& what)
    {
        const RelayVerdict v = Relay(S);
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason == verdict,
            what << " must be refused with \"" << verdict << "\"; got: " << v.reason);
        BOOST_CHECK_MESSAGE(v.score == 0, what << " must not score the sender; got: " << v.score);
        BOOST_CHECK_MESSAGE(!Pending(S), what << " must not enter the mempool");
    }

    //! A spend of contract output n waits in the mempool.
    bool SpendWaits(unsigned int n) const
    {
        LOCK(mempool.cs);
        return mempool.mapNextTx.find(COutPoint(F.GetHash(), n)) != mempool.mapNextTx.end();
    }

    //! The witness v6 outputs the mempool entry of `S` records.
    std::vector<COutPoint> Recorded(const CMutableTransaction& S) const
    {
        LOCK(mempool.cs);
        const CTxMemPool::txiter it = mempool.mapTx.find(S.GetHash());
        BOOST_REQUIRE(it != mempool.mapTx.end());
        return it->GetWitnessV6Prevouts();
    }

    //! Puts `S` in the mempool with no check, its entry holding the record of
    //! the contract outputs it spends that acceptance would have written.
    void Place(const CMutableTransaction& S, CAmount fee)
    {
        std::vector<COutPoint> vContracts;
        for (const CTxIn& txin : S.vin) {
            if (txin.prevout.hash == F.GetHash() && txin.prevout.n < nContracts)
                vContracts.push_back(txin.prevout);
        }
        LOCK(cs_main);
        mempool.addUnchecked(S.GetHash(), CTxMemPoolEntry(MakeTransactionRef(S), fee, GetTime(), 0.0,
            chainActive.Height(), 0, false, 4, LockPoints(), vContracts));
        BOOST_REQUIRE(Pending(S));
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

// The control of the case above. The claim with a second input does not
// signal and sets no lock time. It takes the refund's place, keeps it against
// a spend of its second input alone, which is refused as before the rule, and
// is mined.
BOOST_AUTO_TEST_CASE(a_claim_with_a_second_input_and_no_signal_keeps_its_place_and_is_mined)
{
    Fund(1, 1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, 10 * LOW, NO_SIGNAL, 0);
    CheckReplaces(claim, refund, "a claim with a second input that does not signal");
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, sequence, 0), OPTED_OUT,
            "a spend of the second input of a claim that does not signal");
        BOOST_CHECK(Pending(claim));
    }

    const CBlock block = CreateAndProcessBlock({claim}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the claim must connect");
    BOOST_CHECK(!Unspent(0));
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// Three sends after the refund. A claim of the contract output alone that
// signals takes the refund's place. A second claim, with a witness v1 output
// beside the contract output, takes the first claim's place by its signal.
// The spend of that witness v1 output alone is refused, and the second claim
// waits. The same for a refund that signals.
BOOST_AUTO_TEST_CASE(after_three_sends_a_spend_of_the_contract_output_still_waits)
{
    Fund(1, 1);
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);
        Waits(refund);

        const CMutableTransaction alone = Spend(CLAIM, {0}, 4 * LOW, SIGNAL, 0);
        CheckReplaces(alone, refund, "a claim of the contract output alone that signals");
        const CMutableTransaction withSecond = Spend(CLAIM, {0, Plain(0)}, 40 * LOW, SIGNAL, 0);
        CheckReplaces(withSecond, alone, "a claim with a second input over a claim that signals");

        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, sequence, 0), KEPT,
                "the spend of the second input alone");
            BOOST_CHECK_MESSAGE(Pending(withSecond) && SpendWaits(0), "a spend of the contract output must still wait");
        }
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
        mempool.clear();
    }
}

// What replaced a refund before the rule replaces it still, whether the
// refund signals or not: a refund that pays more, a claim that pays more, and
// a claim that brings a confirmed witness v1 output for its fee, in either
// order of its inputs and with or without a signal of its own.
BOOST_AUTO_TEST_CASE(a_spend_of_the_contract_output_replaces_a_refund_as_before)
{
    Fund(1, 1);
    const std::vector<unsigned int> orders[] = {{0, Plain(0)}, {Plain(0), 0}};
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);

        Waits(refund);
        const CMutableTransaction second = Spend(REFUND, {0}, 4 * LOW, refundSequence, REFUND_HEIGHT);
        CheckReplaces(second, refund, "a refund that pays more");
        CheckReplaces(Claim(0, HIGH), second, "a claim that pays more");
        mempool.clear();

        for (const uint32_t claimSequence : {NO_SIGNAL, SIGNAL}) {
            for (const std::vector<unsigned int>& order : orders) {
                Waits(refund);
                CheckReplaces(Spend(CLAIM, order, 10 * LOW, claimSequence, 0), refund,
                    "a claim with a confirmed fee input");
                BOOST_CHECK(SpendWaits(0));
                mempool.clear();
            }
        }
    }
}

// A waiting spend of the contract output and of a witness v1 output is
// contested through the witness v1 output alone, by a transaction that
// signals and by one that does not. Each is refused and the waiting spend
// stays: where the waiting spend signals, by the rule, and where it opts out
// at that output, as before the rule. A spend of the contract output alone
// that pays more still replaces the waiting spend that signals.
BOOST_AUTO_TEST_CASE(a_waiting_spend_of_the_contract_output_is_not_contested_through_its_other_input)
{
    Fund(1, 1);
    struct Form {
        Branch branch;
        uint32_t sequence;
        uint32_t lockTime;
        std::string verdict;
        std::string name;
    };
    const Form forms[] = {
        {CLAIM, SIGNAL, 0, KEPT, "a claim that signals"},
        {REFUND, SIGNAL, (uint32_t)REFUND_HEIGHT, KEPT, "a refund that signals"},
        {REFUND, NO_SIGNAL, (uint32_t)REFUND_HEIGHT, OPTED_OUT, "a refund that does not signal"},
        {CLAIM, NO_SIGNAL, 0, OPTED_OUT, "a claim that does not signal"},
    };
    const std::vector<unsigned int> orders[] = {{0, Plain(0)}, {Plain(0), 0}};
    for (const Form& form : forms) {
        for (const std::vector<unsigned int>& order : orders) {
            const CMutableTransaction waiting = Spend(form.branch, order, LOW, form.sequence, form.lockTime);
            Waits(waiting);
            for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
                CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, sequence, 0), form.verdict,
                    "a spend of the second input of " + form.name);
                BOOST_CHECK_MESSAGE(Pending(waiting) && SpendWaits(0), form.name << " must keep its place");
            }
            if (form.sequence == SIGNAL)
                CheckReplaces(Claim(0, HIGH), waiting, "a claim of the contract output alone over " + form.name);
            mempool.clear();
        }
    }
}

// Two spends wait, each of one contract output and one witness v1 output. A
// transaction arrives that spends the contract output of one and the witness
// v1 output of the other. It takes the place of neither, since the contract
// output of the second would be left with no spend. Both crossings are read,
// in each order of the arriving inputs, so the verdict does not rest on which
// of the two conflicts is read first. Where the waiting spends signal, the
// rule refuses; where they do not, the opt-out at the witness v1 output
// refuses, as before the rule. With one of the two waiting alone, the same
// transaction takes its place wherever that spend can be replaced.
BOOST_AUTO_TEST_CASE(a_transaction_that_crosses_two_waiting_spends_replaces_neither)
{
    Fund(2, 2);
    struct Form {
        Branch branch;
        uint32_t sequence;
        uint32_t lockTime;
        std::string verdict;
        std::string name;
    };
    const Form forms[] = {
        {CLAIM, SIGNAL, 0, KEPT, "two claims that signal"},
        {REFUND, SIGNAL, (uint32_t)REFUND_HEIGHT, KEPT, "two refunds that signal"},
        {REFUND, NO_SIGNAL, (uint32_t)REFUND_HEIGHT, OPTED_OUT, "two refunds that do not signal"},
        {CLAIM, NO_SIGNAL, 0, OPTED_OUT, "two claims that do not signal"},
    };
    // The contract output of one waiting spend and the witness v1 output of
    // the other.
    const std::vector<unsigned int> crossings[] = {{0, Plain(1)}, {Plain(1), 0}, {1, Plain(0)}, {Plain(0), 1}};
    for (const Form& form : forms) {
        const CMutableTransaction first = Spend(form.branch, {0, Plain(0)}, LOW, form.sequence, form.lockTime);
        const CMutableTransaction second = Spend(form.branch, {1, Plain(1)}, LOW, form.sequence, form.lockTime);
        Waits(first);
        Waits(second);
        for (const std::vector<unsigned int>& crossing : crossings) {
            for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
                CheckRefusedWith(Spend(CLAIM, crossing, HIGH, sequence, 0), form.verdict,
                    "a transaction that crosses " + form.name);
                BOOST_CHECK_MESSAGE(Pending(first) && Pending(second) && SpendWaits(0) && SpendWaits(1),
                    form.name << " must both keep their places");
            }
        }
        BOOST_CHECK_EQUAL(mempool.size(), 2u);
        mempool.clear();

        // One of the two alone: the crossing transaction spends its contract
        // output and meets no other conflict.
        if (form.branch == CLAIM && form.sequence == NO_SIGNAL)
            continue;
        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            Waits(first);
            CheckReplaces(Spend(CLAIM, crossings[0], HIGH, sequence, 0), first,
                "the same transaction with one of " + form.name + " waiting alone");
            BOOST_CHECK(SpendWaits(0));
            mempool.clear();
        }
    }
}

// The contract output need not be in a block for the rule: with the funding
// transaction in the mempool, the record of a waiting spend holds the output
// read from it.
BOOST_AUTO_TEST_CASE(a_waiting_spend_of_an_output_that_waits_in_the_mempool_is_kept)
{
    Fund(1, 1, false);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    Waits(claim);
    CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), KEPT,
        "a spend of the second input, both outputs unconfirmed,");
    BOOST_CHECK(Pending(claim) && Pending(F));
}

// A transaction that spends two or more contract outputs is taken only with
// a lock time of zero and no replacement signal. A lock time counts whether
// the sequences leave it in force or switch it off, a signal on one input
// counts, and outputs of another kind beside the contract outputs do not
// change the count. A spend of one contract output is not read by the rule.
BOOST_AUTO_TEST_CASE(a_spend_of_two_contract_outputs_is_taken_only_with_no_lock_time_and_no_signal)
{
    Fund(3, 1);

    CheckRefusedWith(Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT), Bound(2),
        "a refund of two contract outputs");
    CheckRefusedWith(Spend(REFUND, {0, 1}, LOW, SIGNAL, REFUND_HEIGHT), Bound(2),
        "a refund of two contract outputs that signals");
    CheckRefusedWith(Spend(CLAIM, {0, 1}, LOW, SIGNAL, 0), Bound(2),
        "a claim of two contract outputs that signals");
    CheckRefusedWith(Spend(CLAIM, {0, 1}, LOW, NO_SIGNAL, 1), Bound(2),
        "a claim of two contract outputs with a lock time in force");
    CheckRefusedWith(Spend(CLAIM, {0, 1}, LOW, CTxIn::SEQUENCE_FINAL, 1), Bound(2),
        "a claim of two contract outputs with a lock time its sequences switch off");
    for (const unsigned int signalling : {0u, 1u}) {
        // Refused before any script runs, so the signatures made before the
        // sequence changed are not read.
        CMutableTransaction oneSignals = Spend(CLAIM, {0, 1}, LOW, NO_SIGNAL, 0);
        oneSignals.vin[signalling].nSequence = SIGNAL;
        CheckRefusedWith(oneSignals, Bound(2), "a claim of two contract outputs with a signal on one input");
    }
    CheckRefusedWith(Spend(REFUND, {0, 1, 2}, LOW, NO_SIGNAL, REFUND_HEIGHT), Bound(3),
        "a refund of three contract outputs");
    CheckRefusedWith(Spend(REFUND, {0, Plain(0), 1}, LOW, NO_SIGNAL, REFUND_HEIGHT), Bound(2),
        "a refund of two contract outputs with a witness v1 output between them");
    BOOST_CHECK_EQUAL(mempool.size(), 0u);

    // The form that is taken: no lock time, and no input that signals.
    for (const uint32_t sequence : {NO_SIGNAL, CTxIn::SEQUENCE_FINAL}) {
        Waits(Spend(CLAIM, {0, 1}, LOW, sequence, 0));
        mempool.clear();
    }
    Waits(Spend(CLAIM, {0, 1, 2}, LOW, NO_SIGNAL, 0));
    mempool.clear();

    // One contract output: a refund of each goes as a transaction of its own,
    // and one with a witness v1 output beside it signals as it likes.
    Waits(Refund(0, LOW));
    Waits(Refund(1, LOW));
    Waits(Spend(REFUND, {2, Plain(0)}, LOW, SIGNAL, REFUND_HEIGHT));
    BOOST_CHECK_EQUAL(mempool.size(), 3u);
}

// The conflict rule does not rest on the rule above. No path of acceptance
// leaves a spend of two contract outputs with a lock time in the mempool, so
// one is placed there directly. It has no opt-out at either output, and a
// claim of one of the two is refused, since the other would be left with no
// spend. A claim of both replaces it.
BOOST_AUTO_TEST_CASE(a_waiting_spend_of_two_contract_outputs_is_replaced_only_by_a_spend_of_both)
{
    Fund(2);
    const CMutableTransaction refund = Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    CheckRefusedWith(refund, Bound(2), "a refund of two contract outputs");
    Place(refund, LOW);

    for (const unsigned int n : {0u, 1u}) {
        CheckRefusedWith(Claim(n, HIGH), KEPT, "a claim of one of the two contract outputs");
        BOOST_CHECK(Pending(refund) && SpendWaits(0) && SpendWaits(1));
    }
    const std::vector<unsigned int> orders[] = {{0, 1}, {1, 0}};
    for (const std::vector<unsigned int>& order : orders) {
        const CMutableTransaction both = Spend(CLAIM, order, HIGH, NO_SIGNAL, 0);
        CheckReplaces(both, refund, "a claim of both contract outputs");
        BOOST_CHECK(SpendWaits(0) && SpendWaits(1));
        mempool.clear();
        Place(refund, LOW);
    }
}

// The two rules together, on the refund that would hold its place. A payer
// adds a second contract output to its refund; the second output of the
// fixture stands for one that only the payer can spend, and neither rule
// reads a script. Were that refund to wait, a claim of the first output alone
// would be refused whatever it pays: it is placed in the mempool past
// acceptance to show that. Acceptance takes no such refund, in either order
// of its inputs, with a signal or without, alone or over the refunds of the
// two outputs that wait. So the payer's refunds go as one transaction for
// each output, and a claim of the first output alone takes the place of that
// output's refund while the other refund stays.
BOOST_AUTO_TEST_CASE(a_refund_with_a_second_contract_output_holds_no_place_against_a_claim)
{
    Fund(2);
    const std::vector<unsigned int> orders[] = {{0, 1}, {1, 0}};

    // Past acceptance: the hold.
    for (const std::vector<unsigned int>& order : orders) {
        const CMutableTransaction held = Spend(REFUND, order, LOW, NO_SIGNAL, REFUND_HEIGHT);
        Place(held, LOW);
        for (const CAmount fee : {HIGH, each / 2})
            CheckRefusedWith(Claim(0, fee), KEPT, "a claim of the first contract output alone");
        BOOST_CHECK(Pending(held));
        mempool.clear();
    }

    // Through acceptance: the refund of two never waits.
    for (const std::vector<unsigned int>& order : orders) {
        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            CheckRefusedWith(Spend(REFUND, order, LOW, sequence, REFUND_HEIGHT), Bound(2),
                "a refund with a second contract output");
            BOOST_CHECK_MESSAGE(!SpendWaits(0) && !SpendWaits(1) && mempool.size() == 0,
                "a refund with a second contract output must not wait");
        }
    }

    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction first = Spend(REFUND, {0}, LOW, sequence, REFUND_HEIGHT);
        const CMutableTransaction second = Spend(REFUND, {1}, LOW, sequence, REFUND_HEIGHT);
        Waits(first);
        Waits(second);
        for (const std::vector<unsigned int>& order : orders) {
            CheckRefusedWith(Spend(REFUND, order, HIGH, sequence, REFUND_HEIGHT), Bound(2),
                "a refund of both contract outputs over the two refunds that wait");
            BOOST_CHECK(Pending(first) && Pending(second));
        }
        CheckReplaces(Claim(0, HIGH), first, "a claim of the first contract output alone");
        BOOST_CHECK_MESSAGE(Pending(second) && SpendWaits(0) && SpendWaits(1),
            "the refund of the second contract output must keep its place");
        BOOST_CHECK_EQUAL(mempool.size(), 2u);
        mempool.clear();
    }
}

// What acceptance records on a mempool entry: the contract outputs the
// transaction spends, in the order of its inputs, and no output of another
// kind.
BOOST_AUTO_TEST_CASE(acceptance_records_the_contract_outputs_a_transaction_spends)
{
    Fund(3, 2);
    const uint256 f = F.GetHash();

    const CMutableTransaction mixed = Spend(CLAIM, {Plain(0), 0}, LOW, SIGNAL, 0);
    Waits(mixed);
    BOOST_CHECK(Recorded(mixed) == std::vector<COutPoint>(1, COutPoint(f, 0)));

    const CMutableTransaction two = Spend(CLAIM, {2, 1}, LOW, NO_SIGNAL, 0);
    Waits(two);
    BOOST_CHECK(Recorded(two) == std::vector<COutPoint>({COutPoint(f, 2), COutPoint(f, 1)}));

    const CMutableTransaction plain = Spend(REFUND, {Plain(1)}, LOW, NO_SIGNAL, 0);
    Waits(plain);
    BOOST_CHECK(Recorded(plain).empty());
}

// The cost of the conflict rule at the node. The outputs a waiting spend
// spends are not read again when a transaction contests it: with the cache of
// the chain state empty, a refusal by the rule asks nothing of the view below
// the cache and leaves no entry in the cache. The accepted replacement that
// follows shows that the count sees a read.
BOOST_AUTO_TEST_CASE(the_conflict_rule_reads_nothing_from_the_chain_state)
{
    Fund(1, 2);
    const CMutableTransaction waiting = Spend(CLAIM, {0, Plain(0), Plain(1)}, LOW, SIGNAL, 0);
    Waits(waiting);

    ScopedCountedChainState chainState;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(!pcoinsTip->HaveCoinsInCache(F.GetHash()));
    }
    CheckRefusedWith(Spend(REFUND, {Plain(1)}, HIGH, NO_SIGNAL, 0), KEPT,
        "a spend of one witness v1 input of a waiting spend, with the cache empty,");
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(chainState.counting.nReads, 0u);
        BOOST_CHECK_MESSAGE(!pcoinsTip->HaveCoinsInCache(F.GetHash()),
            "a refusal by the rule must leave the funding transaction out of the coins cache");
    }

    CheckReplaces(Claim(0, HIGH), waiting, "a claim of the contract output alone");
    BOOST_CHECK(chainState.counting.nReads > 0);
}

// The conflict rule follows the v6 deployment, as the lock-time rule does.
// With the next block below the v6 height, a waiting spend that signals is
// replaced through its witness v1 input, as it was before the rule.
BOOST_AUTO_TEST_CASE(the_conflict_rule_waits_for_the_v6_height)
{
    Fund(1, 1);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    Waits(claim);

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), claim,
        "a spend of the second input while the v6 deployment is dormant");
    BOOST_CHECK(!SpendWaits(0));
}

// The rule for two contract outputs follows the v6 deployment too. With the
// next block below the v6 height, the refund of two contract outputs gets the
// verdict it had: where relay requires standard transactions, the refusal of
// a dormant witness version, and where it does not, as on regtest by default,
// the mempool takes it.
BOOST_AUTO_TEST_CASE(the_rule_for_two_contract_outputs_waits_for_the_v6_height)
{
    Fund(2);
    const CMutableTransaction refund = Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    CheckRefusedWith(refund, Bound(2), "a refund of two contract outputs");

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefusedWith(refund, "dormant-witness-version (code 64)",
        "a refund of two contract outputs while the v6 deployment is dormant");
    ScopedRequireStandard notRequired(false);
    Waits(refund);
}

// With -mempoolreplacement=0 every conflict is refused before the rule reads
// it, with the reason it had.
BOOST_AUTO_TEST_CASE(with_replacement_switched_off_a_conflict_is_refused_as_before)
{
    Fund(1, 1);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    Waits(claim);

    ScopedReplacement off(false);
    CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), OPTED_OUT,
        "a spend of the second input with -mempoolreplacement=0");
    BOOST_CHECK(Pending(claim));
}

// A refund waits, and beside it two transactions of another sender: a parent
// that spends a confirmed coin and signals, and a child of the parent. A
// claim that spends the contract output and the parent's output is refused,
// since beside the contract output it spends an output of a waiting
// transaction that did not make the contract output. A second spend of the
// coin then replaces the parent and the child, and the refund still waits:
// no spend of the contract output was placed below the parent to leave with
// it.
BOOST_AUTO_TEST_CASE(a_claim_below_a_waiting_transaction_is_refused_and_the_refund_keeps_its_place)
{
    Fund(1, 1);
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        for (const uint32_t claimSequence : {NO_SIGNAL, SIGNAL}) {
            for (const bool contractFirst : {true, false}) {
                const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);
                Waits(refund);
                const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
                Waits(parent);
                const CMutableTransaction child = Child(parent, LOW, SIGNAL);
                Waits(child);

                const CMutableTransaction claim = SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(parent), contractFirst), 10 * LOW, claimSequence, 0);
                CheckRefusedWith(claim, Unconfirmed(contractFirst ? 1 : 0),
                    "a claim that spends an output of a waiting transaction beside the contract output");
                BOOST_CHECK(Pending(refund) && Pending(parent) && Pending(child));

                const CMutableTransaction again = Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0);
                const RelayVerdict second = Relay(again);
                BOOST_CHECK_MESSAGE(second.accepted && !Pending(parent) && !Pending(child),
                    "a second spend of the parent's coin must replace the parent; got: " << second.reason);
                BOOST_CHECK_MESSAGE(SpendWaits(0) && Pending(refund),
                    "a spend of the contract output must still wait in the mempool. Refund sequence " << refundSequence
                    << ", claim sequence " << claimSequence << ", the contract output first: " << contractFirst
                    << ". The refund waits: " << Pending(refund) << "; the claim waits: " << Pending(claim)
                    << "; transactions in the mempool: " << mempool.size());
                mempool.clear();
            }
        }
    }
}

// The same claim sent ahead of any refund is refused too, with a parent that
// signals replacement and with one that does not. The refund that follows
// enters, and keeps its place when the parent is replaced.
BOOST_AUTO_TEST_CASE(a_claim_sent_ahead_of_any_refund_below_a_waiting_transaction_is_refused)
{
    Fund(1, 1);
    for (const uint32_t parentSequence : {SIGNAL, NO_SIGNAL}) {
        const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, parentSequence, 0);
        Waits(parent);
        for (const bool contractFirst : {true, false}) {
            CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(parent), contractFirst), LOW, NO_SIGNAL, 0),
                Unconfirmed(contractFirst ? 1 : 0), "a claim sent ahead of any refund, below a waiting transaction,");
        }
        BOOST_CHECK(!SpendWaits(0));

        const CMutableTransaction refund = Refund(0, LOW);
        Waits(refund);
        if (parentSequence == SIGNAL) {
            CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), parent, "a second spend of the parent's coin");
        }
        BOOST_CHECK_MESSAGE(SpendWaits(0) && Pending(refund), "the refund must keep its place");
        mempool.clear();
    }
}

// The waiting transaction pays a contract output of its own, and the claim
// spends that output beside the contract output in a block. Both inputs are
// witness v6 outputs, and with no lock time and no signal the rule for two
// contract outputs takes the claim. It is refused all the same: the contract
// output in a block is no output of the waiting transaction. The waiting
// transaction's own output is spent alone while it waits.
BOOST_AUTO_TEST_CASE(a_claim_that_also_spends_a_contract_output_of_a_waiting_transaction_is_refused)
{
    Fund(1, 1);
    const CMutableTransaction maker = SpendCoins(CLAIM, {PlainCoin(0)}, LOW, SIGNAL, 0, true);
    Waits(maker);

    for (const bool contractFirst : {true, false}) {
        CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(maker, true), contractFirst), LOW, NO_SIGNAL, 0),
            Unconfirmed(contractFirst ? 1 : 0), "a claim of a contract output in a block and of one that waits");
    }
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    for (const bool contractFirst : {true, false}) {
        CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(maker, true), contractFirst), HIGH, NO_SIGNAL, 0),
            Unconfirmed(contractFirst ? 1 : 0), "the same claim over a refund that waits");
    }
    BOOST_CHECK(Pending(refund));

    const CMutableTransaction alone = SpendCoins(CLAIM, {OutputOf(maker, true)}, LOW, NO_SIGNAL, 0);
    Waits(alone);
    BOOST_CHECK_EQUAL(Recorded(alone).size(), 1u);
}

// The rule reads whether the transaction above the claim waits, and never
// whether it can be replaced. The claim's parent does not signal and hangs
// below a transaction that does: replacing that one takes out the parent and
// all below it. The claim is refused and the refund keeps its place.
BOOST_AUTO_TEST_CASE(a_claim_below_a_waiting_transaction_that_does_not_signal_is_refused)
{
    Fund(1, 1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    const CMutableTransaction top = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(top);
    const CMutableTransaction parent = Child(top, LOW);
    Waits(parent);
    const CMutableTransaction child = Child(parent, LOW, SIGNAL);
    Waits(child);

    const CMutableTransaction claim = SpendCoins(CLAIM, {Contract(0), OutputOf(parent)}, 10 * LOW, SIGNAL, 0);
    CheckRefusedWith(claim, Unconfirmed(1), "a claim below a transaction that does not signal");
    BOOST_CHECK(Pending(refund) && Pending(child));

    CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), top, "a second spend of the coin at the top");
    BOOST_CHECK(!Pending(parent) && !Pending(child));
    BOOST_CHECK_MESSAGE(SpendWaits(0) && Pending(refund), "the refund must keep its place");
}

// The rule reads every spend of a contract output, whatever its branch, its
// lock time and its sequences. A refund that brings an unconfirmed coin is
// refused, and the refund of the contract output alone is taken.
BOOST_AUTO_TEST_CASE(a_refund_that_spends_an_output_of_a_waiting_transaction_is_refused)
{
    Fund(1, 1);
    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        for (const bool contractFirst : {true, false}) {
            CheckRefusedWith(SpendCoins(REFUND, Ordered(Contract(0), OutputOf(parent), contractFirst), LOW, sequence, REFUND_HEIGHT),
                Unconfirmed(contractFirst ? 1 : 0), "a refund that spends an output of a waiting transaction");
        }
    }
    BOOST_CHECK(!SpendWaits(0));
    Waits(Refund(0, LOW));
}

// No transaction of the payer's below its refund holds the refund's place.
// One that spends the refund's output and a second contract output is
// refused, since the refund did not make that contract output; a plain child
// of the refund is taken. A claim that pays more than both then replaces the
// refund, with a refund that signals and with one that does not.
BOOST_AUTO_TEST_CASE(a_spend_of_a_second_contract_output_below_a_refund_is_refused_and_a_claim_replaces_the_refund)
{
    Fund(2);
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);
        Waits(refund);
        for (const bool contractFirst : {true, false}) {
            CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(1), OutputOf(refund), contractFirst), LOW, NO_SIGNAL, 0),
                Unconfirmed(contractFirst ? 1 : 0), "a spend of a second contract output below a refund");
        }
        const CMutableTransaction child = Child(refund, LOW);
        Waits(child);

        CheckReplaces(Claim(0, HIGH), refund, "a claim that pays more than a refund and the transaction below it");
        BOOST_CHECK(!Pending(child) && !SpendWaits(1));
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
        mempool.clear();
    }
}

// What the rule leaves alone. Every output spent here is an output of the
// one funding transaction, which waits: two contract outputs and a witness
// v1 output in one claim. A block holds the funding transaction and the
// claim.
BOOST_AUTO_TEST_CASE(a_spend_of_outputs_of_one_waiting_transaction_is_taken)
{
    Fund(2, 1, false);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0), 1}, LOW, NO_SIGNAL, 0);
    Waits(claim);
    BOOST_CHECK_EQUAL(Recorded(claim).size(), 2u);

    const CBlock block = CreateAndProcessBlock({F, claim}, coinbaseSpk);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the funding transaction and the claim must connect");
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

// A confirmed coin beside a contract output that waits is taken, in either
// order of the inputs: the one waiting transaction above the spend made the
// contract output. When that transaction is replaced, the spend leaves with
// the output it spent, and the replacement need not spend a contract output.
BOOST_AUTO_TEST_CASE(a_spend_of_a_waiting_contract_output_takes_a_confirmed_coin_beside_it)
{
    Fund(1, 2);
    const CMutableTransaction maker = SpendCoins(CLAIM, {PlainCoin(0)}, LOW, SIGNAL, 0, true);
    Waits(maker);

    const CMutableTransaction first = SpendCoins(CLAIM, {OutputOf(maker, true), PlainCoin(1)}, LOW, SIGNAL, 0);
    Waits(first);
    const CMutableTransaction second = SpendCoins(CLAIM, {PlainCoin(1), OutputOf(maker, true)}, HIGH, NO_SIGNAL, 0);
    CheckReplaces(second, first, "the same spend with its inputs in the other order");

    CheckReplaces(Spend(REFUND, {Plain(0)}, 4 * HIGH, NO_SIGNAL, 0), maker, "a second spend of the maker's coin");
    BOOST_CHECK(!Pending(second));
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// An input from a second waiting transaction is refused after an input from
// the waiting transaction that made the contract output, and before it. The
// rule compares the outputs once for the maker; an input of any other
// waiting transaction is still read.
BOOST_AUTO_TEST_CASE(an_input_of_a_second_waiting_transaction_is_refused_after_an_input_of_the_maker)
{
    Fund(1, 2);
    const CMutableTransaction maker = SpendCoins(CLAIM, {PlainCoin(0)}, LOW, SIGNAL, 0, true);
    Waits(maker);
    const CMutableTransaction parent = SpendCoins(CLAIM, {PlainCoin(1)}, LOW, SIGNAL, 0);
    Waits(parent);
    for (const bool makerFirst : {true, false}) {
        CheckRefusedWith(SpendCoins(CLAIM, Ordered(OutputOf(maker, true), OutputOf(parent), makerFirst), LOW, NO_SIGNAL, 0),
            Unconfirmed(makerFirst ? 1 : 0), "a spend of the maker's contract output with an output of a second waiting transaction");
    }
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
}

// The rule follows the v6 deployment, as the two rules before it do. With
// the next block below the v6 height the claim below a waiting transaction
// gets the verdict it had: where relay requires standard transactions, the
// refusal of a dormant witness version, and where it does not, the mempool
// takes it.
BOOST_AUTO_TEST_CASE(the_rule_for_an_unconfirmed_input_waits_for_the_v6_height)
{
    Fund(1, 1);
    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    const CMutableTransaction claim = SpendCoins(CLAIM, {Contract(0), OutputOf(parent)}, LOW, NO_SIGNAL, 0);
    CheckRefusedWith(claim, Unconfirmed(1), "a claim below a waiting transaction");

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefusedWith(claim, "dormant-witness-version (code 64)",
        "a claim below a waiting transaction while the v6 deployment is dormant");
    ScopedRequireStandard notRequired(false);
    Waits(claim);
}

// The refusal comes after the inputs are loaded and before any script. What
// the chain state loaded for the refused transaction leaves the coins cache
// again.
BOOST_AUTO_TEST_CASE(a_refusal_for_an_unconfirmed_input_leaves_no_entry_in_the_coins_cache)
{
    Fund(1, 1);
    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->Flush());
        BOOST_REQUIRE(!pcoinsTip->HaveCoinsInCache(F.GetHash()));
    }
    CheckRefusedWith(SpendCoins(CLAIM, {Contract(0), OutputOf(parent)}, LOW, NO_SIGNAL, 0), Unconfirmed(1),
        "a claim below a waiting transaction, with the cache empty,");
    LOCK(cs_main);
    BOOST_CHECK_MESSAGE(!pcoinsTip->HaveCoinsInCache(F.GetHash()),
        "the refusal must leave the funding transaction out of the coins cache");
}

// The three rules hold where relay takes non-standard transactions, as on
// regtest by default and on testnet: each is the mempool's own and is not
// tied to fRequireStandard. Each refusal gives the reason it gives on a
// standard node and scores no one.
BOOST_AUTO_TEST_CASE(the_conflict_rule_holds_without_standardness)
{
    Fund(1, 1);
    ScopedRequireStandard notRequired(false);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    Waits(claim);
    CheckRefusedUnscored(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), KEPT,
        "a spend of the second input alone, without standardness,");
    BOOST_CHECK(Pending(claim) && SpendWaits(0));
}

BOOST_AUTO_TEST_CASE(the_rule_for_two_contract_outputs_holds_without_standardness)
{
    Fund(2);
    ScopedRequireStandard notRequired(false);
    CheckRefusedUnscored(Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT), Bound(2),
        "a refund of two contract outputs, without standardness,");
    BOOST_CHECK_EQUAL(mempool.size(), 0u);
}

BOOST_AUTO_TEST_CASE(the_rule_for_an_unconfirmed_input_holds_without_standardness)
{
    Fund(1, 1);
    ScopedRequireStandard notRequired(false);
    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    CheckRefusedUnscored(SpendCoins(CLAIM, {Contract(0), OutputOf(parent)}, LOW, NO_SIGNAL, 0), Unconfirmed(1),
        "a claim below a waiting transaction, without standardness,");
    BOOST_CHECK(Pending(parent) && !SpendWaits(0));
}

BOOST_AUTO_TEST_SUITE_END()
