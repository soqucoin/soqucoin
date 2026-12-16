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
// More rules stand beside it, under the same v6 height. A transaction that
// takes the place of a waiting spend of a v6 output spends that output too:
// one that reaches the waiting spend through an input of another kind is
// refused, so after a replacement a spend of the v6 output still waits.
// Rule (i): a transaction that spends a v6 output has that one input.
// Rule (ii): a spend with a lock time of zero takes the place of a waiting
// spend that sets a lock time whatever either pays, and a waiting spend with
// a lock time of zero is replaced by no spend that sets one.
// Rule (iii): no transaction is taken below a waiting spend that sets a lock
// time.
// Rule (iv): a spend that sets a lock time is taken only where its script
// checked a lock time above zero, so the lock time of a waiting spend is the
// mark of a time-locked branch, which the other rules take it for.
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
#include "script/sigcache.h"
#include "test/dilithium_chain_setup.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>

#include <chrono>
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

//! The whole verdict of each refusal, as FormatStateMessage prints it: a
//! conflict with a waiting spend that is not replaced, a conflict that would
//! leave a contract output with no spend, rule (i) and rule (iii).
const std::string OPTED_OUT = "txn-mempool-conflict (code 258)";
const std::string KEPT = "txn-mempool-conflict-v6-spend-kept (code 258)";
std::string Inputs(unsigned int inputs, unsigned int v6)
{
    return strprintf("v6-multi-input, %u inputs, %u of them witness v6 outputs (code 64)", inputs, v6);
}
//! Rule (iv): the script passed and checked no lock time above zero.
const std::string UNCHECKED = "v6-locktime-unchecked, the script checked no lock time above zero (code 64)";
std::string BelowLocked(unsigned int input)
{
    return strprintf("v6-locktime-parent, input %u spends an output of a waiting spend of a witness v6 output that sets a lock time (code 64)", input);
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
//! the ELSE branch, which checks the lock time `refundLock`.
CScript HtlcScript(const valtype& H, const Party& payee, const Party& payer, int64_t refundLock = REFUND_HEIGHT)
{
    CScript s;
    s << OP_IF
        << OP_SIZE << CScriptNum(32) << OP_EQUALVERIFY
        << OP_SHA256 << H << OP_EQUALVERIFY << payee.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ELSE
        << CScriptNum(refundLock) << OP_CHECKLOCKTIMEVERIFY << OP_DROP
        << payer.keyhash << OP_CHECKDILITHIUMKEYHASH << OP_1
      << OP_ENDIF;
    return s;
}

//! What AcceptToMemoryPool said of a transaction.
struct RelayVerdict {
    bool accepted;
    std::string reason;
    int score;  //!< what a refusal costs the peer that sent the transaction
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
        SignScript(ws, S, i, value, branch);
    }

    //! The same for an output of `script`, a template of HtlcScript.
    void SignScript(const CScript& script, CMutableTransaction& S, unsigned int i, CAmount value, Branch branch) const
    {
        const Party& signer = branch == CLAIM ? payee : payer;
        std::vector<valtype>& stack = S.vin[i].scriptWitness.stack;
        stack.clear();
        stack.push_back(signer.Sign(script, S, i, value));
        stack.push_back(signer.pub);
        if (branch == CLAIM) {
            stack.push_back(secret);
            stack.push_back(valtype(1, 0x01));
        } else {
            stack.push_back(valtype());
        }
        stack.push_back(valtype(script.begin(), script.end()));
        stack.push_back(PrefixedPubkey(signer.pub));
    }

    //! An output to spend: where it is, what it holds, and whether it is an
    //! output of the contract or a witness v1 output of the fixture's key.
    struct Coin {
        COutPoint out;
        CAmount value;
        bool contract;
    };

    //! Spends plain output j of F to one output of `script`, a template of
    //! HtlcScript with another lock, in a mined block. Returns that output.
    Coin FundScript(const CScript& script, unsigned int j)
    {
        CMutableTransaction T;
        T.nVersion = 2;
        T.vin.push_back(CTxIn(COutPoint(F.GetHash(), Plain(j)), CScript(), CTxIn::SEQUENCE_FINAL));
        T.vout.push_back(CTxOut(each - LOW, V6ProgramFor(script)));
        SignInput(T, 0, coinbaseSpk, each);
        const CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, T), coinbaseSpk);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block that funds the script must connect");
        return Coin{COutPoint(T.GetHash(), 0), each - LOW, true};
    }

    //! A spend of `coin`, an output of `script`, by `branch`.
    CMutableTransaction SpendScript(const CScript& script, const Coin& coin, Branch branch, CAmount fee, uint32_t sequence, uint32_t lockTime) const
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = lockTime;
        S.vin.push_back(CTxIn(coin.out, CScript(), sequence));
        S.vout.push_back(CTxOut(coin.value - fee, coinbaseSpk));
        SignScript(script, S, 0, coin.value, branch);
        return S;
    }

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

    //! A spend of contract output n by the claim branch that sets a lock time
    //! the next block meets. Its script checks no lock time, so rule (iv)
    //! refuses it where no earlier rule does.
    CMutableTransaction Locked(unsigned int n, CAmount fee, uint32_t sequence = NO_SIGNAL) const { return Spend(CLAIM, {n}, fee, sequence, 1); }

    //! A spend of contract output n in the form CheckInputs runs no input
    //! script for where an asset authority is loaded: an output of witness
    //! version 5 and, in the witness, a third item of the one byte 0x55 and a
    //! fifth of a signature's length. `selector` chooses the branch. No key
    //! signs it.
    CMutableTransaction AuthorityForm(unsigned int n, CAmount fee, uint32_t lockTime, const valtype& selector) const
    {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = lockTime;
        S.vin.push_back(CTxIn(COutPoint(F.GetHash(), n), CScript(), NO_SIGNAL));
        S.vout.push_back(CTxOut(each - fee - LOW, coinbaseSpk));
        S.vout.push_back(CTxOut(LOW, CScript() << OP_5 << valtype(32, 0x05)));
        std::vector<valtype>& stack = S.vin[0].scriptWitness.stack;
        stack.push_back(valtype(1, 0x01));
        stack.push_back(valtype(1, 0x02));
        stack.push_back(valtype(1, 0x55));
        stack.push_back(valtype(1, 0x04));
        stack.push_back(valtype(2420, 0x05));
        stack.push_back(selector);
        stack.push_back(valtype(ws.begin(), ws.end()));
        stack.push_back(PrefixedPubkey(payer.pub));
        return S;
    }

    //! Gives the transaction to the mempool, which keeps it when it accepts.
    //! With `fromPeer` the fee floor of relay is asked, as of a transaction a
    //! peer or an RPC sends.
    RelayVerdict Relay(const CMutableTransaction& S, bool fromPeer = false)
    {
        LOCK(cs_main);
        CValidationState st;
        RelayVerdict v;
        v.score = 0;
        v.accepted = AcceptToMemoryPool(mempool, st, MakeTransactionRef(S), fromPeer, nullptr, nullptr, true, 0);
        v.reason = v.accepted ? std::string("accepted") : FormatStateMessage(st);
        if (!v.accepted)
            st.IsInvalid(v.score);
        BOOST_TEST_MESSAGE("relay: " << v.reason);
        return v;
    }

    //! The fee of a claim of contract output 0 at the relay floor, at the
    //! size the mempool prices it. The mempool is left empty.
    CAmount ClaimFloor()
    {
        const CMutableTransaction probe = Claim(0, LOW);
        Waits(probe);
        const size_t size = SizeInPool(probe);
        mempool.clear();
        return ::minRelayTxFeeRate.GetFee(size);
    }

    //! Disconnects the tip. Its transactions go back through acceptance.
    void DisconnectTip()
    {
        LOCK(cs_main);
        CValidationState st;
        BOOST_REQUIRE(InvalidateBlock(st, Params(), chainActive.Tip()));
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

    //! `S` is refused with exactly `verdict`, at no score, and does not enter
    //! the mempool.
    void CheckRefusedWith(const CMutableTransaction& S, const std::string& verdict, const std::string& what, bool fromPeer = false)
    {
        const RelayVerdict v = Relay(S, fromPeer);
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason == verdict,
            what << " must be refused with \"" << verdict << "\"; got: " << v.reason);
        BOOST_CHECK_MESSAGE(v.score == 0, what << " must be refused at no score; got " << v.score);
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
// switch it off (0xffffffff). Rule (iv) takes neither form of a claim, so
// each is placed in the mempool past acceptance, as one taken before the v6
// height waits.
BOOST_AUTO_TEST_CASE(a_waiting_spend_with_a_lock_time_has_no_opt_out)
{
    Fund(1);
    for (const uint32_t sequence : {NO_SIGNAL, CTxIn::SEQUENCE_FINAL}) {
        const CMutableTransaction locked = Spend(CLAIM, {0}, LOW, sequence, 1);
        Place(locked, LOW);
        CheckReplaces(Refund(0, HIGH), locked, "a refund that pays more than a claim that set a lock time");
        mempool.clear();
    }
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

// Between two spends that set a lock time the fee rules of replacement
// decide, as they did before rule (ii). Under rule (iv) both are refunds. A
// second refund is the first one's size, so at the first one's fee its rate
// is no higher; above it, it is refused while it adds less than the relay
// increment for its size, and taken when it adds the increment. A spend by
// the claim branch that sets a lock time and pays that much is refused by
// rule (iv), and the refund stays.
BOOST_AUTO_TEST_CASE(the_fee_rules_decide_between_two_spends_that_set_a_lock_time)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    const size_t refundSize = SizeInPool(refund);
    const uint32_t later = (uint32_t)REFUND_HEIGHT + 1;

    for (const CAmount fee : {LOW / 2, LOW}) {
        const RelayVerdict v = Relay(Spend(REFUND, {0}, fee, NO_SIGNAL, later));
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("insufficient fee") != std::string::npos &&
                            v.reason.find("new feerate") != std::string::npos,
            "a second refund paying " << fee << " over a refund paying " << LOW << " must be refused on its rate; got: " << v.reason);
        BOOST_CHECK(Pending(refund));
    }

    BOOST_REQUIRE_EQUAL((size_t)GetVirtualTransactionSize(CTransaction(Spend(REFUND, {0}, LOW, NO_SIGNAL, later))), refundSize);
    const CAmount increment = ::incrementalRelayFee.GetFee(refundSize);
    BOOST_REQUIRE(increment > 1);
    const RelayVerdict shortBy1 = Relay(Spend(REFUND, {0}, LOW + increment - 1, NO_SIGNAL, later));
    BOOST_CHECK_MESSAGE(!shortBy1.accepted && shortBy1.reason.find("not enough additional fees to relay") != std::string::npos,
        "a second refund one unit short of the increment must be refused; got: " << shortBy1.reason);
    BOOST_CHECK(Pending(refund));

    CheckRefusedWith(Locked(0, 2 * (LOW + increment)), UNCHECKED, "a spend by the claim branch that sets a lock time and pays for the refund's place");
    BOOST_CHECK(Pending(refund));

    CheckReplaces(Spend(REFUND, {0}, LOW + increment, NO_SIGNAL, later), refund, "a second refund that adds the increment");
}

// Rule (ii). A spend of a contract output with a lock time of zero takes the
// place of a waiting spend of that output that sets a lock time, whatever
// either pays: at the relay floor, at half the refund's fee, at the refund's
// fee and one unit above it. It does so with a sequence that signals and with
// one that does not, over a refund of either sequence. Below the relay floor
// it is refused as any transaction is, and the refund stays.
BOOST_AUTO_TEST_CASE(a_claim_takes_a_refunds_place_at_any_fee_from_the_relay_floor)
{
    Fund(1);
    const CAmount floor = ClaimFloor();
    BOOST_REQUIRE(floor > 1 && floor < LOW / 2);
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        for (const uint32_t claimSequence : {NO_SIGNAL, SIGNAL, CTxIn::SEQUENCE_FINAL}) {
            for (const CAmount fee : {floor, LOW / 2, LOW, LOW + 1}) {
                const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);
                Waits(refund);
                const CMutableTransaction claim = Spend(CLAIM, {0}, fee, claimSequence, 0);
                const RelayVerdict v = Relay(claim, true);
                BOOST_CHECK_MESSAGE(v.accepted && Pending(claim) && !Pending(refund),
                    "a claim paying " << fee << " with sequence " << claimSequence << " must take the place of a refund paying "
                    << LOW << " with sequence " << refundSequence << "; got: " << v.reason);
                BOOST_CHECK_EQUAL(mempool.size(), 1u);
                mempool.clear();
            }
        }
    }

    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    CheckRefusedWith(Claim(0, floor - 1), "rate limited free transaction (code 66)", "a claim one unit below the relay floor", true);
    BOOST_CHECK(Pending(refund));
}

// A full mempool asks more than the relay floor. A transaction is trimmed
// out, which raises the mempool's minimum fee above its rate; a refund that
// pays more waits. A claim below that minimum is refused and the refund
// stays.
BOOST_AUTO_TEST_CASE(a_claim_below_the_minimum_fee_of_the_mempool_is_refused_and_the_refund_stays)
{
    Fund(1, 1);
    const CMutableTransaction trimmed = Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0);
    Waits(trimmed);
    mempool.TrimToSize(1);
    BOOST_REQUIRE(!Pending(trimmed));

    const CMutableTransaction refund = Refund(0, 4 * HIGH);
    Waits(refund);
    const RelayVerdict v = Relay(Claim(0, LOW), true);
    BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("mempool min fee not met") != std::string::npos,
        "a claim below the mempool's minimum fee must be refused; got: " << v.reason);
    BOOST_CHECK(Pending(refund));
}

// What waits below a refund leaves with it. Rule (iii) takes no transaction
// below a waiting refund, so one is placed there past acceptance, as below a
// refund taken before the v6 height. A second refund pays for the first and
// for what waits below it, as before. A claim takes the place of both at the
// relay floor.
BOOST_AUTO_TEST_CASE(a_claim_takes_the_place_of_a_refund_and_of_what_waits_below_it)
{
    Fund(1);
    const CAmount floor = ClaimFloor();
    const CMutableTransaction refund = Refund(0, LOW);
    const CMutableTransaction child = Child(refund, 2 * HIGH);
    Waits(refund);
    Place(child, 2 * HIGH);

    const RelayVerdict v = Relay(Spend(REFUND, {0}, HIGH, NO_SIGNAL, (uint32_t)REFUND_HEIGHT + 1));
    BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("less fees than conflicting txs") != std::string::npos,
        "a second refund that pays more than the refund and less than the refund and its child must be refused; got: " << v.reason);
    BOOST_CHECK(Pending(refund) && Pending(child));

    const CMutableTransaction claim = Claim(0, floor);
    CheckReplaces(claim, refund, "a claim at the relay floor over a refund with a child");
    BOOST_CHECK_MESSAGE(!Pending(child), "the child of the replaced refund leaves the mempool with it");
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// The other half of rule (ii). A claim that took a refund's place keeps it
// against every spend that sets a lock time, whether the claim signals or
// not: a second refund of either sequence, at any fee, and a spend by the
// claim branch that sets a lock time. So a claim and a refund do not take
// each other's place in turn. A second claim meets the fee rules where the
// first signals and a conflict where it does not, as before, and the claim
// that then waits keeps its place against a refund too.
BOOST_AUTO_TEST_CASE(a_claim_that_took_a_refunds_place_yields_to_no_spend_that_sets_a_lock_time)
{
    Fund(1);
    const CAmount floor = ClaimFloor();
    for (const uint32_t claimSequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction refund = Refund(0, LOW);
        Waits(refund);
        const CMutableTransaction claim = Spend(CLAIM, {0}, floor, claimSequence, 0);
        CheckReplaces(claim, refund, "a claim at the relay floor");

        for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
            for (const CAmount fee : {LOW, HIGH, 4 * HIGH}) {
                CheckRefusedWith(Spend(REFUND, {0}, fee, refundSequence, REFUND_HEIGHT), OPTED_OUT,
                    "a second refund while a claim waits");
                BOOST_CHECK(Pending(claim));
            }
        }
        CheckRefusedWith(Locked(0, HIGH), OPTED_OUT, "a spend by the claim branch that sets a lock time, while a claim waits,");
        BOOST_CHECK(Pending(claim));

        const CMutableTransaction second = Spend(CLAIM, {0}, HIGH, claimSequence, 0);
        if (claimSequence == SIGNAL) {
            const RelayVerdict low = Relay(Spend(CLAIM, {0}, floor + 1, NO_SIGNAL, 0));
            BOOST_CHECK_MESSAGE(!low.accepted && low.reason.find("insufficient fee") != std::string::npos,
                "a second claim that adds less than the increment over a claim that signals must be refused by the fee rules; got: " << low.reason);
            CheckReplaces(second, claim, "a second claim that pays more than a claim that signals");
            CheckRefusedWith(Refund(0, 4 * HIGH), OPTED_OUT, "a refund while the second claim waits");
            BOOST_CHECK(Pending(second));
        } else {
            CheckRefusedWith(second, OPTED_OUT, "a second claim over a claim that does not signal");
            BOOST_CHECK(Pending(claim));
        }
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
        mempool.clear();
    }
}

// The same for a claim that met no refund. A claim that signals waits. A
// refund that pays more is refused, and so is a spend by the claim branch
// that sets a lock time; before the rule each took the claim's place. A
// second claim with no lock time that pays more takes it by the fee rules.
BOOST_AUTO_TEST_CASE(a_waiting_claim_that_signals_yields_to_no_spend_that_sets_a_lock_time)
{
    Fund(1);
    const CMutableTransaction claim = Spend(CLAIM, {0}, LOW, SIGNAL, 0);
    Waits(claim);
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        CheckRefusedWith(Spend(REFUND, {0}, HIGH, sequence, REFUND_HEIGHT), OPTED_OUT, "a refund that pays more than a claim that signals");
        CheckRefusedWith(Locked(0, HIGH, sequence), OPTED_OUT, "a spend with a lock time that pays more than a claim that signals");
        BOOST_CHECK(Pending(claim));
    }
    CheckReplaces(Claim(0, HIGH), claim, "a claim that pays more than a claim that signals");
}

// Rule (ii) and its other half are for a v6 output. A spend of a witness v1
// output that sets a lock time and signals is replaced only by the fee
// rules, whatever the lock time of the transaction that arrives; and a
// waiting spend of one with no lock time that signals is replaced by a spend
// that sets a lock time and pays more.
BOOST_AUTO_TEST_CASE(the_two_halves_of_rule_ii_read_no_output_of_another_version)
{
    Fund(1, 1);
    const CMutableTransaction locked = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, REFUND_HEIGHT);
    Waits(locked);
    const RelayVerdict v = Relay(Spend(REFUND, {Plain(0)}, LOW / 2, NO_SIGNAL, 0));
    BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("insufficient fee") != std::string::npos,
        "a spend of a witness v1 output with no lock time that pays less must be refused by the fee rules; got: " << v.reason);
    BOOST_CHECK(Pending(locked));
    mempool.clear();

    const CMutableTransaction unlocked = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(unlocked);
    CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, REFUND_HEIGHT), unlocked,
        "a spend of a witness v1 output that sets a lock time and pays more");
}

// The two halves follow the v6 deployment. With the next block below the v6
// height, on a network that does not require standard transactions, a claim
// that pays less than a waiting refund that signals is refused by the fee
// rules, and a refund that pays more takes the place of a waiting claim that
// signals, as before the rule.
BOOST_AUTO_TEST_CASE(the_two_halves_of_rule_ii_wait_for_the_v6_height)
{
    Fund(1);
    const CMutableTransaction refund = Spend(REFUND, {0}, LOW, SIGNAL, REFUND_HEIGHT);
    const CMutableTransaction claim = Spend(CLAIM, {0}, LOW, SIGNAL, 0);
    {
        Waits(refund);
        ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
        ScopedRequireStandard notRequired(false);
        const RelayVerdict v = Relay(Claim(0, LOW / 2));
        BOOST_CHECK_MESSAGE(!v.accepted && v.reason.find("insufficient fee") != std::string::npos,
            "a claim that pays less while the v6 deployment is dormant must be refused by the fee rules; got: " << v.reason);
        BOOST_CHECK(Pending(refund));
    }
    mempool.clear();
    Waits(claim);
    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    ScopedRequireStandard notRequired(false);
    CheckReplaces(Refund(0, HIGH), claim, "a refund that pays more while the v6 deployment is dormant");
}

// With -mempoolreplacement=0 a claim at the relay floor is refused as every
// conflict is, and the refund stays.
BOOST_AUTO_TEST_CASE(with_replacement_switched_off_no_claim_takes_a_refunds_place)
{
    Fund(1);
    const CAmount floor = ClaimFloor();
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);

    ScopedReplacement off(false);
    CheckRefusedWith(Claim(0, floor), OPTED_OUT, "a claim at the relay floor with -mempoolreplacement=0");
    BOOST_CHECK(Pending(refund));
}

// Rule (i). A transaction that spends a contract output has that one input.
// With a witness v1 output or a second contract output beside it, in either
// order, as a claim or a refund, with a signal or without, with a lock time
// or without, it is refused before any script runs. The form the mempool
// took before the rule, two contract outputs with no lock time and no
// signal, is refused with the rest. One input is taken, and so is a spend of
// two outputs that are not contract outputs.
BOOST_AUTO_TEST_CASE(a_spend_of_a_contract_output_has_one_input)
{
    Fund(3, 2);
    struct Form {
        Branch branch;
        uint32_t sequence;
        uint32_t lockTime;
    };
    const Form forms[] = {
        {CLAIM, NO_SIGNAL, 0},
        {CLAIM, CTxIn::SEQUENCE_FINAL, 0},
        {CLAIM, SIGNAL, 0},
        {CLAIM, NO_SIGNAL, 1},
        {REFUND, NO_SIGNAL, (uint32_t)REFUND_HEIGHT},
        {REFUND, SIGNAL, (uint32_t)REFUND_HEIGHT},
    };
    for (const Form& form : forms) {
        CheckRefusedWith(Spend(form.branch, {0, Plain(0)}, LOW, form.sequence, form.lockTime), Inputs(2, 1),
            "a contract output with a witness v1 output after it");
        CheckRefusedWith(Spend(form.branch, {Plain(0), 0}, LOW, form.sequence, form.lockTime), Inputs(2, 1),
            "a contract output with a witness v1 output before it");
        CheckRefusedWith(Spend(form.branch, {0, 1}, LOW, form.sequence, form.lockTime), Inputs(2, 2),
            "two contract outputs");
        CheckRefusedWith(Spend(form.branch, {0, 1, 2}, LOW, form.sequence, form.lockTime), Inputs(3, 3),
            "three contract outputs");
        CheckRefusedWith(Spend(form.branch, {Plain(0), Plain(1), 2}, LOW, form.sequence, form.lockTime), Inputs(3, 1),
            "a contract output after two witness v1 outputs");
    }
    BOOST_CHECK_EQUAL(mempool.size(), 0u);

    Waits(Claim(0, LOW));
    Waits(Refund(1, LOW));
    Waits(Spend(REFUND, {Plain(0), Plain(1)}, LOW, SIGNAL, REFUND_HEIGHT));
    BOOST_CHECK_EQUAL(mempool.size(), 3u);
}

// Two refunds of two contract outputs wait. One transaction that claims both
// is refused and both refunds stay. A claim of each output alone takes the
// place of that output's refund and the other refund stays.
BOOST_AUTO_TEST_CASE(a_claim_of_two_contract_outputs_is_refused_and_each_is_claimed_alone)
{
    Fund(2);
    const CAmount floor = ClaimFloor();
    const CMutableTransaction refund0 = Refund(0, LOW);
    const CMutableTransaction refund1 = Refund(1, LOW);
    Waits(refund0);
    Waits(refund1);

    const std::vector<unsigned int> orders[] = {{0, 1}, {1, 0}};
    for (const std::vector<unsigned int>& order : orders) {
        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            CheckRefusedWith(Spend(CLAIM, order, HIGH, sequence, 0), Inputs(2, 2), "a claim of two contract outputs");
            CheckRefusedWith(Spend(REFUND, order, HIGH, sequence, REFUND_HEIGHT), Inputs(2, 2), "a refund of two contract outputs");
            BOOST_CHECK(Pending(refund0) && Pending(refund1));
        }
    }

    CheckReplaces(Claim(0, floor), refund0, "a claim of the first contract output alone");
    BOOST_CHECK_MESSAGE(Pending(refund1) && SpendWaits(0) && SpendWaits(1), "the refund of the second contract output must keep its place");
    CheckReplaces(Claim(1, floor), refund1, "a claim of the second contract output alone");
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
}

// Rule (i) beside rule (ii). A claim spends the contract output and a second
// output, a coin or a second contract output. A node that holds another
// spend of that second output, in the form that opts out, refuses the claim
// as a conflict. A node that holds no spend of either output refuses the
// claim by rule (i). So no node holds such a claim while another holds the
// refund, and the refund is taken at every node.
BOOST_AUTO_TEST_CASE(a_claim_with_a_second_input_enters_no_mempool)
{
    Fund(2, 1);
    for (const bool secondIsContract : {false, true}) {
        const Coin second = secondIsContract ? Contract(1) : PlainCoin(0);
        for (const bool contractFirst : {true, false}) {
            for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
                const CMutableTransaction claim = SpendCoins(CLAIM, Ordered(Contract(0), second, contractFirst), LOW, sequence, 0);

                // A node that holds no spend of either output.
                CheckRefusedWith(claim, Inputs(2, secondIsContract ? 2 : 1), "a claim with a second input, at a node that holds nothing,");
                BOOST_CHECK_EQUAL(mempool.size(), 0u);

                // A node that holds the refund and the other spend of the
                // second output.
                const CMutableTransaction refund = Refund(0, LOW);
                const CMutableTransaction other = SpendCoins(CLAIM, {second}, LOW, NO_SIGNAL, 0);
                Waits(refund);
                Waits(other);
                CheckRefusedWith(claim, OPTED_OUT, "a claim with a second input, at a node that holds another spend of it,");
                BOOST_CHECK(Pending(refund) && Pending(other));
                mempool.clear();
            }
        }
    }
}

// A claim that brings an output of a waiting transaction beside the contract
// output is refused by rule (i), in either order of its inputs, alone and
// over a refund. With such a claim below the waiting transaction, a second
// spend of that transaction's coin would take the claim out with it. The
// second spend replaces the transaction and its child, and the refund keeps
// its place.
BOOST_AUTO_TEST_CASE(a_claim_that_brings_an_output_of_a_waiting_transaction_is_refused_and_the_refund_keeps_its_place)
{
    Fund(1, 1);
    for (const uint32_t refundSequence : {NO_SIGNAL, SIGNAL}) {
        for (const uint32_t claimSequence : {NO_SIGNAL, SIGNAL}) {
            for (const bool contractFirst : {true, false}) {
                const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
                Waits(parent);
                const CMutableTransaction child = Child(parent, LOW, SIGNAL);
                Waits(child);
                const CMutableTransaction claim = SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(parent), contractFirst), 10 * LOW, claimSequence, 0);
                CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(child), contractFirst), 10 * LOW, claimSequence, 0), Inputs(2, 1),
                    "a claim that brings an output of a waiting transaction, ahead of any refund,");
                BOOST_CHECK(!SpendWaits(0));

                const CMutableTransaction refund = Spend(REFUND, {0}, LOW, refundSequence, REFUND_HEIGHT);
                Waits(refund);
                const RelayVerdict v = Relay(claim);
                BOOST_CHECK_MESSAGE(!v.accepted && !Pending(claim), "a claim that would wait below a transaction of another sender must be refused; got: " << v.reason);
                BOOST_CHECK(Pending(refund) && Pending(parent) && Pending(child));

                CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), parent, "a second spend of the parent's coin");
                BOOST_CHECK(!Pending(child));
                BOOST_CHECK_MESSAGE(SpendWaits(0) && Pending(refund), "the refund must keep its place");
                mempool.clear();
            }
        }
    }
}

// A refund is held to one input as a claim is: with a second contract output
// or an output of a waiting transaction beside the first it never waits, so
// it holds no place against a claim. The refund of the contract output alone
// is taken.
BOOST_AUTO_TEST_CASE(a_refund_with_a_second_input_never_waits)
{
    Fund(2, 1);
    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        for (const bool contractFirst : {true, false}) {
            CheckRefusedWith(SpendCoins(REFUND, Ordered(Contract(0), OutputOf(parent), contractFirst), LOW, sequence, REFUND_HEIGHT),
                Inputs(2, 1), "a refund that brings an output of a waiting transaction");
            CheckRefusedWith(SpendCoins(REFUND, Ordered(Contract(0), Contract(1), contractFirst), LOW, sequence, REFUND_HEIGHT),
                Inputs(2, 2), "a refund with a second contract output");
        }
    }
    BOOST_CHECK(!SpendWaits(0) && !SpendWaits(1));
    Waits(Refund(0, LOW));
}

// Rule (i) is the mempool's alone. A block holds a claim with a second input
// and connects. When that block is disconnected, the claim with one input
// returns to the mempool and the claim with two does not.
BOOST_AUTO_TEST_CASE(a_block_may_hold_a_spend_with_two_inputs_and_it_does_not_return_to_the_mempool)
{
    Fund(2, 1);
    const CMutableTransaction two = Spend(CLAIM, {0, Plain(0)}, LOW, NO_SIGNAL, 0);
    const CMutableTransaction one = Claim(1, LOW);
    CheckRefusedWith(two, Inputs(2, 1), "a claim with a second input");

    const CBlock block = CreateAndProcessBlock({two, one}, coinbaseSpk);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the claim of two inputs must connect");
    BOOST_CHECK(!Unspent(0) && !Unspent(1));

    DisconnectTip();
    BOOST_CHECK(Unspent(0) && Unspent(1));
    BOOST_CHECK_MESSAGE(Pending(one), "the claim with one input must return to the mempool");
    BOOST_CHECK_MESSAGE(!Pending(two), "the claim with two inputs must not return to the mempool");
}

// Rule (i) follows the v6 deployment. With the next block below the v6
// height a claim with a second input gets the verdict it had: where relay
// requires standard transactions, the refusal of a dormant witness version,
// and where it does not, as on regtest by default, the mempool takes it.
BOOST_AUTO_TEST_CASE(rule_i_waits_for_the_v6_height)
{
    Fund(2, 1);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, NO_SIGNAL, 0);
    const CMutableTransaction refund = Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    CheckRefusedWith(claim, Inputs(2, 1), "a claim with a second input");
    CheckRefusedWith(refund, Inputs(2, 2), "a refund of two contract outputs");

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefusedWith(claim, "dormant-witness-version (code 64)", "a claim with a second input while the v6 deployment is dormant");
    ScopedRequireStandard notRequired(false);
    Waits(claim);
    mempool.clear();
    Waits(refund);
}

// The refusal by rule (i) comes after the inputs are loaded and before any
// script. What the chain state loaded for the refused transaction leaves the
// coins cache again.
BOOST_AUTO_TEST_CASE(a_refusal_by_rule_i_leaves_no_entry_in_the_coins_cache)
{
    Fund(1, 1);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->Flush());
        BOOST_REQUIRE(!pcoinsTip->HaveCoinsInCache(F.GetHash()));
    }
    CheckRefusedWith(Spend(CLAIM, {0, Plain(0)}, LOW, NO_SIGNAL, 0), Inputs(2, 1), "a claim with a second input, with the cache empty,");
    LOCK(cs_main);
    BOOST_CHECK_MESSAGE(!pcoinsTip->HaveCoinsInCache(F.GetHash()),
        "the refusal must leave the funding transaction out of the coins cache");
}

// Rule (iii). No transaction is taken that spends an output of a waiting
// spend of a contract output that sets a lock time: a refund of either
// sequence, and a spend by the claim branch that sets a lock time, which
// rule (iv) does not take and which is placed past acceptance, as one taken
// before the v6 height waits. The child is refused with a sequence that
// signals and with one that does not, and with the refund's output as its
// second input. The waiting spend stays alone.
BOOST_AUTO_TEST_CASE(no_transaction_is_taken_below_a_waiting_spend_that_sets_a_lock_time)
{
    Fund(1, 1);
    struct Form {
        Branch branch;
        uint32_t sequence;
        uint32_t lockTime;
    };
    const Form forms[] = {
        {REFUND, NO_SIGNAL, (uint32_t)REFUND_HEIGHT},
        {REFUND, SIGNAL, (uint32_t)REFUND_HEIGHT},
        {CLAIM, NO_SIGNAL, 1},
        {CLAIM, CTxIn::SEQUENCE_FINAL, 1},
    };
    for (const Form& form : forms) {
        const CMutableTransaction waiting = Spend(form.branch, {0}, LOW, form.sequence, form.lockTime);
        if (form.branch == REFUND)
            Waits(waiting);
        else
            Place(waiting, LOW);
        for (const uint32_t sequence : {CTxIn::SEQUENCE_FINAL, SIGNAL})
            CheckRefusedWith(Child(waiting, HIGH, sequence), BelowLocked(0), "a child of a waiting spend that sets a lock time");
        CheckRefusedWith(SpendCoins(CLAIM, {PlainCoin(0), OutputOf(waiting)}, HIGH, NO_SIGNAL, 0), BelowLocked(1),
            "a transaction whose second input is an output of a waiting spend that sets a lock time");
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
        mempool.clear();
    }
}

// What rule (iii) leaves alone: a child of a waiting claim with no lock
// time, which is how a claim's fee is raised, whether the claim signals or
// not; and a child of a spend of a witness v1 output that sets a lock time.
BOOST_AUTO_TEST_CASE(a_child_of_a_waiting_claim_is_taken)
{
    Fund(1, 1);
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL, CTxIn::SEQUENCE_FINAL}) {
        const CMutableTransaction claim = Spend(CLAIM, {0}, LOW, sequence, 0);
        Waits(claim);
        Waits(Child(claim, HIGH));
        BOOST_CHECK_EQUAL(mempool.size(), 2u);
        mempool.clear();
    }
    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, LOW, NO_SIGNAL, REFUND_HEIGHT);
    Waits(plain);
    Waits(Child(plain, HIGH));
}

// Rule (iii) beside rule (ii), for a spend by the claim branch that sets a
// lock time and waits from before the v6 height: rule (iv) takes none, so it
// is placed past acceptance. It is not carried ahead of a refund, and the
// fees of a transaction below it would count against a refund. No
// transaction is taken below it, and a refund that pays more than it alone
// takes its place.
BOOST_AUTO_TEST_CASE(a_refund_that_pays_more_replaces_a_claim_with_a_lock_time_that_nothing_waits_below)
{
    Fund(1);
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        const CMutableTransaction locked = Locked(0, LOW, sequence);
        Place(locked, LOW);
        const CMutableTransaction below = Child(locked, 4 * HIGH);
        CheckRefusedWith(below, BelowLocked(0), "a transaction below a claim with a lock time");
        CheckReplaces(Refund(0, HIGH), locked, "a refund that pays more than a claim with a lock time");
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
        mempool.clear();
    }
}

// Rule (iii) follows the v6 deployment: with the next block below the v6
// height a child of a waiting refund is taken, as before the rule.
BOOST_AUTO_TEST_CASE(rule_iii_waits_for_the_v6_height)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    const CMutableTransaction child = Child(refund, HIGH);
    CheckRefusedWith(child, BelowLocked(0), "a child of a waiting refund");

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    Waits(child);
}

// A block holds a refund and a spend of the refund's output. When it is
// disconnected the refund returns to the mempool and the spend of its output
// does not: its sender sends it again once a block holds the refund.
BOOST_AUTO_TEST_CASE(after_a_block_is_disconnected_the_refund_returns_and_the_spend_of_its_output_does_not)
{
    Fund(1);
    const CMutableTransaction refund = Refund(0, LOW);
    const CMutableTransaction child = Child(refund, LOW);
    const CBlock block = CreateAndProcessBlock({refund, child}, coinbaseSpk);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the refund and its child must connect");

    DisconnectTip();
    BOOST_CHECK_MESSAGE(Pending(refund), "the refund must return to the mempool");
    BOOST_CHECK_MESSAGE(!Pending(child), "the spend of the refund's output must not return to the mempool");
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// The rule that a replacement spends every contract output its conflicts
// spend stays beside rule (i), for a waiting spend that rule (i) did not
// judge. On a network that does not require standard transactions a spend of
// a contract output is taken below the v6 height with a second input. From
// the height a spend of that second input alone is refused, the waiting
// spend keeps its place, and a claim of the contract output alone replaces
// it. The entry holds the record the rule reads.
BOOST_AUTO_TEST_CASE(a_spend_taken_below_the_v6_height_is_kept_from_the_height)
{
    Fund(1, 1);
    const std::vector<unsigned int> orders[] = {{0, Plain(0)}, {Plain(0), 0}};
    for (const std::vector<unsigned int>& order : orders) {
        const CMutableTransaction waiting = Spend(CLAIM, order, LOW, SIGNAL, 0);
        {
            ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
            ScopedRequireStandard notRequired(false);
            Waits(waiting);
        }
        BOOST_CHECK(Recorded(waiting) == std::vector<COutPoint>(1, COutPoint(F.GetHash(), 0)));
        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, sequence, 0), KEPT, "a spend of the second input alone, from the v6 height,");
            BOOST_CHECK_MESSAGE(Pending(waiting) && SpendWaits(0), "the spend taken below the height must keep its place");
        }
        CheckReplaces(Claim(0, HIGH), waiting, "a claim of the contract output alone");
        mempool.clear();
    }
}

// The same rule over waiting spends placed in the mempool past acceptance,
// in each form: a waiting spend of the contract output and of a witness v1
// output is contested through the witness v1 output alone, by a transaction
// that signals and by one that does not. Each is refused and the waiting
// spend stays: where the waiting spend signals, by the rule, and where it
// opts out at that output, as before the rule.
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
            Place(waiting, LOW);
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

// Two spends wait, each of one contract output and one witness v1 output,
// placed past acceptance. A transaction arrives that spends the contract
// output of one and the witness v1 output of the other. It takes the place
// of neither, since the contract output of the second would be left with no
// spend. Both crossings are read, in each order of the arriving inputs, so
// the verdict does not rest on which of the two conflicts is read first.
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
    const std::vector<unsigned int> crossings[] = {{0, Plain(1)}, {Plain(1), 0}, {1, Plain(0)}, {Plain(0), 1}};
    for (const Form& form : forms) {
        const CMutableTransaction first = Spend(form.branch, {0, Plain(0)}, LOW, form.sequence, form.lockTime);
        const CMutableTransaction second = Spend(form.branch, {1, Plain(1)}, LOW, form.sequence, form.lockTime);
        Place(first, LOW);
        Place(second, LOW);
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
    }
}

// A spend of two contract outputs with a lock time, placed past acceptance.
// A claim of one of the two is refused, since the other would be left with
// no spend, whatever it pays, and a claim of both is refused by rule (i).
BOOST_AUTO_TEST_CASE(a_waiting_spend_of_two_contract_outputs_is_replaced_by_no_spend_of_one)
{
    Fund(2);
    const std::vector<unsigned int> orders[] = {{0, 1}, {1, 0}};
    for (const std::vector<unsigned int>& order : orders) {
        const CMutableTransaction refund = Spend(REFUND, order, LOW, NO_SIGNAL, REFUND_HEIGHT);
        CheckRefusedWith(refund, Inputs(2, 2), "a refund of two contract outputs");
        Place(refund, LOW);
        for (const unsigned int n : {0u, 1u}) {
            for (const CAmount fee : {HIGH, each / 2})
                CheckRefusedWith(Claim(n, fee), KEPT, "a claim of one of the two contract outputs");
            BOOST_CHECK(Pending(refund) && SpendWaits(0) && SpendWaits(1));
        }
        CheckRefusedWith(Spend(CLAIM, order, HIGH, NO_SIGNAL, 0), Inputs(2, 2), "a claim of both contract outputs");
        BOOST_CHECK(Pending(refund));
        mempool.clear();
    }
}

// What acceptance records on a mempool entry: the contract output the
// transaction spends, and nothing for a spend of an output of another kind.
BOOST_AUTO_TEST_CASE(acceptance_records_the_contract_output_a_transaction_spends)
{
    Fund(2, 1);
    const uint256 f = F.GetHash();

    const CMutableTransaction claim = Claim(1, LOW);
    Waits(claim);
    BOOST_CHECK(Recorded(claim) == std::vector<COutPoint>(1, COutPoint(f, 1)));

    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    BOOST_CHECK(Recorded(refund) == std::vector<COutPoint>(1, COutPoint(f, 0)));

    const CMutableTransaction plain = Spend(REFUND, {Plain(0)}, LOW, NO_SIGNAL, 0);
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
    Place(waiting, LOW);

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
    Place(claim, LOW);

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckReplaces(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), claim,
        "a spend of the second input while the v6 deployment is dormant");
    BOOST_CHECK(!SpendWaits(0));
}

// With -mempoolreplacement=0 every conflict is refused before the rule reads
// it, with the reason it had.
BOOST_AUTO_TEST_CASE(with_replacement_switched_off_a_conflict_is_refused_as_before)
{
    Fund(1, 1);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    Place(claim, LOW);

    ScopedReplacement off(false);
    CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), OPTED_OUT,
        "a spend of the second input with -mempoolreplacement=0");
    BOOST_CHECK(Pending(claim));
}

// Rule (iv). A spend of a contract output that sets a lock time is taken
// only where its script checked a lock time above zero. A spend by the claim
// branch checks none. It is refused in every form: a lock time of 1, the
// refund's own, one not reached with a final sequence, a time; with a signal
// and without; at a low fee and a high one; from a peer and from the node's
// own caller; with nothing waiting, and over a waiting refund that it
// outbids, which keeps its place. The refusal has no score. A refund, with a
// signal or without and with a later lock time, is taken, and so is a claim
// with a lock time of zero at each sequence.
BOOST_AUTO_TEST_CASE(a_spend_that_sets_a_lock_time_is_taken_only_where_its_script_checked_one)
{
    Fund(1);
    struct Form {
        uint32_t sequence;
        uint32_t lockTime;
    };
    const Form forms[] = {
        {NO_SIGNAL, 1},
        {SIGNAL, 1},
        {NO_SIGNAL, (uint32_t)REFUND_HEIGHT},
        {CTxIn::SEQUENCE_FINAL, 1},
        {CTxIn::SEQUENCE_FINAL, 499999999},
        {NO_SIGNAL, LOCKTIME_THRESHOLD},
    };
    for (const Form& form : forms) {
        for (const CAmount fee : {LOW, HIGH}) {
            for (const bool fromPeer : {false, true}) {
                CheckRefusedWith(Spend(CLAIM, {0}, fee, form.sequence, form.lockTime), UNCHECKED,
                    "a spend by the claim branch that sets a lock time", fromPeer);
                BOOST_CHECK_EQUAL(mempool.size(), 0u);
            }
        }
    }

    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    for (const Form& form : forms) {
        CheckRefusedWith(Spend(CLAIM, {0}, HIGH, form.sequence, form.lockTime), UNCHECKED,
            "a spend by the claim branch that sets a lock time and outbids a waiting refund");
        BOOST_CHECK(Pending(refund));
        BOOST_CHECK_EQUAL(mempool.size(), 1u);
    }
    mempool.clear();

    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
        Waits(Spend(REFUND, {0}, LOW, sequence, REFUND_HEIGHT));
        mempool.clear();
    }
    Waits(Spend(REFUND, {0}, LOW, NO_SIGNAL, (uint32_t)REFUND_HEIGHT + 1));
    mempool.clear();
    for (const uint32_t sequence : {NO_SIGNAL, SIGNAL, CTxIn::SEQUENCE_FINAL}) {
        Waits(Spend(CLAIM, {0}, LOW, sequence, 0));
        mempool.clear();
    }
}

// What counts as a lock time checked. A branch that waits for a time checks
// one: its spend is taken, and a spend by the other branch that sets the
// same time is refused. A branch whose operand is zero passes for every
// height and is no time lock: its spend is refused when it sets a lock time
// and taken with a lock time of zero.
BOOST_AUTO_TEST_CASE(a_time_lock_is_a_lock_time_checked_and_an_operand_of_zero_is_none)
{
    Fund(1, 2);
    const CScript timed = HtlcScript(Sha256(secret), payee, payer, LOCKTIME_THRESHOLD);
    const Coin timedCoin = FundScript(timed, 0);
    CheckRefusedWith(SpendScript(timed, timedCoin, CLAIM, LOW, NO_SIGNAL, LOCKTIME_THRESHOLD + 1), UNCHECKED,
        "a spend by the claim branch that sets a time");
    Waits(SpendScript(timed, timedCoin, REFUND, LOW, NO_SIGNAL, LOCKTIME_THRESHOLD + 1));
    mempool.clear();

    const CScript unlocked = HtlcScript(Sha256(secret), payee, payer, 0);
    const Coin unlockedCoin = FundScript(unlocked, 1);
    for (const uint32_t lockTime : {1u, (uint32_t)REFUND_HEIGHT})
        CheckRefusedWith(SpendScript(unlocked, unlockedCoin, REFUND, LOW, NO_SIGNAL, lockTime), UNCHECKED,
            "a spend by a branch with an operand of zero that sets a lock time");
    Waits(SpendScript(unlocked, unlockedCoin, REFUND, LOW, NO_SIGNAL, 0));
}

// The record itself. The checker records a lock-time check once it has
// passed with an operand above zero: a check that fails (a lock time not
// reached, the other kind of lock, a final sequence) records nothing, a
// check of zero records nothing, and a later failed check leaves an earlier
// record as it is.
BOOST_AUTO_TEST_CASE(the_checker_records_a_lock_time_check_only_once_it_has_passed)
{
    struct Step {
        uint32_t lockTime;
        uint32_t sequence;
        int64_t operand;
        bool passes;
        bool recorded;
    };
    const Step steps[] = {
        {100, NO_SIGNAL, 101, false, false},
        {100, NO_SIGNAL, LOCKTIME_THRESHOLD, false, false},
        {LOCKTIME_THRESHOLD, NO_SIGNAL, 100, false, false},
        {100, CTxIn::SEQUENCE_FINAL, 100, false, false},
        {100, NO_SIGNAL, 0, true, false},
        {0, NO_SIGNAL, 0, true, false},
        {100, NO_SIGNAL, 100, true, true},
        {100, NO_SIGNAL, 1, true, true},
        {100, SIGNAL, 100, true, true},
        {LOCKTIME_THRESHOLD + 1, NO_SIGNAL, LOCKTIME_THRESHOLD, true, true},
    };
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0), CScript(), NO_SIGNAL));
    mtx.vout.push_back(CTxOut(1, CScript() << OP_1));
    for (const Step& step : steps) {
        mtx.nLockTime = step.lockTime;
        mtx.vin[0].nSequence = step.sequence;
        const CTransaction tx(mtx);
        PrecomputedTransactionData txdata(tx);
        const LockTimeRecordingSignatureChecker checker(&tx, 0, 1, txdata);
        BOOST_CHECK_MESSAGE(!checker.LockTimeChecked(), "a checker that ran nothing has no record");
        BOOST_CHECK_MESSAGE(checker.CheckLockTime(CScriptNum(step.operand)) == step.passes,
            "operand " << step.operand << " with lock time " << step.lockTime << " and sequence " << step.sequence << " must " << (step.passes ? "pass" : "fail"));
        BOOST_CHECK_MESSAGE(checker.LockTimeChecked() == step.recorded,
            "operand " << step.operand << " with lock time " << step.lockTime << " and sequence " << step.sequence << " must " << (step.recorded ? "be recorded" : "leave no record"));
    }

    mtx.nLockTime = 100;
    mtx.vin[0].nSequence = NO_SIGNAL;
    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    const LockTimeRecordingSignatureChecker checker(&tx, 0, 1, txdata);
    BOOST_CHECK(checker.CheckLockTime(CScriptNum(0)) && !checker.LockTimeChecked());
    BOOST_CHECK(!checker.CheckLockTime(CScriptNum(101)) && !checker.LockTimeChecked());
    BOOST_CHECK(checker.CheckLockTime(CScriptNum(100)) && checker.LockTimeChecked());
    BOOST_CHECK(!checker.CheckLockTime(CScriptNum(101)) && checker.LockTimeChecked());
}

// Rule (iv) follows the v6 deployment. With the next block below the v6
// height a spend by the claim branch that sets a lock time gets the verdict
// it had: where relay requires standard transactions, the refusal of a
// dormant witness version, and where it does not, the mempool takes it.
BOOST_AUTO_TEST_CASE(rule_iv_waits_for_the_v6_height)
{
    Fund(1);
    const CMutableTransaction locked = Locked(0, LOW);
    CheckRefusedWith(locked, UNCHECKED, "a spend by the claim branch that sets a lock time");

    ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefusedWith(locked, "dormant-witness-version (code 64)", "the same spend while the v6 deployment is dormant");
    ScopedRequireStandard notRequired(false);
    Waits(locked);
}

// Rule (iv) is asked at every relay setting, as rule (i) is: with
// replacement switched off, and where relay does not require standard
// transactions. A refund is taken there too.
BOOST_AUTO_TEST_CASE(rule_iv_is_asked_at_every_relay_setting)
{
    Fund(1);
    {
        ScopedReplacement off(false);
        CheckRefusedWith(Locked(0, LOW), UNCHECKED, "a spend by the claim branch that sets a lock time, with -mempoolreplacement=0,");
    }
    ScopedRequireStandard notRequired(false);
    CheckRefusedWith(Locked(0, LOW), UNCHECKED, "a spend by the claim branch that sets a lock time, where standard transactions are optional,");
    Waits(Refund(0, LOW));
}

// Rule (iv) runs the script itself and takes nothing from the runs before
// it. CheckInputs runs no input script for a transaction in the form of an
// asset authority's while the asset deployment is active and a key set is
// loaded: regtest with a key set and stagenet, and no height on mainnet. A
// spend of the contract output in that form that sets a lock time reaches
// rule (iv) with no script run. Rule (iv) refuses it where its script fails:
// before the script reaches a lock-time check, where the check fails, and
// after the check has passed and recorded the lock time. The refusal has no
// score and a waiting refund keeps its place. With no key set loaded
// CheckInputs refuses the form, at a score of 100, and rule (iv) is not
// reached.
BOOST_AUTO_TEST_CASE(rule_iv_refuses_a_script_that_fails_where_no_run_before_it_ran_the_script)
{
    Fund(1);
    const valtype claimBranch(1, 0x01), refundBranch;
    {
        const RelayVerdict v = Relay(AuthorityForm(0, HIGH, 1, claimBranch));
        BOOST_CHECK_MESSAGE(!v.accepted && v.score == 100 && v.reason.compare(0, 32, "bad-usdsoq-authority-unavailable") == 0,
            "with no key set loaded the form must be refused before rule (iv); got: " << v.reason << ", score " << v.score);
    }

    const UsdsoqTestAuthority authority;
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    struct Form {
        uint32_t lockTime;
        valtype selector;
        std::string error;
    };
    const Form forms[] = {
        {1, claimBranch, "Script failed an OP_EQUALVERIFY operation"},
        {1, refundBranch, "Locktime requirement not satisfied"},
        {(uint32_t)REFUND_HEIGHT, refundBranch, "OP_CHECKDILITHIUMKEYHASH verification failed (keyhash mismatch or bad signature)"},
    };
    for (const Form& form : forms) {
        for (const bool fromPeer : {false, true}) {
            CheckRefusedWith(AuthorityForm(0, HIGH, form.lockTime, form.selector),
                "v6-locktime-unchecked, the script failed (" + form.error + ") (code 64)",
                "a spend that sets a lock time, whose script fails and no run before rule (iv) ran it,", fromPeer);
            BOOST_CHECK(Pending(refund));
            BOOST_CHECK_EQUAL(mempool.size(), 1u);
        }
    }
}

// The refusal by rule (iv) comes after the scripts. What the chain state
// loaded for the refused transaction leaves the coins cache again.
BOOST_AUTO_TEST_CASE(a_refusal_by_rule_iv_leaves_no_entry_in_the_coins_cache)
{
    Fund(1);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->Flush());
        BOOST_REQUIRE(!pcoinsTip->HaveCoinsInCache(F.GetHash()));
    }
    CheckRefusedWith(Locked(0, LOW), UNCHECKED, "a spend by the claim branch that sets a lock time, with the cache empty,");
    LOCK(cs_main);
    BOOST_CHECK_MESSAGE(!pcoinsTip->HaveCoinsInCache(F.GetHash()),
        "the refusal must leave the funding transaction out of the coins cache");
}

// Rule (iv) is the mempool's alone. A block holds a spend by the claim
// branch that sets a lock time, a spend of its output, and a refund of a
// second contract output, and connects. When that block is disconnected the
// refund returns to the mempool; the claim does not, and the spend of its
// output leaves with it.
BOOST_AUTO_TEST_CASE(a_block_may_hold_a_claim_that_sets_a_lock_time_and_it_does_not_return_to_the_mempool)
{
    Fund(2);
    const CMutableTransaction locked = Locked(0, LOW);
    const CMutableTransaction below = Child(locked, LOW);
    const CMutableTransaction refund = Refund(1, LOW);
    CheckRefusedWith(locked, UNCHECKED, "a spend by the claim branch that sets a lock time");

    const CBlock block = CreateAndProcessBlock({locked, below, refund}, coinbaseSpk);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the claim that sets a lock time must connect");
    BOOST_CHECK(!Unspent(0) && !Unspent(1));

    DisconnectTip();
    BOOST_CHECK(Unspent(0) && Unspent(1));
    BOOST_CHECK_MESSAGE(Pending(refund), "the refund must return to the mempool");
    BOOST_CHECK_MESSAGE(!Pending(locked), "the claim that sets a lock time must not return to the mempool");
    BOOST_CHECK_MESSAGE(!Pending(below), "the spend of its output must not return to the mempool");
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

// What the second run costs, as a measure and no verdict, at the limits of
// a standard spend: a script of 3,600 bytes that checks 50 signatures, the
// most that 100 satisfaction items hold, and then the lock time. The spend
// is accepted, which runs rule (iv) and stores the signature checks. The run
// of rule (iv) is then timed over many repeats, beside a run of a spend the
// cache has not seen, which verifies its signatures. Printed with
// --log_level=message. The two times are not compared: a time is no
// verdict of a unit test. The case requires that each run passes and
// that the run of rule (iv) records the lock time.
BOOST_AUTO_TEST_CASE(the_second_run_of_the_largest_standard_script_is_timed)
{
    Fund(1, 1);
    const unsigned int checks = MAX_STANDARD_V6_SATISFACTION_ITEMS / 2;
    CScript large;
    for (unsigned int i = 0; i < checks; ++i)
        large << payer.keyhash << OP_CHECKDILITHIUMKEYHASH;
    large << CScriptNum(REFUND_HEIGHT) << OP_CHECKLOCKTIMEVERIFY << OP_DROP;
    while (large.size() + 1 < MAX_STANDARD_V6_SCRIPT_SIZE) {
        const size_t room = MAX_STANDARD_V6_SCRIPT_SIZE - 1 - large.size();
        // A push of 520 bytes and OP_DROP take 524 bytes; the last push
        // takes what is left.
        const size_t n = room >= 1048 ? 520 : room > 524 ? 260 : room - 4;
        BOOST_REQUIRE(n > 255 && n <= MAX_SCRIPT_ELEMENT_SIZE);
        large << valtype(n, 0x42) << OP_DROP;
    }
    large << OP_1;
    BOOST_REQUIRE_EQUAL(large.size(), (size_t)MAX_STANDARD_V6_SCRIPT_SIZE);
    const Coin coin = FundScript(large, 0);

    const auto spendOf = [&](CAmount fee) {
        CMutableTransaction S;
        S.nVersion = 2;
        S.nLockTime = REFUND_HEIGHT;
        S.vin.push_back(CTxIn(coin.out, CScript(), NO_SIGNAL));
        S.vout.push_back(CTxOut(coin.value - fee, coinbaseSpk));
        const valtype sig = payer.Sign(large, S, 0, coin.value);
        std::vector<valtype>& stack = S.vin[0].scriptWitness.stack;
        for (unsigned int i = 0; i < checks; ++i) {
            stack.push_back(sig);
            stack.push_back(payer.pub);
        }
        stack.push_back(valtype(large.begin(), large.end()));
        stack.push_back(PrefixedPubkey(payer.pub));
        return S;
    };
    const CMutableTransaction spend = spendOf(5 * HIGH);
    Waits(spend);

    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2WSH_DILITHIUM |
                               SCRIPT_VERIFY_DILITHIUM_KEYHASH | SCRIPT_VERIFY_V6_CONTROLFLOW;
    const CScript program = V6ProgramFor(large);
    const CTransaction tx(spend);
    PrecomputedTransactionData txdata(tx);
    const int repeats = 100;
    const auto warmStart = std::chrono::steady_clock::now();
    for (int i = 0; i < repeats; ++i) {
        const LockTimeRecordingSignatureChecker checker(&tx, 0, coin.value, txdata);
        ScriptError serror;
        BOOST_REQUIRE(VerifyScript(tx.vin[0].scriptSig, program, &tx.vin[0].scriptWitness, flags, checker, &serror));
        BOOST_REQUIRE(checker.LockTimeChecked());
    }
    const double warm = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - warmStart).count() / repeats;

    const int coldRepeats = 5;
    double cold = 0;
    for (int i = 0; i < coldRepeats; ++i) {
        const CTransaction other(spendOf(5 * HIGH + 2 + i));
        PrecomputedTransactionData otherData(other);
        const CachingTransactionSignatureChecker checker(&other, 0, coin.value, false, otherData);
        ScriptError serror;
        const auto start = std::chrono::steady_clock::now();
        BOOST_REQUIRE(VerifyScript(other.vin[0].scriptSig, program, &other.vin[0].scriptWitness, flags, checker, &serror));
        cold += std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count();
    }
    cold /= coldRepeats;
    BOOST_TEST_MESSAGE("the second run of a script of " << large.size() << " bytes with " << checks << " signature checks, a transaction of "
        << GetVirtualTransactionSize(tx) << " virtual bytes: " << warm << " microseconds; a run that verifies the signatures: " << cold << " microseconds");
}

// A claim with a second input, made from an output of the tip block. A
// refund waits, and a block holds a spend of another coin. A claim of the
// contract output and of that spend's output is refused by rule (i), in
// either order of its inputs, with a signal and without, and the refund
// keeps its place. The block is disconnected: the spend returns to the
// mempool beside the refund and the claim is refused again. A second spend
// of the coin replaces the first, and the refund still waits.
BOOST_AUTO_TEST_CASE(a_claim_that_brings_an_output_of_the_tip_block_is_refused_before_and_after_the_block_is_disconnected)
{
    Fund(1, 1);
    const CMutableTransaction refund = Refund(0, LOW);
    Waits(refund);
    const CMutableTransaction parent = SpendCoins(REFUND, {PlainCoin(0)}, LOW, SIGNAL, 0);
    const CBlock block = CreateAndProcessBlock({parent}, coinbaseSpk);
    BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the block with the spend of the coin must connect");
    BOOST_REQUIRE(Pending(refund) && !Pending(parent));

    for (const bool disconnected : {false, true}) {
        if (disconnected) {
            DisconnectTip();
            BOOST_REQUIRE_MESSAGE(Pending(parent), "the spend of the coin must return to the mempool");
        }
        for (const uint32_t sequence : {NO_SIGNAL, SIGNAL}) {
            for (const bool contractFirst : {true, false}) {
                CheckRefusedWith(SpendCoins(CLAIM, Ordered(Contract(0), OutputOf(parent), contractFirst), HIGH, sequence, 0), Inputs(2, 1),
                    disconnected ? "a claim that brings an output of a block that left the chain" : "a claim that brings an output of the tip block");
                BOOST_CHECK(Pending(refund) && SpendWaits(0));
            }
        }
    }

    CheckReplaces(SpendCoins(REFUND, {PlainCoin(0)}, HIGH, NO_SIGNAL, 0), parent, "a second spend of the coin");
    BOOST_CHECK_MESSAGE(Pending(refund) && SpendWaits(0), "the refund must keep its place");
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
}

// A waiting transaction made the contract output, and a second waiting
// transaction made a witness v1 output. A spend of both is refused by rule
// (i) in either order of its inputs, and so is a spend of the contract
// output with a confirmed coin beside it. Both waiting transactions stay,
// and a spend of the contract output alone is taken.
BOOST_AUTO_TEST_CASE(a_spend_of_a_waiting_contract_output_with_an_output_of_a_second_waiting_transaction_is_refused)
{
    Fund(1, 3);
    const CMutableTransaction maker = SpendCoins(CLAIM, {PlainCoin(0)}, LOW, SIGNAL, 0, true);
    Waits(maker);
    const CMutableTransaction parent = SpendCoins(CLAIM, {PlainCoin(1)}, LOW, SIGNAL, 0);
    Waits(parent);
    for (const bool makerFirst : {true, false}) {
        CheckRefusedWith(SpendCoins(CLAIM, Ordered(OutputOf(maker, true), OutputOf(parent), makerFirst), LOW, NO_SIGNAL, 0),
            Inputs(2, 1), "a spend of the maker's contract output with an output of a second waiting transaction");
        CheckRefusedWith(SpendCoins(CLAIM, Ordered(OutputOf(maker, true), PlainCoin(2), makerFirst), LOW, NO_SIGNAL, 0),
            Inputs(2, 1), "a spend of the maker's contract output with a confirmed coin beside it");
    }
    BOOST_CHECK(Pending(maker) && Pending(parent));
    BOOST_CHECK_EQUAL(mempool.size(), 2u);
    Waits(SpendCoins(CLAIM, {OutputOf(maker, true)}, LOW, NO_SIGNAL, 0));
}

// The rules hold where relay takes non-standard transactions, as on regtest
// by default and on testnet: each is the mempool's own and is not tied to
// fRequireStandard. Each refusal gives the reason it gives on a standard
// node and scores no one. The kept-spend rule is asked over a spend with a
// second input, which the mempool takes only below the v6 height.
BOOST_AUTO_TEST_CASE(the_conflict_rule_holds_without_standardness)
{
    Fund(1, 1);
    ScopedRequireStandard notRequired(false);
    const CMutableTransaction claim = Spend(CLAIM, {0, Plain(0)}, LOW, SIGNAL, 0);
    {
        ScopedV6ActivationHeight notScheduled(Consensus::BIP9Deployment::NOT_SCHEDULED);
        Waits(claim);
    }
    CheckRefusedWith(Spend(REFUND, {Plain(0)}, HIGH, NO_SIGNAL, 0), KEPT,
        "a spend of the second input alone, without standardness,");
    BOOST_CHECK(Pending(claim) && SpendWaits(0));
}

BOOST_AUTO_TEST_CASE(rule_i_holds_without_standardness)
{
    Fund(2, 1);
    ScopedRequireStandard notRequired(false);
    CheckRefusedWith(Spend(REFUND, {0, 1}, LOW, NO_SIGNAL, REFUND_HEIGHT), Inputs(2, 2),
        "a refund of two contract outputs, without standardness,");
    CheckRefusedWith(Spend(CLAIM, {0, 1}, LOW, NO_SIGNAL, 0), Inputs(2, 2),
        "a claim of two contract outputs, without standardness,");
    BOOST_CHECK_EQUAL(mempool.size(), 0u);

    const CMutableTransaction parent = Spend(REFUND, {Plain(0)}, LOW, SIGNAL, 0);
    Waits(parent);
    CheckRefusedWith(SpendCoins(CLAIM, {Contract(0), OutputOf(parent)}, LOW, NO_SIGNAL, 0), Inputs(2, 1),
        "a claim that brings an output of a waiting transaction, without standardness,");
    BOOST_CHECK(Pending(parent) && !SpendWaits(0));
}

BOOST_AUTO_TEST_CASE(rules_ii_and_iii_hold_without_standardness)
{
    Fund(1);
    ScopedRequireStandard notRequired(false);
    const CMutableTransaction refund = Spend(REFUND, {0}, HIGH, SIGNAL, REFUND_HEIGHT);
    Waits(refund);
    CheckRefusedWith(Child(refund, LOW), BelowLocked(0), "a child of a waiting refund, without standardness,");

    const CMutableTransaction claim = Spend(CLAIM, {0}, LOW, SIGNAL, 0);
    CheckReplaces(claim, refund, "a claim that pays less than the refund, without standardness,");
    CheckRefusedWith(Spend(REFUND, {0}, 4 * HIGH, SIGNAL, REFUND_HEIGHT), OPTED_OUT,
        "a refund that pays more than a waiting claim that signals, without standardness,");
    BOOST_CHECK(Pending(claim));
    BOOST_CHECK_EQUAL(mempool.size(), 1u);
}

BOOST_AUTO_TEST_SUITE_END()
