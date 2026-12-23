// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license.
//
// sigcache_tests.cpp — script verification through the signature cache.
//
// CachingTransactionSignatureChecker computes a cache entry from the signature
// before the signature's length is checked. A signature item of one byte is a
// hash type and no signature, so the signature in that entry is empty.

#include "amount.h"
#include "crypto/sha256.h"
#include "key.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/sigcache.h"
#include "test/test_bitcoin.h"
#include "uint256.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const CAmount AMOUNT = 50 * COIN;

const unsigned int BLOCK = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;

valtype Sha256(const valtype& data)
{
    valtype h(32);
    CSHA256().Write(data.data(), data.size()).Finalize(h.data());
    return h;
}

valtype Join(unsigned char first, const valtype& rest)
{
    valtype v(1, first);
    v.insert(v.end(), rest.begin(), rest.end());
    return v;
}

//! An output locked to one key and what a spend of it needs. The signature
//! item is the first item of the witness; `rest` holds the items after it.
struct Path {
    std::string name;
    CScript output;
    CScript scriptCode;
    std::vector<valtype> rest;
    unsigned int flags;
    SigVersion sigversion;
    ScriptError refusal; //!< the error of a spend whose signature check fails
};

struct SigCacheSetup : public BasicTestingSetup {
    CKey key;
    CTransaction tx;
    std::vector<Path> paths;

    SigCacheSetup() : tx(SpendingTx())
    {
        key.MakeNewKey(true);
        const CPubKey pubkey = key.GetPubKey();
        const valtype pub(pubkey.begin(), pubkey.end());
        const valtype prefixed = Join(0x00, pub);

        // The single-key path of witness versions 0 and 1.
        for (const opcodetype version : {OP_0, OP_1}) {
            Path p;
            p.name = version == OP_0 ? "witness version 0" : "witness version 1";
            p.output = CScript() << version << Sha256(pub);
            p.scriptCode = p.output;
            p.rest = {prefixed};
            p.flags = BLOCK;
            p.sigversion = SIGVERSION_WITNESS_V0;
            p.refusal = SCRIPT_ERR_SIG_NULLFAIL;
            paths.push_back(p);
        }

        // The key-hash check of witness version 6.
        {
            const CScript script = CScript() << Sha256(pub) << OP_CHECKDILITHIUMKEYHASH << OP_1;
            const valtype item(script.begin(), script.end());
            Path p;
            p.name = "witness version 6";
            p.output = CScript() << OP_6 << Sha256(item);
            p.scriptCode = script;
            p.rest = {pub, item, prefixed};
            p.flags = BLOCK | SCRIPT_VERIFY_P2WSH_DILITHIUM | SCRIPT_VERIFY_DILITHIUM_KEYHASH;
            p.sigversion = SIGVERSION_WITNESS_V0;
            p.refusal = SCRIPT_ERR_CHECKDILITHIUMKEYHASH;
            paths.push_back(p);
        }

        // The key-hash check of witness version 11: the hash covers the key's
        // type byte, and the committed item is a sub-version byte and the script.
        {
            const CScript script = CScript() << Sha256(prefixed) << OP_CHECKDILITHIUMKEYHASH << OP_1;
            const valtype item = Join(0xc0, valtype(script.begin(), script.end()));
            Path p;
            p.name = "witness version 11";
            p.output = CScript() << OP_11 << Sha256(item);
            p.scriptCode = script;
            p.rest = {prefixed, item, valtype(1, 0x00)};
            p.flags = BLOCK | SCRIPT_VERIFY_CTV | SCRIPT_VERIFY_APO | SCRIPT_VERIFY_CSFS;
            p.sigversion = SIGVERSION_WITNESS_V11;
            p.refusal = SCRIPT_ERR_CHECKDILITHIUMKEYHASH;
            paths.push_back(p);
        }
    }

    static CMutableTransaction SpendingTx()
    {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0x11"), 0)));
        mtx.vout.push_back(CTxOut(AMOUNT - COIN, CScript() << OP_1 << valtype(32, 0x22)));
        return mtx;
    }

    valtype Sign(const Path& p) const
    {
        const uint256 hash = SignatureHash(p.scriptCode, tx, 0, SIGHASH_ALL, AMOUNT, p.sigversion, nullptr, 0x00);
        valtype sig;
        BOOST_REQUIRE(key.Sign(hash, sig));
        sig.push_back(SIGHASH_ALL);
        return sig;
    }

    //! The error of a spend with the given signature item, checked through the
    //! cache. `store` is what a mempool check passes and a block check does not.
    ScriptError Verdict(const Path& p, const valtype& sigItem, bool store) const
    {
        CScriptWitness witness;
        witness.stack = p.rest;
        witness.stack.insert(witness.stack.begin(), sigItem);
        PrecomputedTransactionData txdata(tx);
        const CachingTransactionSignatureChecker checker(&tx, 0, AMOUNT, store, txdata);
        ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
        const bool ok = VerifyScript(CScript(), p.output, &witness, p.flags, checker, &serror);
        BOOST_CHECK_EQUAL(ok, serror == SCRIPT_ERR_OK);
        return serror;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(sigcache_tests, SigCacheSetup)

// The check fails with the error the path gives for any signature that does
// not verify, on every path that reaches the cache with a one-byte item.
BOOST_AUTO_TEST_CASE(a_signature_item_of_one_byte_is_refused_through_the_cache)
{
    for (const Path& p : paths) {
        for (const bool store : {true, false}) {
            BOOST_TEST_MESSAGE(p.name << ", store " << store);
            // Twice, so that the second check would meet an entry the first one left.
            for (int i = 0; i < 2; ++i)
                BOOST_CHECK_MESSAGE(Verdict(p, valtype(1, SIGHASH_ALL), store) == p.refusal,
                    p.name << ": a one-byte signature item, store " << store);
        }
    }
}

// A valid signature passes before and after its entry is stored, and its entry
// answers for no other signature: not for one with a byte changed, and not for
// the empty one.
BOOST_AUTO_TEST_CASE(a_stored_entry_answers_for_its_own_signature_alone)
{
    for (const Path& p : paths) {
        const valtype sig = Sign(p);
        BOOST_REQUIRE_EQUAL(sig.size(), 2421u);
        for (const bool store : {true, true, false})
            BOOST_CHECK_MESSAGE(Verdict(p, sig, store) == SCRIPT_ERR_OK, p.name << ": a valid signature, store " << store);

        BOOST_CHECK(Verdict(p, sig, true) == SCRIPT_ERR_OK);
        for (const size_t at : {size_t(0), sig.size() - 2}) {
            valtype changed = sig;
            changed[at] ^= 0x01;
            BOOST_CHECK_MESSAGE(Verdict(p, changed, true) == p.refusal, p.name << ": the byte at " << at << " changed");
        }
        BOOST_CHECK_MESSAGE(Verdict(p, valtype(1, SIGHASH_ALL), true) == p.refusal, p.name << ": the empty signature");
    }
}

BOOST_AUTO_TEST_SUITE_END()
