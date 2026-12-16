// Copyright (c) 2012-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "key.h"
#include "pubkey.h"
#include "test/test_bitcoin.h"
#include <boost/test/unit_test.hpp>

namespace
{
// The packed ML-DSA-44 secret key is rho (32 bytes), K (32), tr (64), s1 (384),
// s2 (384) and then t0, in a total of CKey::SIZE - CPubKey::SIZE bytes.
const size_t SECRET_SIZE = CKey::SIZE - CPubKey::SIZE;
const size_t SECRET_T0_OFFSET = 896;

CPrivKey SecretHalf(const CKey& key)
{
    const CPrivKey full = key.GetPrivKey();
    return CPrivKey(full.begin(), full.begin() + SECRET_SIZE);
}

// The 3,872-byte value of a wallet key record: a secret key and a public key.
CPrivKey Joined(const CKey& secret, const CPubKey& pub)
{
    CPrivKey value = SecretHalf(secret);
    value.insert(value.end(), pub.begin(), pub.end());
    return value;
}

struct TwoKeys {
    CKey a, b;
    CPubKey pubA, pubB;
    TwoKeys()
    {
        a.MakeNewKey(true);
        b.MakeNewKey(true);
        pubA = a.GetPubKey();
        pubB = b.GetPubKey();
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(key_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(key_dilithium_sanity)
{
    CKey key;
    key.MakeNewKey(true);
    BOOST_CHECK(key.IsValid());
    
    CPubKey pubkey = key.GetPubKey();
    BOOST_CHECK(pubkey.IsValid());
    BOOST_CHECK(pubkey.size() == 1312 || pubkey.size() == 1313); // ML-DSA-44 size

    uint256 hash = uint256S("0x000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f");
    std::vector<unsigned char> vchSig;
    BOOST_CHECK(key.Sign(hash, vchSig));
    BOOST_CHECK(pubkey.Verify(hash, vchSig));
}

// CKey::Load reads the unencrypted key record of a wallet. The record names a
// public key and holds a private key in one of two forms.
BOOST_AUTO_TEST_CASE(key_load_matched_pair)
{
    TwoKeys keys;
    const uint256 hash = uint256S("0x1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100");
    for (bool fSkipCheck : {false, true}) {
        CPrivKey full = keys.a.GetPrivKey();
        CKey fromFull;
        BOOST_CHECK(fromFull.Load(full, keys.pubA, fSkipCheck));
        BOOST_CHECK(fromFull.IsValid());
        BOOST_CHECK(fromFull == keys.a);

        CPrivKey secret = SecretHalf(keys.a);
        CKey fromSecret;
        BOOST_CHECK(fromSecret.Load(secret, keys.pubA, fSkipCheck));
        BOOST_CHECK(fromSecret.IsValid());
        BOOST_CHECK(fromSecret == keys.a);

        std::vector<unsigned char> vchSig;
        BOOST_CHECK(fromSecret.Sign(hash, vchSig));
        BOOST_CHECK(keys.pubA.Verify(hash, vchSig));
    }
}

// The 3,872-byte form carries its own public key. A record that names another
// one is refused whether or not the caller verified the record's hash.
BOOST_AUTO_TEST_CASE(key_load_refuses_a_record_that_names_another_public_key)
{
    TwoKeys keys;
    for (bool fSkipCheck : {false, true}) {
        CPrivKey full = keys.a.GetPrivKey();
        CKey key;
        BOOST_CHECK(!key.Load(full, keys.pubB, fSkipCheck));
        BOOST_CHECK(!key.IsValid());

        // A public key that differs from the carried one in its last byte.
        std::vector<unsigned char> vchNear(keys.pubA.begin(), keys.pubA.end());
        vchNear.back() ^= 0x01;
        CPubKey pubNear(vchNear);
        BOOST_CHECK(pubNear.IsValid());
        CKey nearKey;
        BOOST_CHECK(!nearKey.Load(full, pubNear, fSkipCheck));
        BOOST_CHECK(!nearKey.IsValid());
    }
}

// With fSkipCheck false the secret key must produce the public key.
BOOST_AUTO_TEST_CASE(key_load_refuses_a_mismatched_pair)
{
    TwoKeys keys;

    // The secret key of one key beside the public key of another, in both forms.
    CPrivKey mixed = Joined(keys.a, keys.pubB);
    CKey fromMixed;
    BOOST_CHECK(!fromMixed.Load(mixed, keys.pubB, false));
    BOOST_CHECK(!fromMixed.IsValid());

    CPrivKey secret = SecretHalf(keys.a);
    CKey fromSecret;
    BOOST_CHECK(!fromSecret.Load(secret, keys.pubB, false));
    BOOST_CHECK(!fromSecret.IsValid());

    // One bit of t0 changed. A signature made with such a key can still verify.
    CPrivKey damaged = keys.a.GetPrivKey();
    damaged[SECRET_T0_OFFSET + 5] ^= 0x01;
    CKey fromDamaged;
    BOOST_CHECK(!fromDamaged.Load(damaged, keys.pubA, false));
    BOOST_CHECK(!fromDamaged.IsValid());

    // A key that held a valid pair is invalid after a refused load.
    CKey reused = keys.b;
    BOOST_CHECK(reused.IsValid());
    BOOST_CHECK(!reused.Load(mixed, keys.pubB, false));
    BOOST_CHECK(!reused.IsValid());
}

// fSkipCheck true says the caller verified the hash stored with the record.
// The recomputation is then skipped, as it is for a record of that kind
// upstream, so the same three values load.
BOOST_AUTO_TEST_CASE(key_load_skips_the_recomputation_when_told)
{
    TwoKeys keys;

    CPrivKey mixed = Joined(keys.a, keys.pubB);
    CKey fromMixed;
    BOOST_CHECK(fromMixed.Load(mixed, keys.pubB, true));

    CPrivKey secret = SecretHalf(keys.a);
    CKey fromSecret;
    BOOST_CHECK(fromSecret.Load(secret, keys.pubB, true));

    CPrivKey damaged = keys.a.GetPrivKey();
    damaged[SECRET_T0_OFFSET + 5] ^= 0x01;
    CKey fromDamaged;
    BOOST_CHECK(fromDamaged.Load(damaged, keys.pubA, true));
}

BOOST_AUTO_TEST_CASE(key_load_refuses_other_lengths)
{
    TwoKeys keys;
    const CPrivKey full = keys.a.GetPrivKey();

    // A record whose public key is not one: both forms, hash verified or not.
    const CPubKey none;
    BOOST_CHECK(!none.IsValid());
    for (bool fSkipCheck : {false, true}) {
        CPubKey pub = none;
        CPrivKey value = full;
        CKey fromFull = keys.b;
        BOOST_CHECK(!fromFull.Load(value, pub, fSkipCheck));
        BOOST_CHECK(!fromFull.IsValid());
        CPrivKey secret = SecretHalf(keys.a);
        CKey fromSecret = keys.b;
        BOOST_CHECK(!fromSecret.Load(secret, pub, fSkipCheck));
        BOOST_CHECK(!fromSecret.IsValid());
    }

    for (size_t size : {size_t(0), size_t(32), SECRET_SIZE - 1, SECRET_SIZE + 1, size_t(CKey::SIZE - 1), size_t(CKey::SIZE + 1)}) {
        for (bool fSkipCheck : {false, true}) {
            CPrivKey value(full.begin(), full.begin() + std::min(size, full.size()));
            value.resize(size);
            CKey key = keys.b;
            BOOST_CHECK(!key.Load(value, keys.pubA, fSkipCheck));
            BOOST_CHECK(!key.IsValid());
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
