// Copyright (c) 2026 The Soqucoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "hash.h"
#include "key.h"
#include "pubkey.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"

#include "test/test_bitcoin.h"
#include "wallet/test/wallet_test_fixture.h"

#include <boost/filesystem.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
// Writes the unencrypted key record as a wallet file holds it:
// "key" [public key] => [private key][hash of both], the hash optional.
class RecordWriter : public CWalletDB
{
public:
    explicit RecordWriter(const std::string& strFile) : CWalletDB(strFile, "cr+") {}

    bool WriteRecord(const CPubKey& pub, const CPrivKey& priv, bool fWithHash)
    {
        if (!Write(std::make_pair(std::string("keymeta"), pub), CKeyMetadata(1)))
            return false;
        if (!fWithHash)
            return Write(std::make_pair(std::string("key"), pub), priv);
        std::vector<unsigned char> both(pub.begin(), pub.end());
        both.insert(both.end(), priv.begin(), priv.end());
        return Write(std::make_pair(std::string("key"), pub), std::make_pair(priv, Hash(both.begin(), both.end())));
    }
};

// Writes one record to a new wallet file and loads the file.
DBErrors LoadWith(const std::string& strFile, const CPubKey& pub, const CPrivKey& priv, bool fWithHash, bool& fHasKey)
{
    {
        RecordWriter writer(strFile);
        BOOST_REQUIRE(writer.WriteRecord(pub, priv, fWithHash));
    }
    CWallet wallet(strFile);
    const DBErrors result = CWalletDB(strFile, "cr+").LoadWallet(&wallet);
    fHasKey = wallet.HaveKey(pub.GetID());
    return result;
}

CPrivKey Joined(const CKey& secret, const CPubKey& pub)
{
    const CPrivKey full = secret.GetPrivKey();
    CPrivKey value(full.begin(), full.begin() + (CKey::SIZE - CPubKey::SIZE));
    value.insert(value.end(), pub.begin(), pub.end());
    return value;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(key_record_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(a_matched_key_record_loads)
{
    CKey key;
    key.MakeNewKey(true);
    bool fHasKey = false;
    BOOST_CHECK_EQUAL(LoadWith("key_record_hash.dat", key.GetPubKey(), key.GetPrivKey(), true, fHasKey), DB_LOAD_OK);
    BOOST_CHECK(fHasKey);
    BOOST_CHECK_EQUAL(LoadWith("key_record_no_hash.dat", key.GetPubKey(), key.GetPrivKey(), false, fHasKey), DB_LOAD_OK);
    BOOST_CHECK(fHasKey);
}

// The record names one public key and its value carries another. The hash
// stored with the record covers both, so it verifies.
BOOST_AUTO_TEST_CASE(a_key_record_that_names_another_public_key_is_corrupt)
{
    CKey a, b;
    a.MakeNewKey(true);
    b.MakeNewKey(true);
    bool fHasKey = true;
    BOOST_CHECK_EQUAL(LoadWith("key_record_other_hash.dat", b.GetPubKey(), a.GetPrivKey(), true, fHasKey), DB_CORRUPT);
    BOOST_CHECK(!fHasKey);
    fHasKey = true;
    BOOST_CHECK_EQUAL(LoadWith("key_record_other_no_hash.dat", b.GetPubKey(), a.GetPrivKey(), false, fHasKey), DB_CORRUPT);
    BOOST_CHECK(!fHasKey);
}

// A record with no stored hash whose secret key does not produce its public key.
BOOST_AUTO_TEST_CASE(a_mismatched_key_record_with_no_hash_is_corrupt)
{
    CKey a, b;
    a.MakeNewKey(true);
    b.MakeNewKey(true);
    bool fHasKey = true;
    BOOST_CHECK_EQUAL(LoadWith("key_record_mixed_no_hash.dat", b.GetPubKey(), Joined(a, b.GetPubKey()), false, fHasKey), DB_CORRUPT);
    BOOST_CHECK(!fHasKey);
}

BOOST_AUTO_TEST_SUITE_END()

// -salvagewallet on a wallet file that holds a refused record, in a database
// environment on disk as a node has it.
struct WalletOnDiskSetup : public TestingSetup {
    WalletOnDiskSetup() { BOOST_REQUIRE(bitdb.Open(GetDataDir())); }
    ~WalletOnDiskSetup()
    {
        bitdb.Flush(true);
        bitdb.Reset();
    }
};

BOOST_FIXTURE_TEST_SUITE(key_record_salvage_tests, WalletOnDiskSetup)

BOOST_AUTO_TEST_CASE(salvage_drops_a_refused_key_record_and_keeps_the_rest)
{
    const std::string strFile = "key_record_salvage.dat";
    CKey good, a, b;
    good.MakeNewKey(true);
    a.MakeNewKey(true);
    b.MakeNewKey(true);
    {
        RecordWriter writer(strFile);
        BOOST_REQUIRE(writer.WriteRecord(good.GetPubKey(), good.GetPrivKey(), true));
        BOOST_REQUIRE(writer.WriteRecord(b.GetPubKey(), a.GetPrivKey(), true));
    }
    {
        CWallet wallet(strFile);
        BOOST_CHECK_EQUAL(CWalletDB(strFile).LoadWallet(&wallet), DB_CORRUPT);
    }
    bitdb.CloseDb(strFile);

    BOOST_REQUIRE(CWalletDB::Recover(bitdb, strFile, true));

    {
        CWallet wallet(strFile);
        BOOST_CHECK_EQUAL(CWalletDB(strFile).LoadWallet(&wallet), DB_LOAD_OK);
        BOOST_CHECK(wallet.HaveKey(good.GetPubKey().GetID()));
        BOOST_CHECK(!wallet.HaveKey(b.GetPubKey().GetID()));
        BOOST_CHECK(!wallet.HaveKey(a.GetPubKey().GetID()));
    }

    // The file as it was is kept under wallet.<time>.bak.
    int nKept = 0;
    for (boost::filesystem::directory_iterator it(GetDataDir()); it != boost::filesystem::directory_iterator(); ++it) {
        const std::string name = it->path().filename().string();
        if (name.compare(0, 7, "wallet.") == 0 && name.size() > 4 && name.compare(name.size() - 4, 4, ".bak") == 0)
            nKept++;
    }
    BOOST_CHECK_EQUAL(nKept, 1);
}

BOOST_AUTO_TEST_SUITE_END()
