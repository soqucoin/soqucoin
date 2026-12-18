// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SIGCACHE_H
#define BITCOIN_SCRIPT_SIGCACHE_H

#include "script/interpreter.h"

#include <vector>

// DoS prevention: limit cache size to 32MB (over 1000000 entries on 64-bit
// systems). Due to how we count cache size, actual memory usage is slightly
// more (~32.25 MB)
static const unsigned int DEFAULT_MAX_SIG_CACHE_SIZE = 32;
// Maximum sig cache size allowed
static const int64_t MAX_MAX_SIG_CACHE_SIZE = 16384;

class CPubKey;

class CachingTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    bool store;

public:
    CachingTransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amount, bool storeIn, PrecomputedTransactionData& txdataIn) : TransactionSignatureChecker(txToIn, nInIn, amount, txdataIn), store(storeIn) {}

    bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
};

/**
 * A checker that records whether the script it ran checked a lock time: a
 * call of CheckLockTime that passed with an operand above zero. An operand of
 * zero passes for every height lock and is no time lock, so it is left
 * unrecorded. The record is written after the check has passed and never
 * before. It reads the signature cache and stores what it verifies, as the
 * run before it did. One object serves one run of one input.
 * AcceptToMemoryPoolWorker reads it for a spend of a witness v6 output that
 * sets a lock time.
 */
class LockTimeRecordingSignatureChecker : public CachingTransactionSignatureChecker
{
private:
    mutable bool fLockTimeChecked;

public:
    LockTimeRecordingSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amount, PrecomputedTransactionData& txdataIn) : CachingTransactionSignatureChecker(txToIn, nInIn, amount, true, txdataIn), fLockTimeChecked(false) {}

    bool CheckLockTime(const CScriptNum& nLockTime) const
    {
        if (!CachingTransactionSignatureChecker::CheckLockTime(nLockTime))
            return false;
        if (nLockTime > 0)
            fLockTimeChecked = true;
        return true;
    }

    bool LockTimeChecked() const { return fLockTimeChecked; }
};

void InitSignatureCache();

#endif // BITCOIN_SCRIPT_SIGCACHE_H
