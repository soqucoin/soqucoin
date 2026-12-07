// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include "primitives/transaction.h"
#include "script_error.h"

#include <stdint.h>
#include <string>
#include <vector>

class CPubKey;
class CScript;
class CTransaction;
class uint256;

/** Signature hash types/flags */
enum {
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,

    // BIP 118: ANYPREVOUT sighash types for eltoo Lightning channels.
    // These are NEW sighash types — they do NOT modify the existing
    // Dilithium verification pipeline. The signature is computed over
    // a modified sighash that excludes the prevout, enabling rebindable
    // signatures for channel update mechanisms.
    //
    // No witness version accepts a signature with one of these, in any state
    // of the apo deployment: see IsAPOSigHashType in interpreter.cpp. The one
    // exception is SCRIPT_VERIFY_V6_ANYPREVOUT_HISTORY below.
    SIGHASH_ANYPREVOUT = 0x41,           // Signs outputs + scriptPubKey, NOT prevout
    SIGHASH_ANYPREVOUTANYSCRIPT = 0x42,  // Signs outputs only, NOT prevout or script
};

/** Script verification flags */
enum {
    SCRIPT_VERIFY_NONE = 0,

    // Evaluate P2SH subscripts (softfork safe, BIP16).
    SCRIPT_VERIFY_P2SH = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (softfork safe, but not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (softfork safe, BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (softfork safe, BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (softfork safe, BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (softfork safe, BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    // (softfork safe)
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (softfork safe, BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH or WITNESS.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Support segregated witness
    //
    SCRIPT_VERIFY_WITNESS = (1U << 11),

    // Making v1-v16 witness program non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = (1U << 12),

    // Segwit script only: Require the argument of OP_IF/NOTIF to be exactly 0x01 or empty vector
    //
    SCRIPT_VERIFY_MINIMALIF = (1U << 13),

    // SECURITY NOTE (SOQ-I001): This flag was originally at (1U << 14), which
    // collides with SCRIPT_VERIFY_NULLFAIL. Moved to bit 16 to resolve.
    // Enable LatticeFold verification (OP_CHECKFOLDPROOF)
    SCRIPT_VERIFY_LATTICEFOLD = (1U << 16),

    // SOQ-P001: Enable PAT aggregation verification (OP_CHECKPATAGG)
    SCRIPT_VERIFY_PAT = (1U << 17),

    // SOQ-P003: Enable Lattice-BP++ range proof verification (OP_SOQUOBSCURA_RANGEPROOF)
    // Lattice-based Ring-LWE commitments with Fiat-Shamir binding for
    // quantum-safe confidential transaction amounts.
    SCRIPT_VERIFY_SOQUOBSCURA = (1U << 18),

    // SOQ-P004: Enable USDSOQ authority opcode verification
    // (OP_USDSOQ_MINT, OP_USDSOQ_BURN, OP_USDSOQ_FREEZE, OP_USDSOQ_ROTATE)
    // Gated behind DEPLOYMENT_USDSOQ BIP9 activation (bit 6).
    SCRIPT_VERIFY_USDSOQ = (1U << 19),

    // BIP 119: Enable OP_CHECKTEMPLATEVERIFY
    // Constrains spending outputs via template hash commitment.
    SCRIPT_VERIFY_CTV = (1U << 20),

    // Set while the apo deployment is active. It is one of the three flags
    // that each switch witness version 11 on (IsWitnessV11Active), and nothing
    // else reads it: no witness version accepts SIGHASH_ANYPREVOUT or
    // SIGHASH_ANYPREVOUTANYSCRIPT under it.
    SCRIPT_VERIFY_APO = (1U << 21),

    // BIP 348: Enable OP_CHECKSIGFROMSTACK and OP_CHECKSIGFROMSTACKVERIFY
    // Verifies a Dilithium (ML-DSA-44) signature over an arbitrary stack message.
    // Message is SHA256'd before verification for canonical 32-byte format.
    // Strict ML-DSA-44 only — no versioning byte. New schemes use witness versions.
    SCRIPT_VERIFY_CSFS = (1U << 22),

    // Satoshi Script Restoration (genesis-active on Soqucoin):
    // Re-enables arithmetic (MUL/DIV/MOD) and bitwise (AND/OR/XOR) ops
    // and string ops (SUBSTR/LEFT/RIGHT) disabled by Satoshi in 2010.
    // Safe on Soqucoin: CScriptNum bounds + 520-byte element limit eliminate
    // all original DoS vectors. No audit required — trivial math/string ops.
    SCRIPT_VERIFY_SCRIPT_RESTORE = (1U << 23),

    // SOQ-AUD2-009: P2WSH-Dilithium (witness v6) — script execution
    // When set, witness v6 programs (OP_6 <32-byte hash>) execute the witnessScript
    // via EvalScript, under the opcode set of IsWitnessV6ScriptOpcode (interpreter.cpp).
    // Height-gated: active from height 0 on testnet, stagenet and regtest; from block 131,000 on mainnet.
    SCRIPT_VERIFY_P2WSH_DILITHIUM = (1U << 24),

    // SOQ-COV-013: OP_CHECKDILITHIUMKEYHASH — key-committed Dilithium sig verify.
    // When set, OP_NOP7 (0xb6) enforces SHA256(pubkey)==keyhash + Dilithium sig verify.
    // Enables 2-of-2 multisig with Dilithium pubkeys, which exceed MAX_SCRIPT_ELEMENT_SIZE.
    SCRIPT_VERIFY_DILITHIUM_KEYHASH = (1U << 25),

    // DL-V6-CONTROLFLOW-RESTORE: execute the bounded standard-opcode set that
    // trust-minimised Lightning needs but V6's PQ-only EvalScript treats as no-ops:
    // OP_IF/NOTIF/ELSE/ENDIF, OP_DROP, OP_SIZE, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY,
    // OP_SHA256, OP_EQUAL/OP_EQUALVERIFY. PQ signatures stay on OP_CHECKDILITHIUMKEYHASH (the
    // 520-byte push limit still forbids inline 1312-byte pubkeys → no inline CHECKSIG).
    // When clear, those opcodes remain no-ops (unchanged behaviour).
    SCRIPT_VERIFY_V6_CONTROLFLOW = (1U << 26),

    // DL-BTCSOQ-CONSENSUS-NATIVE: Enable BTCSOQ consensus enforcement
    // (witness v9 authority marker + v8 asset outputs). Gated behind
    // DEPLOYMENT_BTCSOQ (bit 14). Consumed by ConnectBlock's BTCSOQ money-path
    // (Step 2C); interpreter witness-v8 dispatch lands in Step 2D.
    SCRIPT_VERIFY_BTCSOQ = (1U << 27),

    // The key-hash check of witness version 6 refuses a signature with an
    // anyprevout hash type. Under this flag it accepts one. ConnectBlock sets
    // the flag for a block whose hash is on the network's list
    // (Consensus::Params::witnessV6AnyprevoutHistoryBlocks), so that the blocks
    // of a test network that hold such a spend from before the refusal still
    // validate. Nothing else sets it: the mempool's flags, the standard set
    // and the mandatory set never carry it.
    SCRIPT_VERIFY_V6_ANYPREVOUT_HISTORY = (1U << 28),

    // Signature(s) must be empty vector if an CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL = (1U << 14),

    // Public keys in segregated witness scripts must be compressed
    //
    SCRIPT_VERIFY_WITNESS_PUBKEYTYPE = (1U << 15),
};

bool CheckSignatureEncoding(const std::vector<unsigned char>& vchSig, unsigned int flags, ScriptError* serror);

//! The parts of the template hash of OP_CHECKTEMPLATEVERIFY that are the same
//! for every input of a transaction: the SHA-256 of its scriptSigs, of its
//! sequences and of its outputs, each script written after its length as four
//! bytes. The scriptSigs are part of the template when one of them is not
//! empty.
struct TemplateHashParts {
    //! Whether the scriptSig of an input is not empty.
    bool fHasScriptSigs;
    //! Read when fHasScriptSigs is set; 32 zero bytes when it is not.
    unsigned char scriptSigs[32];
    unsigned char sequences[32];
    unsigned char outputs[32];

    explicit TemplateHashParts(const CTransaction& tx);
};

struct PrecomputedTransactionData {
    uint256 hashPrevouts, hashSequence, hashOutputs;
    //! Built with the data. A checker that holds the data takes the parts
    //! of the template hash from here, and its template check hashes none
    //! of the transaction's scriptSigs, sequences or outputs.
    TemplateHashParts templateParts;

    PrecomputedTransactionData(const CTransaction& tx);
};

enum SigVersion {
    SIGVERSION_BASE = 0,
    SIGVERSION_WITNESS_V0 = 1,
    //! A script of witness version 11. VerifyScript's version 11 branch is the
    //! one caller that passes it.
    SIGVERSION_WITNESS_V11 = 2,
};

//! Witness version 11 runs when any of its three deployments is active, and is
//! dormant with the three flags clear. Read by VerifyScript, by
//! CountWitnessSigOps and, for bit 11 of the relay mask, by the mempool.
inline bool IsWitnessV11Active(unsigned int flags)
{
    return (flags & (SCRIPT_VERIFY_CTV | SCRIPT_VERIFY_APO | SCRIPT_VERIFY_CSFS)) != 0;
}

//! nKeyType is read under SIGVERSION_WITNESS_V11 alone: the type byte of the
//! key item the signature is checked against, which is part of the message.
uint256 SignatureHash(const CScript& scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = NULL, unsigned char nKeyType = 0);

class BaseSignatureChecker
{
public:
    virtual bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
        return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
        return false;
    }

    virtual ~BaseSignatureChecker() {}

    // BIP 119: Check that the spending transaction matches a template hash.
    // Returns true if the hash of the transaction template at nIn matches
    // the provided hash. Default: returns false (no tx context available).
    virtual bool CheckTemplateVerify(const std::vector<unsigned char>& hash) const
    {
        return false;
    }
};

class TransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const CTransaction* txTo;
    unsigned int nIn;
    const CAmount amount;
    //! The precomputed data of txTo, or NULL. SignatureHash and
    //! ComputeTemplateHash read it in place of hashing the inputs and the
    //! outputs of txTo, so a caller passes the data of that transaction and
    //! of no other.
    const PrecomputedTransactionData* txdata;
    //! The template hash of txTo at nIn, kept from the first call of
    //! CheckTemplateVerify. A checker serves one transaction and one input
    //! for its whole life, so the value is the same at every call, and a
    //! script that executes OP_CHECKTEMPLATEVERIFY many times hashes the
    //! transaction once. The two members are written without a lock: no
    //! caller shares a checker between threads, and one that did would
    //! have to guard them.
    mutable bool fTemplateHashKnown;
    mutable unsigned char templateHash[32];

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
    //! Writes the template hash of txTo at nIn to the 32 bytes at hashOut:
    //! the fields BIP 119 names, with each script length written as four
    //! bytes, so the value is this chain's own and not the one a BIP 119
    //! library computes. CheckTemplateVerify calls it once for a checker.
    //! The three parts that are the same for every input are read from
    //! txdata when the checker holds it and computed from txTo when it does
    //! not.
    virtual void ComputeTemplateHash(unsigned char* hashOut) const;

public:
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(NULL), fTemplateHashKnown(false) {}
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(&txdataIn), fTemplateHashKnown(false) {}
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const;
    bool CheckLockTime(const CScriptNum& nLockTime) const;
    bool CheckSequence(const CScriptNum& nSequence) const;
    bool CheckTemplateVerify(const std::vector<unsigned char>& hash) const override;
};

class MutableTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    const CTransaction txTo;

public:
    MutableTransactionSignatureChecker(const CMutableTransaction* txToIn, unsigned int nInIn, const CAmount& amount) : TransactionSignatureChecker(&txTo, nInIn, amount), txTo(*txToIn) {}
};

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = NULL);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* serror = NULL);

size_t CountWitnessSigOps(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
