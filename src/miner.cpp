// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2021-2022 The Soqucoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "miner.h"
#include "auxpow.h"

#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "hash.h"
#include "net.h"
#include "policy/policy.h"
#include "pow.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "soqucoin.h"
#include "timedata.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validation.h"
#include "validationinterface.h"

#include <algorithm>
#include <boost/thread.hpp>
#include <boost/tuple/tuple.hpp>
#include <queue>
#include <utility>

//////////////////////////////////////////////////////////////////////////////
//
// BitcoinMiner
//

//
// Unconfirmed transactions in the memory pool often depend on other
// transactions in the memory pool. When we select transactions from the
// pool, we select by highest priority or fee rate, so we might consider
// transactions that depend on transactions that aren't yet in the block.

uint64_t nLastBlockTx = 0;
uint64_t nLastBlockSize = 0;
uint64_t nLastBlockWeight = 0;

class ScoreCompare
{
public:
    ScoreCompare() {}

    bool operator()(const CTxMemPool::txiter a, const CTxMemPool::txiter b)
    {
        return CompareTxMemPoolEntryByScore()(*b, *a); // Convert to less than
    }
};

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime = std::max(pindexPrev->GetMedianTimePast() + 1, GetAdjustedTime());

    if (nOldTime < nNewTime)
        pblock->nTime = nNewTime;

    // Updating time can change work required on testnet:
    if (consensusParams.fPowAllowMinDifficultyBlocks)
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);

    return nNewTime - nOldTime;
}

//! -blockmintxfee, the floor of the standard lane.
static CFeeRate BlockMinFeeRateFromArgs()
{
    if (IsArgSet("-blockmintxfee")) {
        CAmount n = 0;
        ParseMoney(GetArg("-blockmintxfee", ""), n);
        return CFeeRate(n);
    }
    return CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
}

//! -blockbulktxfee, the rate outside the standard lane. It is read apart from
//! -blockmintxfee, so a node that lowers its floor keeps the default bulk rate.
static CFeeRate BlockBulkFeeRateFromArgs()
{
    if (IsArgSet("-blockbulktxfee")) {
        CAmount n = 0;
        if (ParseMoney(GetArg("-blockbulktxfee", ""), n))
            return CFeeRate(n);
    }
    return CFeeRate(DEFAULT_BLOCK_BULK_TX_FEE);
}

static uint64_t BlockLaneWeightFromArgs()
{
    return (uint64_t)std::max<int64_t>(0, GetArg("-blocklaneweight", DEFAULT_BLOCK_LANE_WEIGHT));
}

BlockAssembler::BlockAssembler(const CChainParams& _chainparams)
    : chainparams(_chainparams)
{
    // Block resource limits
    // If neither -blockmaxsize or -blockmaxweight is given, limit to DEFAULT_BLOCK_MAX_*
    // If only one is given, only restrict the specified resource.
    // If both are given, restrict both.
    nBlockMaxWeight = DEFAULT_BLOCK_MAX_WEIGHT;
    nBlockMaxSize = DEFAULT_BLOCK_MAX_SIZE;
    bool fWeightSet = false;
    if (IsArgSet("-blockmaxweight")) {
        nBlockMaxWeight = GetArg("-blockmaxweight", DEFAULT_BLOCK_MAX_WEIGHT);
        nBlockMaxSize = MAX_BLOCK_SERIALIZED_SIZE;
        fWeightSet = true;
    }
    if (IsArgSet("-blockmaxsize")) {
        nBlockMaxSize = GetArg("-blockmaxsize", DEFAULT_BLOCK_MAX_SIZE);
        if (!fWeightSet) {
            nBlockMaxWeight = nBlockMaxSize * WITNESS_SCALE_FACTOR;
        }
    }
    blockMinFeeRate = BlockMinFeeRateFromArgs();
    blockBulkFeeRate = BlockBulkFeeRateFromArgs();
    nBlockLaneWeight = BlockLaneWeightFromArgs();

    // Limit weight to between 4K and MAX_BLOCK_WEIGHT-4K for sanity:
    nBlockMaxWeight = std::max((unsigned int)4000, std::min((unsigned int)(MAX_BLOCK_WEIGHT - 4000), nBlockMaxWeight));
    // Limit size to between 1K and MAX_BLOCK_SERIALIZED_SIZE-1K for sanity:
    nBlockMaxSize = std::max((unsigned int)1000, std::min((unsigned int)(MAX_BLOCK_SERIALIZED_SIZE - 1000), nBlockMaxSize));
    // Whether we need to account for byte usage (in addition to weight usage)
    fNeedSizeAccounting = (nBlockMaxSize < MAX_BLOCK_SERIALIZED_SIZE - 1000);
}

void BlockAssembler::resetBlock()
{
    inBlock.clear();

    // Reserve space for coinbase tx
    nBlockSize = 1000;
    nBlockWeight = 4000;
    nLaneWeight = 0;
    vLaneSteps.clear();
    nBlockSigOpsCost = 400;
    fIncludeWitness = false;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
    nFeeCeiling = 0;

    lastFewTxs = 0;
    blockFinished = false;
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(const CScript& scriptPubKeyIn, bool fMineWitnessTx)
{
    int64_t nTimeStart = GetTimeMicros();

    resetBlock();

    pblocktemplate.reset(new CBlockTemplate());

    if (!pblocktemplate.get())
        return nullptr;
    pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1);       // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    LOCK2(cs_main, mempool.cs);
    CBlockIndex* pindexPrev = chainActive.Tip();
    nHeight = pindexPrev->nHeight + 1;

    const Consensus::Params& consensus = chainparams.GetConsensus(nHeight);
    const int32_t nChainId = consensus.nAuxpowChainId;
    // p96 / Option D + lw7: soft-forks activate by HEIGHT, not BIP9 version-bit
    // signaling (Soqucoin is merge-mined; see DL-P96-BLOCK-VERSION-ACTIVATION.md),
    // so ComputeBlockVersion is intentionally NOT used. We emit the Dogecoin block
    // version layout — base version in the low bits, our AuxPoW chain id in the high
    // bits (SetBaseVersion) — so every block (solo and the AuxPoW child template
    // getauxblock builds on) carries chain id 0x5351. This is what lets fStrictChainId
    // reject cross-chain / self-merge-mining reuse (bead lw7).
    const int32_t nVersion = VERSIONBITS_LAST_OLD_BLOCK_VERSION;
    pblock->SetBaseVersion(nVersion, nChainId);
    // The release marks, bit 15 (2.6.0) and bit 9 (2.7.0), set on every
    // network so the blocks built by nodes of each release and later can be
    // counted on the chain. No check reads them (CPureBlockHeader); the
    // regtest override below replaces the whole version, marks included.
    pblock->nVersion |= CPureBlockHeader::VERSION_RELEASE_MARK | CPureBlockHeader::VERSION_RELEASE_MARK_270;
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand())
        pblock->nVersion = GetArg("-blockversion", pblock->nVersion);

    pblock->nTime = GetAdjustedTime();
    const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();

    nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST) ? nMedianTimePast : pblock->GetBlockTime();

    // Decide whether to include witness transactions
    // This is only needed in case the witness softfork activation is reverted
    // (which would require a very deep reorganization) or when
    // -promiscuousmempoolflags is used.
    // TODO: replace this with a call to main to assess validity of a mempool
    // transaction (which in most cases can be a no-op).
    fIncludeWitness = (IsWitnessEnabled(pindexPrev, consensus) || GetBoolArg("-prematurewitness", false)) && fMineWitnessTx;
    if (!fDryRun)
        LogPrintf("CreateNewBlock: fIncludeWitness=%d (IsWitnessEnabled=%d, -prematurewitness=%d, fMineWitnessTx=%d)\n",
            fIncludeWitness, IsWitnessEnabled(pindexPrev, consensus), GetBoolArg("-prematurewitness", false), fMineWitnessTx);

    // The coinbase pays the fees, the subsidy and, at the migration height,
    // the committed outputs, and CheckTransaction holds the outputs of one
    // transaction to MAX_MONEY in total. MAX_MONEY is not a cap on the supply,
    // so the fees in a mempool can pass what is left under it: the selection
    // stops short of that, or the template would fail its own validity check.
    const CAmount nSubsidy = GetSoqucoinBlockSubsidy(nHeight, consensus, pindexPrev->GetBlockHash());
    const bool fMigrationBlock = consensus.nMigrationHeight != 0 && nHeight == consensus.nMigrationHeight &&
                                 !consensus.hashMigrationOutputs.IsNull();
    const CAmount nMigrationTotal = fMigrationBlock ? consensus.nMigrationTotal : 0;
    nFeeCeiling = MoneyRange(nSubsidy) && MoneyRange(nMigrationTotal) && MoneyRange(nSubsidy + nMigrationTotal) ?
                      MAX_MONEY - nSubsidy - nMigrationTotal :
                      -1;

    addPriorityTxs();
    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    addPackageTxs(nPackagesSelected, nDescendantsUpdated);

    // The dry run of LaneFeeRate ends with the selection: no coinbase, no
    // validity check, and no change to the counters getmininginfo reads.
    if (fDryRun)
        return nullptr;

    int64_t nTime1 = GetTimeMicros();

    nLastBlockTx = nBlockTx;
    nLastBlockSize = nBlockSize;
    nLastBlockWeight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0].scriptPubKey = scriptPubKeyIn;
    coinbaseTx.vout[0].nValue = nFees + nSubsidy;
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;

    // Genesis-migration one-shot allocation (DL-GENESIS-MIGRATION-IMPLEMENTATION §A3):
    // at the armed height, append the committed outputs after the miner output. The
    // consensus rule in ConnectBlock binds every miner regardless — this template
    // insertion is a convenience, not a trust assumption — and GenerateCoinbaseCommitment
    // below appends the witness commitment AFTER them, which validation excludes from
    // the committed range. TestBlockValidity at the end of this function fails loudly
    // if the compiled-in vector does not match the armed constants.
    if (fMigrationBlock) {
        const std::vector<CTxOut>& vMigration = chainparams.MigrationOutputs();
        coinbaseTx.vout.insert(coinbaseTx.vout.end(), vMigration.begin(), vMigration.end());
    }

    // SOQUCOIN: Force Dilithium-only coinbase outputs (witness v1)
    if (nHeight >= consensus.dilithiumOnlyHeight && (scriptPubKeyIn.size() != 34 || scriptPubKeyIn[0] != OP_1 || scriptPubKeyIn[1] != 32)) {
        LogPrintf("%s: Coinbase must pay to Dilithium witness v1 address (OP_1 <32-byte-hash>)\n", __func__);
        return nullptr;
    }

    pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));
    pblocktemplate->vchCoinbaseCommitment = GenerateCoinbaseCommitment(*pblock, pindexPrev, consensus);
    pblocktemplate->vTxFees[0] = -nFees;

    uint64_t nSerializeSize = GetSerializeSize(*pblock, SER_NETWORK, PROTOCOL_VERSION);
    LogPrintf("CreateNewBlock(): total size: %u block weight: %u txs: %u fees: %ld sigops %d\n", nSerializeSize, GetBlockWeight(*pblock), nBlockTx, nFees, nBlockSigOpsCost);

    // Fill in header
    pblock->hashPrevBlock = pindexPrev->GetBlockHash();
    UpdateTime(pblock, consensus, pindexPrev);
    pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensus);
    pblock->nNonce = 0;
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0]);

    CValidationState state;
    if (!TestBlockValidity(state, chainparams, *pblock, pindexPrev, false, false)) {
        throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s", __func__, FormatStateMessage(state)));
    }
    int64_t nTime2 = GetTimeMicros();

    LogPrint("bench", "CreateNewBlock() packages: %.2fms (%d packages, %d updated descendants), validity: %.2fms (total %.2fms)\n", 0.001 * (nTime1 - nTimeStart), nPackagesSelected, nDescendantsUpdated, 0.001 * (nTime2 - nTime1), 0.001 * (nTime2 - nTimeStart));

    return std::move(pblocktemplate);
}

bool BlockAssembler::isStillDependent(CTxMemPool::txiter iter)
{
    BOOST_FOREACH (CTxMemPool::txiter parent, mempool.GetMemPoolParents(iter)) {
        if (!inBlock.count(parent)) {
            return true;
        }
    }
    return false;
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end();) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        } else {
            iit++;
        }
    }
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost)
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= nBlockMaxWeight) {
        if (!fDryRun)
            LogPrintf("TestPackage failed: weight %lu + %lu >= %lu\n", nBlockWeight, WITNESS_SCALE_FACTOR * packageSize, nBlockMaxWeight);
        return false;
    }
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST) {
        if (!fDryRun)
            LogPrintf("TestPackage failed: sigops %ld + %ld >= %d\n", nBlockSigOpsCost, packageSigOpsCost, MAX_BLOCK_SIGOPS_COST);
        return false;
    }
    return true;
}

// The two lanes. A transaction or package that pays the bulk rate for its
// virtual size is outside the lane and is bound by the block limits alone.
// One that pays less enters only while the lane has room for the whole of it:
// the lane is strict, so nothing runs past its weight, and a transaction
// heavier than the lane is admitted at the bulk rate only.
bool BlockAssembler::LaneRefuses(uint64_t nSize, CAmount nFees) const
{
    if (nFees >= blockBulkFeeRate.GetFee(nSize))
        return false;
    return nLaneWeight + WITNESS_SCALE_FACTOR * nSize > nBlockLaneWeight;
}

// The fees the coinbase would pay with the package added: the real fee of each
// transaction, without any delta prioritisetransaction set. A package that
// would carry them past the ceiling is passed over and the walk goes on. The
// walk does not end there: a transaction whose fee alone is above the ceiling
// is first in the order, and ending at it would empty every template for as
// long as it stayed in the mempool.
bool BlockAssembler::TestPackageFees(const CTxMemPool::setEntries& package) const
{
    CAmount nTotal = nFees;
    BOOST_FOREACH (const CTxMemPool::txiter it, package) {
        if (AmountSumOverflows(nTotal, it->GetFee()))
            return false;
        nTotal += it->GetFee();
    }
    return nTotal <= nFeeCeiling;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
// - premature witness (in case segwit transactions are added to mempool before
//   segwit activation)
// - serialized size (in case -blockmaxsize is in use)
bool BlockAssembler::TestPackageTransactions(const CTxMemPool::setEntries& package)
{
    uint64_t nPotentialBlockSize = nBlockSize; // only used with fNeedSizeAccounting
    BOOST_FOREACH (const CTxMemPool::txiter it, package) {
        if (!IsFinalTx(it->GetTx(), nHeight, nLockTimeCutoff)) {
            if (!fDryRun)
                LogPrintf("TestPackageTransactions: tx %s not final\n", it->GetTx().GetHash().ToString());
            return false;
        }
        if (!fIncludeWitness && it->GetTx().HasWitness()) {
            if (!fDryRun)
                LogPrintf("TestPackageTransactions: tx %s has witness but fIncludeWitness is false\n", it->GetTx().GetHash().ToString());
            return false;
        }
        if (fNeedSizeAccounting) {
            uint64_t nTxSize = ::GetSerializeSize(it->GetTx(), SER_NETWORK, PROTOCOL_VERSION);
            if (nPotentialBlockSize + nTxSize >= nBlockMaxSize) {
                if (!fDryRun)
                    LogPrintf("TestPackageTransactions: tx %s exceeds block max size\n", it->GetTx().GetHash().ToString());
                return false;
            }
            nPotentialBlockSize += nTxSize;
        }
    }
    return true;
}

bool BlockAssembler::TestForBlock(CTxMemPool::txiter iter)
{
    if (nBlockWeight + iter->GetTxWeight() >= nBlockMaxWeight) {
        // If the block is so close to full that no more txs will fit
        // or if we've tried more than 50 times to fill remaining space
        // then flag that the block is finished
        if (nBlockWeight > nBlockMaxWeight - 400 || lastFewTxs > 50) {
            blockFinished = true;
            return false;
        }
        // Once we're within 4000 weight of a full block, only look at 50 more txs
        // to try to fill the remaining space.
        if (nBlockWeight > nBlockMaxWeight - 4000) {
            lastFewTxs++;
        }
        return false;
    }

    if (fNeedSizeAccounting) {
        if (nBlockSize + ::GetSerializeSize(iter->GetTx(), SER_NETWORK, PROTOCOL_VERSION) >= nBlockMaxSize) {
            if (nBlockSize > nBlockMaxSize - 100 || lastFewTxs > 50) {
                blockFinished = true;
                return false;
            }
            if (nBlockSize > nBlockMaxSize - 1000) {
                lastFewTxs++;
            }
            return false;
        }
    }

    if (nBlockSigOpsCost + iter->GetSigOpCost() >= MAX_BLOCK_SIGOPS_COST) {
        // If the block has room for no more sig ops then
        // flag that the block is finished
        if (nBlockSigOpsCost > MAX_BLOCK_SIGOPS_COST - 8) {
            blockFinished = true;
            return false;
        }
        // Otherwise attempt to find another tx with fewer sigops
        // to put in the block.
        return false;
    }

    // Must check that lock times are still valid
    // This can be removed once MTP is always enforced
    // as long as reorgs keep the mempool consistent.
    if (!IsFinalTx(iter->GetTx(), nHeight, nLockTimeCutoff))
        return false;

    return true;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblock->vtx.emplace_back(iter->GetSharedTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    if (fNeedSizeAccounting) {
        nBlockSize += ::GetSerializeSize(iter->GetTx(), SER_NETWORK, PROTOCOL_VERSION);
    }
    nBlockWeight += iter->GetTxWeight();
    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    nFees += iter->GetFee();
    inBlock.insert(iter);

    bool fPrintPriority = !fDryRun && GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        double dPriority = iter->GetPriority(nHeight);
        CAmount dummy;
        mempool.ApplyDeltas(iter->GetTx().GetHash(), dPriority, dummy);
        LogPrintf("priority %.1f fee %s txid %s\n",
            dPriority,
            CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
            iter->GetTx().GetHash().ToString());
    }
}

int BlockAssembler::UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded,
    indexed_modified_transaction_set& mapModifiedTx, const CTxMemPool::setEntries& failedTx)
{
    int nDescendantsUpdated = 0;
    BOOST_FOREACH (const CTxMemPool::txiter it, alreadyAdded) {
        CTxMemPool::setEntries descendants;
        mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        BOOST_FOREACH (CTxMemPool::txiter desc, descendants) {
            // An entry that failed is not made again: the new entry would
            // start from the totals with every ancestor and take off this
            // one alone, so an ancestor already in the block would be
            // counted in its fees and size a second time. Such an entry is
            // left for a later template, where it is read again without the
            // ancestors that a block has confirmed.
            if (alreadyAdded.count(desc) || failedTx.count(desc))
                continue;
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                modEntry.nSizeWithAncestors -= it->GetTxSize();
                modEntry.nModFeesWithAncestors = AmountSumSaturated(modEntry.nModFeesWithAncestors, -it->GetModifiedFee());
                modEntry.nSigOpCostWithAncestors -= it->GetSigOpCost();
                mapModifiedTx.insert(modEntry);
            } else {
                mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
            }
        }
    }
    return nDescendantsUpdated;
}

// Skip entries in mapTx that are already in a block or are present
// in mapModifiedTx (which implies that the mapTx ancestor state is
// stale due to ancestor inclusion in the block)
// Also skip transactions that we've already failed to add. This can happen if
// we consider a transaction in mapModifiedTx and it fails: we can then
// potentially consider it again while walking mapTx.  It's currently
// guaranteed to fail again, but as a belt-and-suspenders check we put it in
// failedTx and avoid re-evaluation, since the re-evaluation would be using
// cached size/sigops/fee values that are not actually correct.
bool BlockAssembler::SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set& mapModifiedTx, CTxMemPool::setEntries& failedTx)
{
    assert(it != mempool.mapTx.end());
    if (mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it))
        return true;
    return false;
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, CTxMemPool::txiter entry, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addPackageTxs(int& nPackagesSelected, int& nDescendantsUpdated)
{
    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

    // Start by adding all descendants of previously added txs to mapModifiedTx
    // and modifying them for their already included ancestors
    UpdatePackagesForAdded(inBlock, mapModifiedTx, failedTx);

    CTxMemPool::indexed_transaction_set::index<ancestor_score>::type::iterator mi = mempool.mapTx.get<ancestor_score>().begin();
    CTxMemPool::txiter iter;

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailed = 0;

    while (mi != mempool.mapTx.get<ancestor_score>().end() || !mapModifiedTx.empty()) {
        // First try to find a new transaction in mapTx to evaluate.
        if (mi != mempool.mapTx.get<ancestor_score>().end() &&
            SkipMapTxEntry(mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
            ++mi;
            continue;
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modtxscoreiter modit = mapModifiedTx.get<ancestor_score>().begin();
        if (mi == mempool.mapTx.get<ancestor_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<ancestor_score>().end() &&
                CompareModifiedEntry()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
                // Increment mi for the next loop iteration.
                ++mi;
            }
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CAmount packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->nModFeesWithAncestors;
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
        }

        if (packageFees < blockMinFeeRate.GetFee(packageSize)) {
            // Everything else we might consider has a lower fee rate
            if (!fDryRun)
                LogPrintf("addPackageTxs: package fees too low: %ld < %ld\n", packageFees, blockMinFeeRate.GetFee(packageSize));
            return;
        }

        // The standard lane. A refused package is passed over and the walk goes
        // on, with no limit on the count of refusals: a package below it in rate
        // may be small enough for the room left, and a limit would let packages
        // that never fit keep every other one out.
        const bool fLanePackage = packageFees < blockBulkFeeRate.GetFee(packageSize);
        // The dry run records each package that gets here, refused or failed
        // included: its rate, the lane's and the block's weight before it,
        // and the block's size.
        if (fDryRun)
            vLaneSteps.push_back({CFeeRate(packageFees, packageSize), nLaneWeight, nBlockWeight, nBlockSize});
        if (LaneRefuses(packageSize, packageFees)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && nBlockWeight >
                                                                     nBlockMaxWeight - 4000) {
                // Give up if we're close to full and haven't succeeded in a while
                break;
            }
            continue;
        }

        CTxMemPool::setEntries ancestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        // Test if all tx's are Final
        if (!TestPackageTransactions(ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        if (!TestPackageFees(ancestors)) {
            if (!fDryRun)
                LogPrintf("addPackageTxs: the fees of the package of %s do not fit beside %ld under the coinbase bound %ld\n",
                    iter->GetTx().GetHash().ToString(), nFees, nFeeCeiling);
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;
        if (fLanePackage)
            nLaneWeight += WITNESS_SCALE_FACTOR * packageSize;

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, iter, sortedEntries);

        for (size_t i = 0; i < sortedEntries.size(); ++i) {
            AddToBlock(sortedEntries[i]);
            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(ancestors, mapModifiedTx, failedTx);
    }
}

void BlockAssembler::addPriorityTxs()
{
    // How much of the block should be dedicated to high-priority transactions,
    // included regardless of the fees they pay
    unsigned int nBlockPrioritySize = GetArg("-blockprioritysize", DEFAULT_BLOCK_PRIORITY_SIZE);
    nBlockPrioritySize = std::min(nBlockMaxSize, nBlockPrioritySize);

    if (nBlockPrioritySize == 0) {
        return;
    }

    bool fSizeAccounting = fNeedSizeAccounting;
    fNeedSizeAccounting = true;

    // This vector will be sorted into a priority queue:
    std::vector<TxCoinAgePriority> vecPriority;
    TxCoinAgePriorityCompare pricomparer;
    std::map<CTxMemPool::txiter, double, CTxMemPool::CompareIteratorByHash> waitPriMap;
    typedef std::map<CTxMemPool::txiter, double, CTxMemPool::CompareIteratorByHash>::iterator waitPriIter;
    double actualPriority = -1;

    vecPriority.reserve(mempool.mapTx.size());
    for (CTxMemPool::indexed_transaction_set::iterator mi = mempool.mapTx.begin();
        mi != mempool.mapTx.end(); ++mi) {
        double dPriority = mi->GetPriority(nHeight);
        CAmount dummy;
        mempool.ApplyDeltas(mi->GetTx().GetHash(), dPriority, dummy);
        vecPriority.push_back(TxCoinAgePriority(dPriority, mi));
    }
    std::make_heap(vecPriority.begin(), vecPriority.end(), pricomparer);

    CTxMemPool::txiter iter;
    while (!vecPriority.empty() && !blockFinished) { // add a tx from priority queue to fill the blockprioritysize
        iter = vecPriority.front().second;
        actualPriority = vecPriority.front().first;
        std::pop_heap(vecPriority.begin(), vecPriority.end(), pricomparer);
        vecPriority.pop_back();

        // If tx already in block, skip
        if (inBlock.count(iter)) {
            assert(false); // shouldn't happen for priority txs
            continue;
        }

        // cannot accept witness transactions into a non-witness block
        if (!fIncludeWitness && iter->GetTx().HasWitness())
            continue;

        // If tx is dependent on other mempool txs which haven't yet been included
        // then put it in the waitSet
        if (isStillDependent(iter)) {
            waitPriMap.insert(std::make_pair(iter, actualPriority));
            continue;
        }

        // The space for priority is inside the standard lane: what it admits
        // below the bulk rate takes room in the lane, and is passed over when
        // the lane has none for it.
        const bool fLaneTx = iter->GetModifiedFee() < blockBulkFeeRate.GetFee(iter->GetTxSize());
        if (LaneRefuses(iter->GetTxSize(), iter->GetModifiedFee()))
            continue;

        // The fee joins the coinbase from this space as from any other.
        CTxMemPool::setEntries single;
        single.insert(iter);
        if (!TestPackageFees(single))
            continue;

        // If this tx fits in the block add it, otherwise keep looping
        if (TestForBlock(iter)) {
            AddToBlock(iter);
            if (fLaneTx)
                nLaneWeight += WITNESS_SCALE_FACTOR * iter->GetTxSize();

            // If now that this txs is added we've surpassed our desired priority size
            // or have dropped below the AllowFreeThreshold, then we're done adding priority txs
            if (nBlockSize >= nBlockPrioritySize || !AllowFree(actualPriority)) {
                break;
            }

            // This tx was successfully added, so
            // add transactions that depend on this one to the priority queue to try again
            BOOST_FOREACH (CTxMemPool::txiter child, mempool.GetMemPoolChildren(iter)) {
                waitPriIter wpiter = waitPriMap.find(child);
                if (wpiter != waitPriMap.end()) {
                    vecPriority.push_back(TxCoinAgePriority(wpiter->second, child));
                    std::push_heap(vecPriority.begin(), vecPriority.end(), pricomparer);
                    waitPriMap.erase(wpiter);
                }
            }
        }
    }
    fNeedSizeAccounting = fSizeAccounting;
}

CFeeRate BlockAssembler::LaneFeeRate(uint64_t nWeight)
{
    fDryRun = true;
    CreateNewBlock(CScript(), true);
    fDryRun = false;

    // The step is never below its default, whatever -incrementalrelayfee is.
    const CAmount nStep = std::max<CAmount>(incrementalRelayFee.GetFeePerK(), DEFAULT_INCREMENTAL_RELAY_FEE);

    // Whether a block of this weight and size has no room for the weight
    // (TestPackage and TestPackageTransactions refuse a package that reaches
    // a limit). A transaction is never larger in bytes than its weight, so the
    // weight bounds its size where -blockmaxsize is counted.
    auto full = [&](uint64_t nBlock, uint64_t nSize) {
        return nBlock + nWeight >= nBlockMaxWeight || (fNeedSizeAccounting && nSize + nWeight >= nBlockMaxSize);
    };

    // The block has no room for the weight. A transaction enters where the
    // block had room for it, and, below the bulk rate, where the lane had too.
    // The steps with room come first, since the block's weight and size and
    // the lane's weight never fall. The rate is one step above the lowest
    // package rate taken while the block and the lane had room for the
    // weight, when that is below the bulk rate. Otherwise it is one step
    // above the lowest taken while the block had room, and never below the
    // bulk rate. When no step had room, the block was full before the
    // package steps: the space for priority filled it, or -blockmaxsize or
    // -blockmaxweight leaves less than the weight beside the coinbase's
    // reserve. The rate is then the bulk rate.
    if (full(nBlockWeight, nBlockSize)) {
        bool fRoom = false, fLaneRoom = false;
        CAmount nLowest = 0, nLaneLowest = 0;
        for (const LaneStep& step : vLaneSteps) {
            if (full(step.nBlockBefore, step.nSizeBefore))
                break;
            if (!fRoom || step.rate.GetFeePerK() < nLowest)
                nLowest = step.rate.GetFeePerK();
            fRoom = true;
            if (step.nLaneBefore + nWeight <= nBlockLaneWeight) {
                if (!fLaneRoom || step.rate.GetFeePerK() < nLaneLowest)
                    nLaneLowest = step.rate.GetFeePerK();
                fLaneRoom = true;
            }
        }
        if (fLaneRoom && nLaneLowest < blockBulkFeeRate.GetFeePerK() - nStep)
            return CFeeRate(nLaneLowest + nStep);
        if (!fRoom)
            return blockBulkFeeRate;
        // A fee delta can saturate a package's rate at the largest amount.
        const CFeeRate above(nLowest > std::numeric_limits<CAmount>::max() - nStep ? std::numeric_limits<CAmount>::max() : nLowest + nStep);
        return blockBulkFeeRate < above ? above : blockBulkFeeRate;
    }

    // The lane's weight after the space for priority: its weight before the
    // first package step, or at the end when the package pass reached none.
    const uint64_t nPriority = vLaneSteps.empty() ? nLaneWeight : vLaneSteps.front().nLaneBefore;
    if (nPriority + nWeight > nBlockLaneWeight)
        return blockBulkFeeRate;
    if (nLaneWeight + nWeight <= nBlockLaneWeight)
        return CFeeRate(0);
    // The lowest rate taken while the lane still had room for the weight. The
    // steps with room come first, since the lane's weight never falls.
    CFeeRate lowest = blockBulkFeeRate;
    for (const LaneStep& step : vLaneSteps) {
        if (step.nLaneBefore + nWeight > nBlockLaneWeight)
            break;
        if (step.rate < lowest)
            lowest = step.rate;
    }
    // One step above it, and never above the bulk rate.
    const CFeeRate above(lowest.GetFeePerK() + nStep);
    return above < blockBulkFeeRate ? above : blockBulkFeeRate;
}

CFeeRate EstimateLaneFeeRate()
{
    return BlockAssembler(Params()).LaneFeeRate(LANE_ESTIMATE_WEIGHT);
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock) {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight + 1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce)) + COINBASE_FLAGS;
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}
