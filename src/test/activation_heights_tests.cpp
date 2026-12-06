// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * The activation heights a node reports (chainparams.h,
 * REPORTED_ACTIVATION_HEIGHTS and ReportedActivationHeight): the
 * "activation_heights" object of getblockchaininfo and one startup line per
 * deployment. The functional test activation-heights.py drives a regtest node
 * through the -activationheight argument; this suite covers what it cannot
 * start, the other three networks, and the property the number is printed
 * for: a reader that compares a block height with the reported number gets
 * the answer of Consensus::DeploymentActiveAtHeight, at every height and on
 * every network. That holds because every reported deployment is height-gated
 * (never BIP9Deployment::NO_HEIGHT_ACTIVATION, -1, which the comparison would
 * read as active) and a deployment with no height stores
 * BIP9Deployment::NOT_SCHEDULED, 2147483647.
 *
 * The three reported deployments are those of witness version 6
 * (WITNESS_V6_DEPLOYMENTS), which hold one height. The suite also covers the
 * startup check of that rule (WitnessV6ActivationHeightsAgree, init.h) on the
 * four networks and on parameters built to break it, the mainnet height, and
 * the two scripts the functional test spends at its boundary.
 */

#include "chainparams.h"
#include "chainparamsbase.h"
#include "consensus/params.h"
#include "crypto/sha256.h"
#include "init.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "test/test_bitcoin.h"
#include "tinyformat.h"
#include "versionbits.h"

#include <algorithm>
#include <boost/test/unit_test.hpp>
#include <limits>
#include <string>
#include <univalue.h>
#include <vector>

namespace
{
// The rows in the order the node lists them.
const char* const kNames[] = {"p2wsh_dilithium", "dilithium_keyhash", "v6_controlflow"};
const int kNotScheduled = 2147483647;

// The mainnet height of the three (chainparams.cpp, CMainParams).
const int kMainnetHeight = 131000;

// What each network holds for the three: mainnet kMainnetHeight, the others 0.
int ExpectedToday(const std::string& net)
{
    return net == CBaseChainParams::MAIN ? kMainnetHeight : 0;
}

// Built at the call: the names are strings of another translation unit.
std::vector<std::string> Networks()
{
    return {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::STAGENET, CBaseChainParams::REGTEST};
}

// Sets a regtest deployment's height for one scope and puts regtest's own
// height, 0, back.
struct RegtestHeight {
    const Consensus::DeploymentPos pos;
    RegtestHeight(Consensus::DeploymentPos posIn, int nHeight) : pos(posIn) { UpdateRegtestActivationHeight(pos, nHeight); }
    ~RegtestHeight() { UpdateRegtestActivationHeight(pos, 0); }
};

// Parameters of two tiers that hold different heights for one deployment, a
// state no network is in (genesis_chainparams_tests,
// f8_deployment_posture_is_uniform_across_consensus_tiers). The root tier
// validates the heights below nUpperFrom and the upper tier the others.
struct TwoTierParams : public CChainParams {
    Consensus::Params upper;
    TwoTierParams(Consensus::DeploymentPos pos, int nRootHeight, int nUpperHeight, uint32_t nUpperFrom)
    {
        consensus = Consensus::Params();
        consensus.nHeightEffective = 0;
        consensus.vDeployments[pos].nActivationHeight = nRootHeight;
        upper = consensus;
        upper.nHeightEffective = nUpperFrom;
        upper.vDeployments[pos].nActivationHeight = nUpperHeight;
        consensus.pRight = &upper;
        pConsensusRoot = &consensus;
    }
};

// Parameters of two tiers with stated heights for the three deployments of
// witness version 6, in the order of WITNESS_V6_DEPLOYMENTS. The root tier
// validates the heights below 20 and the upper tier the others.
struct V6HeightsParams : public CChainParams {
    Consensus::Params upper;
    V6HeightsParams(const int root[3], const int upperHeights[3])
    {
        consensus = Consensus::Params();
        consensus.nHeightEffective = 0;
        upper = consensus;
        upper.nHeightEffective = 20;
        for (size_t i = 0; i < 3; i++) {
            consensus.vDeployments[WITNESS_V6_DEPLOYMENTS[i]].nActivationHeight = root[i];
            upper.vDeployments[WITNESS_V6_DEPLOYMENTS[i]].nActivationHeight = upperHeights[i];
        }
        consensus.pRight = &upper;
        pConsensusRoot = &consensus;
    }
};

// The verdict of a witness version 6 spend that reveals witnessScript and no
// other item, under the given flags.
ScriptError V6Verdict(const std::vector<unsigned char>& witnessScript, unsigned int flags)
{
    std::vector<unsigned char> program(32);
    CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(program.data());
    const CScript scriptPubKey = CScript() << OP_6 << program;
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vout.resize(1);
    const CTransaction tx(mtx);
    CScriptWitness witness;
    witness.stack.push_back(witnessScript);
    witness.stack.push_back(std::vector<unsigned char>(1, 0x00));
    const TransactionSignatureChecker checker(&tx, 0, 0);
    ScriptError error = SCRIPT_ERR_UNKNOWN_ERROR;
    VerifyScript(CScript(), scriptPubKey, &witness, flags, checker, &error);
    return error;
}
} // namespace

BOOST_AUTO_TEST_SUITE(activation_heights_tests)

BOOST_FIXTURE_TEST_CASE(reported_deployments_and_their_names, BasicTestingSetup)
{
    BOOST_CHECK_EQUAL(Consensus::BIP9Deployment::NOT_SCHEDULED, kNotScheduled);
    BOOST_CHECK_EQUAL(std::numeric_limits<int>::max(), kNotScheduled);
    BOOST_REQUIRE_EQUAL(sizeof(REPORTED_ACTIVATION_HEIGHTS) / sizeof(REPORTED_ACTIVATION_HEIGHTS[0]),
                        sizeof(kNames) / sizeof(kNames[0]));
    size_t i = 0;
    for (const Consensus::DeploymentPos pos : REPORTED_ACTIVATION_HEIGHTS) {
        BOOST_CHECK_EQUAL(std::string(VersionBitsDeploymentInfo[pos].name), kNames[i++]);
    }
}

BOOST_FIXTURE_TEST_CASE(reported_height_per_network_is_the_predicate, BasicTestingSetup)
{
    // Heights on both sides of every tier boundary of every network and of
    // the mainnet height, and the largest height an int holds.
    const int kProbes[] = {0, 1, 2, 9, 10, 11, 19, 20, 21, 99, 100, 101, 66999, 67000, 130999, 131000, 131001, 1000000, kNotScheduled - 1, kNotScheduled};

    for (const std::string& net : Networks()) {
        const CChainParams& params = Params(net);
        for (const Consensus::DeploymentPos pos : REPORTED_ACTIVATION_HEIGHTS) {
            const int nReported = ReportedActivationHeight(params, pos);
            BOOST_CHECK_MESSAGE(nReported == ExpectedToday(net),
                                net << ": " << VersionBitsDeploymentInfo[pos].name << " reports " << nReported);
            BOOST_CHECK(nReported != Consensus::BIP9Deployment::NO_HEIGHT_ACTIVATION);
            for (const int nHeight : kProbes) {
                BOOST_CHECK_MESSAGE(
                    Consensus::DeploymentActiveAtHeight(nHeight, params.GetConsensus(nHeight), pos) == (nHeight >= nReported),
                    net << ": " << VersionBitsDeploymentInfo[pos].name << " at height " << nHeight);
            }
        }
    }
}

BOOST_FIXTURE_TEST_CASE(reported_height_follows_the_regtest_setter, BasicTestingSetup)
{
    const CChainParams& params = Params(CBaseChainParams::REGTEST);
    const Consensus::DeploymentPos pos = Consensus::DEPLOYMENT_P2WSH_DILITHIUM;
    // One height per regtest tier (below 10, 10 to 19, from 20), then no height.
    for (const int nSet : {5, 15, 70, kNotScheduled}) {
        RegtestHeight set(pos, nSet);
        BOOST_CHECK_EQUAL(ReportedActivationHeight(params, pos), nSet);
        // The other two keep their own.
        BOOST_CHECK_EQUAL(ReportedActivationHeight(params, Consensus::DEPLOYMENT_DILITHIUM_KEYHASH), 0);
        BOOST_CHECK_EQUAL(ReportedActivationHeight(params, Consensus::DEPLOYMENT_V6_CONTROLFLOW), 0);
        if (nSet != kNotScheduled) {
            BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(nSet - 1, params.GetConsensus(nSet - 1), pos));
            BOOST_CHECK(Consensus::DeploymentActiveAtHeight(nSet, params.GetConsensus(nSet), pos));
        }
    }
    BOOST_CHECK_EQUAL(ReportedActivationHeight(params, pos), 0);
}

// The number is read in the tier that validates the height the root tier
// stores, the struct ConnectBlock consults for a block at that height.
BOOST_AUTO_TEST_CASE(reported_height_is_read_in_the_tier_that_validates_it)
{
    const int kProbes[] = {0, 19, 20, 49, 50, 59, 60, 61, kNotScheduled};

    for (const Consensus::DeploymentPos pos : REPORTED_ACTIVATION_HEIGHTS) {
        // The root tier stores 50, or no height, and the upper tier, which
        // validates from height 20, stores 60: 60 is enforced and reported.
        for (const int nRootHeight : {50, kNotScheduled}) {
            const TwoTierParams params(pos, nRootHeight, 60, 20);
            BOOST_CHECK_EQUAL(ReportedActivationHeight(params, pos), 60);
            for (const int nHeight : kProbes) {
                BOOST_CHECK_MESSAGE(
                    Consensus::DeploymentActiveAtHeight(nHeight, params.GetConsensus(nHeight), pos) == (nHeight >= 60),
                    "root tier " << nRootHeight << ": " << VersionBitsDeploymentInfo[pos].name << " at height " << nHeight);
            }
        }
        // The root tier stores 5, a height it validates itself, so the number
        // reported is the root tier's own 5. As in the two states above the
        // tiers hold different heights, so the precondition of
        // ReportedActivationHeight does not hold, and here 5 is only the
        // number stored in the tier that validates the root tier's stored
        // height: the deployment is inactive at 4, active from 5 to 19,
        // inactive again from 20 to 59, the heights the upper tier validates
        // below its 60, and active from 60. The checks pin each edge.
        {
            const TwoTierParams params(pos, 5, 60, 20);
            BOOST_CHECK_EQUAL(ReportedActivationHeight(params, pos), 5);
            BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(4, params.GetConsensus(4), pos));
            BOOST_CHECK(Consensus::DeploymentActiveAtHeight(5, params.GetConsensus(5), pos));
            BOOST_CHECK(Consensus::DeploymentActiveAtHeight(19, params.GetConsensus(19), pos));
            BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(20, params.GetConsensus(20), pos));
            BOOST_CHECK(!Consensus::DeploymentActiveAtHeight(59, params.GetConsensus(59), pos));
            BOOST_CHECK(Consensus::DeploymentActiveAtHeight(60, params.GetConsensus(60), pos));
        }
    }
}

// The object getblockchaininfo returns on each network, from a chain state
// that holds that network's genesis block: the three names in order, each
// with a number.
BOOST_AUTO_TEST_CASE(getblockchaininfo_on_every_network)
{
    for (const std::string& net : Networks()) {
        TestingSetup setup(net);
        const CRPCCommand* command = tableRPC["getblockchaininfo"];
        BOOST_REQUIRE(command);
        JSONRPCRequest request;
        request.strMethod = "getblockchaininfo";
        request.params = UniValue(UniValue::VARR);
        request.fHelp = false;
        const UniValue info = (*command->actor)(request);
        BOOST_CHECK_EQUAL(find_value(info, "chain").get_str(), net);
        const UniValue& heights = find_value(info, "activation_heights");
        BOOST_REQUIRE(heights.isObject());
        BOOST_REQUIRE_EQUAL(heights.size(), sizeof(kNames) / sizeof(kNames[0]));
        for (size_t i = 0; i < heights.size(); i++) {
            BOOST_CHECK_EQUAL(heights.getKeys()[i], kNames[i]);
            BOOST_REQUIRE(heights.getValues()[i].isNum());
            BOOST_CHECK_MESSAGE(heights.getValues()[i].get_int() == ExpectedToday(net),
                                net << ": " << kNames[i] << " prints " << heights.getValues()[i].getValStr());
        }
    }
    // The last setup leaves regtest selected.
    SelectParams(CBaseChainParams::MAIN);
}

// The deployments of witness version 6 are the three a node reports.
BOOST_AUTO_TEST_CASE(the_witness_v6_deployments_are_the_reported_three)
{
    BOOST_REQUIRE_EQUAL(sizeof(WITNESS_V6_DEPLOYMENTS) / sizeof(WITNESS_V6_DEPLOYMENTS[0]), 3u);
    BOOST_CHECK_EQUAL(WITNESS_V6_DEPLOYMENTS[0], Consensus::DEPLOYMENT_P2WSH_DILITHIUM);
    BOOST_CHECK_EQUAL(WITNESS_V6_DEPLOYMENTS[1], Consensus::DEPLOYMENT_DILITHIUM_KEYHASH);
    BOOST_CHECK_EQUAL(WITNESS_V6_DEPLOYMENTS[2], Consensus::DEPLOYMENT_V6_CONTROLFLOW);
}

// The startup check refuses parameters in which one of the three heights
// differs, in the tier that validates the first blocks or in a later one, and
// names the three numbers of the tier it found them in.
BOOST_AUTO_TEST_CASE(the_startup_check_refuses_a_height_that_differs)
{
    const int kValues[] = {0, 70, 130999, 131001, kNotScheduled};
    const int same[3] = {kMainnetHeight, kMainnetHeight, kMainnetHeight};
    for (size_t i = 0; i < 3; i++) {
        for (const int nOther : kValues) {
            int differs[3] = {kMainnetHeight, kMainnetHeight, kMainnetHeight};
            differs[i] = nOther;
            const std::string strHeights = strprintf(
                "The activation heights of p2wsh_dilithium (%d), dilithium_keyhash (%d) and v6_controlflow (%d) differ, in the consensus parameters from height ",
                differs[0], differs[1], differs[2]);
            {
                // The three tiers of every network are copies made after the
                // heights are set, so a height that differs is in each.
                const V6HeightsParams params(differs, differs);
                std::string strError;
                BOOST_CHECK(!WitnessV6ActivationHeightsAgree(params, strError));
                BOOST_CHECK_MESSAGE(strError.find(strHeights + "0:") == 0, strError);
            }
            {
                // In the upper tier alone, the one that validates from 20.
                const V6HeightsParams params(same, differs);
                std::string strError;
                BOOST_CHECK(!WitnessV6ActivationHeightsAgree(params, strError));
                BOOST_CHECK_MESSAGE(strError.find(strHeights + "20:") == 0, strError);
            }
            {
                // In the root tier alone.
                const V6HeightsParams params(differs, same);
                std::string strError;
                BOOST_CHECK(!WitnessV6ActivationHeightsAgree(params, strError));
                BOOST_CHECK_MESSAGE(strError.find(strHeights + "0:") == 0, strError);
            }
        }
    }
}

// Each tier holds one height for the three and the two tiers hold different
// ones: refused, and the message names both tiers.
BOOST_AUTO_TEST_CASE(the_startup_check_refuses_a_tier_that_differs)
{
    const int root[3] = {kMainnetHeight, kMainnetHeight, kMainnetHeight};
    for (const int nUpper : {0, 130999, 131001, kNotScheduled}) {
        const int upper[3] = {nUpper, nUpper, nUpper};
        const V6HeightsParams params(root, upper);
        std::string strError;
        BOOST_CHECK(!WitnessV6ActivationHeightsAgree(params, strError));
        BOOST_CHECK_EQUAL(strError, strprintf(
            "The deployments of witness version 6 hold activation height %d in the consensus parameters from height 0 and %d in those from height 20: every tier holds one height.",
            kMainnetHeight, nUpper));
    }
}

// One height for the three in every tier passes, whatever the number.
BOOST_AUTO_TEST_CASE(the_startup_check_takes_one_height)
{
    for (const int nHeight : {0, 1, 19, 20, 70, kMainnetHeight, kNotScheduled}) {
        const int heights[3] = {nHeight, nHeight, nHeight};
        const V6HeightsParams params(heights, heights);
        std::string strError = "untouched";
        BOOST_CHECK(WitnessV6ActivationHeightsAgree(params, strError));
        BOOST_CHECK_EQUAL(strError, "untouched");
    }
}

// The four networks pass, with the number of tiers each has. On regtest the
// setter of -activationheight writes one deployment in every tier, and the
// check sees a deployment set apart from the other two.
BOOST_FIXTURE_TEST_CASE(the_startup_check_on_every_network, BasicTestingSetup)
{
    for (const std::string& net : Networks()) {
        const CChainParams& params = Params(net);
        std::string strError;
        BOOST_CHECK_MESSAGE(WitnessV6ActivationHeightsAgree(params, strError), net << ": " << strError);
        const size_t nTiers = net == CBaseChainParams::REGTEST ? 3 : net == CBaseChainParams::STAGENET ? 4 : 2;
        BOOST_CHECK_MESSAGE(params.ConsensusTiers().size() == nTiers, net << ": " << params.ConsensusTiers().size() << " tiers");
        // Every tier GetConsensus returns is one the check reads.
        const std::vector<const Consensus::Params*> tiers = params.ConsensusTiers();
        for (const int nHeight : {0, 1, 2, 9, 10, 11, 19, 20, 21, 99, 100, 101, 66999, 67000, 99999, 100000, kMainnetHeight, 1000000, kNotScheduled}) {
            BOOST_CHECK_MESSAGE(std::find(tiers.begin(), tiers.end(), &params.GetConsensus(nHeight)) != tiers.end(),
                                net << ": the tier of height " << nHeight);
        }
    }
    const CChainParams& regtest = Params(CBaseChainParams::REGTEST);
    for (const Consensus::DeploymentPos pos : WITNESS_V6_DEPLOYMENTS) {
        for (const int nSet : {5, 15, 70, kNotScheduled}) {
            RegtestHeight set(pos, nSet);
            std::string strError;
            BOOST_CHECK(!WitnessV6ActivationHeightsAgree(regtest, strError));
            BOOST_CHECK_MESSAGE(strError.find("The activation heights of p2wsh_dilithium (") == 0, strError);
        }
        std::string strError;
        BOOST_CHECK_MESSAGE(WitnessV6ActivationHeightsAgree(regtest, strError), strError);
    }
    {
        // The three named with one value, as a regtest node must name them.
        RegtestHeight gate(Consensus::DEPLOYMENT_P2WSH_DILITHIUM, 70);
        RegtestHeight keyhash(Consensus::DEPLOYMENT_DILITHIUM_KEYHASH, 70);
        RegtestHeight controlflow(Consensus::DEPLOYMENT_V6_CONTROLFLOW, 70);
        std::string strError;
        BOOST_CHECK_MESSAGE(WitnessV6ActivationHeightsAgree(regtest, strError), strError);
    }
}

// Mainnet: the three are inactive for block 130,999 and active for block
// 131,000, in the tier that validates each, and every tier stores the number.
BOOST_FIXTURE_TEST_CASE(mainnet_activates_the_three_at_block_131000, BasicTestingSetup)
{
    const CChainParams& params = Params(CBaseChainParams::MAIN);
    for (const Consensus::Params* tier : params.ConsensusTiers()) {
        for (const Consensus::DeploymentPos pos : WITNESS_V6_DEPLOYMENTS) {
            BOOST_CHECK_EQUAL(tier->vDeployments[pos].nActivationHeight, kMainnetHeight);
        }
    }
    for (const Consensus::DeploymentPos pos : WITNESS_V6_DEPLOYMENTS) {
        BOOST_CHECK_EQUAL(ReportedActivationHeight(params, pos), kMainnetHeight);
        for (const int nHeight : {0, 1, 67000, 130000, 130998, 130999}) {
            BOOST_CHECK_MESSAGE(!Consensus::DeploymentActiveAtHeight(nHeight, params.GetConsensus(nHeight), pos),
                                VersionBitsDeploymentInfo[pos].name << " at height " << nHeight);
        }
        for (const int nHeight : {131000, 131001, 140000, 1000000, kNotScheduled}) {
            BOOST_CHECK_MESSAGE(Consensus::DeploymentActiveAtHeight(nHeight, params.GetConsensus(nHeight), pos),
                                VersionBitsDeploymentInfo[pos].name << " at height " << nHeight);
        }
    }
}

// The two scripts activation-heights.py spends at its boundary beside the
// script that is not the committed one. Each is accepted while its own flag is
// clear and refused when that flag is set, whatever the other flag holds, so a
// refusal in the block at the height shows that deployment's flag set there.
BOOST_AUTO_TEST_CASE(the_boundary_scripts_turn_on_their_own_flag)
{
    const std::vector<unsigned char> keyhashScript = {OP_1, OP_CHECKDILITHIUMKEYHASH};
    const std::vector<unsigned char> dropScript = {OP_1, OP_DROP};
    const unsigned int gate = SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2WSH_DILITHIUM | SCRIPT_VERIFY_SCRIPT_RESTORE;

    // Without the version gate no script runs and both are accepted.
    BOOST_CHECK_EQUAL(V6Verdict(keyhashScript, SCRIPT_VERIFY_WITNESS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(V6Verdict(dropScript, SCRIPT_VERIFY_WITNESS), SCRIPT_ERR_OK);

    for (const unsigned int controlflow : {0u, (unsigned int)SCRIPT_VERIFY_V6_CONTROLFLOW}) {
        BOOST_CHECK_EQUAL(V6Verdict(keyhashScript, gate | controlflow), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(V6Verdict(keyhashScript, gate | controlflow | SCRIPT_VERIFY_DILITHIUM_KEYHASH),
                          SCRIPT_ERR_INVALID_STACK_OPERATION);
    }
    for (const unsigned int keyhash : {0u, (unsigned int)SCRIPT_VERIFY_DILITHIUM_KEYHASH}) {
        BOOST_CHECK_EQUAL(V6Verdict(dropScript, gate | keyhash), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(V6Verdict(dropScript, gate | keyhash | SCRIPT_VERIFY_V6_CONTROLFLOW), SCRIPT_ERR_EVAL_FALSE);
    }
}

BOOST_AUTO_TEST_SUITE_END()
