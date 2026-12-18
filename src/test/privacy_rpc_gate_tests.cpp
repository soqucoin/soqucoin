// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// privacy_rpc_gate_tests.cpp — getprivacystatus and getdecoyoutputs against
// the SoquObscura deployment.
//
// Both handlers read every block of the active chain under cs_main. They
// answer only while the deployment is active at the tip, read by height as
// ConnectBlock reads it (Consensus::DeploymentActiveAtHeight); otherwise they
// refuse with RPC_MISC_ERROR before the first block read. The deployment is
// NOT_SCHEDULED on every network, so the refusal is what every node returns.
// The functional test privacy-rpc-deployment-gate.py counts the block reads;
// this file covers the answer once the deployment is active and the height
// at which it starts.

#include "chainparams.h"
#include "consensus/params.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "test/dilithium_chain_setup.h"
#include "test/testutil.h"
#include "validation.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

extern void RegisterPrivacyRPCCommands(CRPCTable& t);

namespace {

UniValue CallPrivacyRPC(const std::string& method, const UniValue& params)
{
    JSONRPCRequest req;
    req.strMethod = method;
    req.params = params;
    req.fHelp = false;
    const CRPCCommand* cmd = tableRPC[method];
    BOOST_REQUIRE(cmd != nullptr);
    return (*cmd->actor)(req);
}

UniValue NoParams() { return UniValue(UniValue::VARR); }

UniValue DecoyParams()
{
    UniValue params(UniValue::VARR);
    params.push_back(10);
    return params;
}

//! The method refuses with RPC_MISC_ERROR and a message that names the deployment.
void CheckRefused(const std::string& method, const UniValue& params)
{
    try {
        CallPrivacyRPC(method, params);
        BOOST_ERROR(method << " answered while the deployment is not active");
    } catch (const UniValue& err) {
        BOOST_CHECK_EQUAL(find_value(err, "code").get_int(), RPC_MISC_ERROR);
        BOOST_CHECK(find_value(err, "message").get_str().find("LATTICEBP deployment is not active") != std::string::npos);
    }
}

//! The answers of a chain with no confidential output once the deployment is active.
void CheckAnswered()
{
    const UniValue status = CallPrivacyRPC("getprivacystatus", NoParams());
    BOOST_CHECK(find_value(status, "latticebp_active").get_bool());
    BOOST_CHECK_EQUAL(find_value(status, "confidential_utxo_count").get_int(), 0);
    BOOST_CHECK_EQUAL(find_value(status, "soq_pool_size").get_int(), 0);
    BOOST_CHECK_EQUAL(find_value(status, "usdsoq_pool_size").get_int(), 0);

    const UniValue decoys = CallPrivacyRPC("getdecoyoutputs", DecoyParams());
    BOOST_CHECK(decoys.isArray());
    BOOST_CHECK_EQUAL(decoys.size(), 0U);
}

} // namespace

struct PrivacyRPCGateSetup : public DilithiumChainSetup {
    PrivacyRPCGateSetup() { RegisterPrivacyRPCCommands(tableRPC); }
};

BOOST_FIXTURE_TEST_SUITE(privacy_rpc_gate_tests, PrivacyRPCGateSetup)

BOOST_AUTO_TEST_CASE(both_refuse_while_the_deployment_is_not_scheduled)
{
    BOOST_REQUIRE_EQUAL(Params().GetConsensus(0).vDeployments[Consensus::DEPLOYMENT_SOQUOBSCURA].nActivationHeight,
                        Consensus::BIP9Deployment::NOT_SCHEDULED);
    CheckRefused("getprivacystatus", NoParams());
    CheckRefused("getdecoyoutputs", DecoyParams());
}

BOOST_AUTO_TEST_CASE(both_answer_once_the_deployment_is_active)
{
    ScopedRegtestActivation on(Consensus::DEPLOYMENT_SOQUOBSCURA, 0);
    CheckAnswered();
}

BOOST_AUTO_TEST_CASE(the_gate_opens_at_the_activation_height_of_the_tip)
{
    int tip;
    {
        LOCK(cs_main);
        tip = chainActive.Height();
    }
    BOOST_REQUIRE(tip > 0);
    {
        ScopedRegtestActivation next(Consensus::DEPLOYMENT_SOQUOBSCURA, tip + 1);
        CheckRefused("getprivacystatus", NoParams());
        CheckRefused("getdecoyoutputs", DecoyParams());
    }
    {
        ScopedRegtestActivation at(Consensus::DEPLOYMENT_SOQUOBSCURA, tip);
        CheckAnswered();
    }
}

BOOST_AUTO_TEST_SUITE_END()
