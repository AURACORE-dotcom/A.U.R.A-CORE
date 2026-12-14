// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Security checks on AURA's consensus constants: the total coin supply and dev
// fund add up as published, and the cost of witness v2 signature checks stays
// bounded by the witness bytes that pay for them.

#include <chainparams.h>
#include <consensus/amount.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(aura_security_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(total_supply_and_dev_fund)
{
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET4, ChainType::SIGNET}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        const Consensus::Params& consensus{params->GetConsensus()};
        CAmount total{0};
        CAmount dev{0};
        int last_paid{0};
        for (int h{0}; h < 64 * consensus.nSubsidyHalvingInterval; ++h) {
            const CAmount s{GetBlockSubsidy(h, consensus)};
            if (s == 0) break;
            total += s;
            dev += GetDevFundAmount(h, consensus);
            last_paid = h;
            BOOST_REQUIRE(MoneyRange(total));
        }
        // Every coin that can ever be mined (genesis output is unspendable, but count it anyway).
        BOOST_CHECK(total <= MAX_MONEY);
        BOOST_TEST_MESSAGE(strprintf("%s: total supply %d.%08d, dev fund %d.%08d, last block with a subsidy %d",
                                     ChainTypeToString(chain), total / COIN, total % COIN, dev / COIN, dev % COIN, last_paid));
        if (chain == ChainType::MAIN) {
            // 40 AURA, halving every 875,000 blocks: just under 70 million.
            BOOST_CHECK_EQUAL(consensus.nInitialSubsidy, 40 * COIN);
            BOOST_CHECK(total > 69'999'990 * COIN);
            // 10% of 40 AURA for blocks 1 .. 874,999.
            BOOST_CHECK_EQUAL(dev, 3'499'996 * COIN);
        }
    }
}

namespace {
uint256 ScriptHash(const CScript& script)
{
    uint256 h;
    CSHA256().Write(script.data(), script.size()).Finalize(h.begin());
    return h;
}
} // namespace

/**
 * An attacker can make one signature be checked many times (OP_2DUP OP_CHECKSIGVERIFY ...).
 * Each successful check must be paid for with enough witness bytes that a block full of such
 * spends can't take much longer to verify than one full of honest spends.
 */
BOOST_AUTO_TEST_CASE(pq_signature_reuse_budget)
{
    std::array<unsigned char, 32> seed{7};
    std::vector<unsigned char> pk;
    mldsa65::SecretKey sk;
    BOOST_REQUIRE(mldsa65::KeyPairFromSeed(seed, pk, sk));

    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_WITNESS_V2_PQ};
    // Find the most verifications one signature can buy.
    int max_ok{0};
    double secs_per_verify{0};
    for (int n : {1, 2, 4, 8, 16, 32, 64, 128}) {
        CScript script;
        for (int i{0}; i < n - 1; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY;
        script << OP_CHECKSIG;
        const CTxOut spent{50'000, CScript() << OP_2 << ToByteVector(ScriptHash(script))};
        CMutableTransaction tx;
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vout.emplace_back(49'000, CScript() << OP_RETURN);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {spent}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash = ScriptHash(script);
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_codeseparator_pos_init = true;
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::WITNESS_V2_PQ, txdata, MissingDataBehavior::FAIL));
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(mldsa65::Sign(sig, sighash, MakeUCharSpan(PQ_SIGNATURE_CONTEXT), sk, std::array<unsigned char, 32>{}));
        tx.vin[0].scriptWitness = CScriptWitness{std::vector<std::vector<unsigned char>>{sig, pk, std::vector<unsigned char>(script.begin(), script.end())}};
        MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::FAIL};
        ScriptError err;
        const auto start{std::chrono::steady_clock::now()};
        const bool ok{VerifyScript(CScript(), spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
        const double secs{std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count()};
        if (ok) {
            max_ok = n;
            secs_per_verify = secs / n;
        } else {
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        }
    }
    const size_t witness_bytes{mldsa65::SIGNATURE_SIZE + mldsa65::PUBLIC_KEY_SIZE};
    BOOST_TEST_MESSAGE(strprintf("one ML-DSA-65 signature (%u witness bytes with its key) buys at most %d verifications; %.0f us each",
                                 witness_bytes, max_ok, secs_per_verify * 1e6));
    // At most one verification per signature-and-key's worth of witness bytes, plus slack for
    // the honest single-check case. (Before the fix, the tapscript budget allowed ~100.)
    BOOST_CHECK_LE(max_ok, 2);
    BOOST_CHECK_GE(max_ok, 1);
}

BOOST_AUTO_TEST_SUITE_END()
