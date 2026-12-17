// Copyright (c) 2014-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <crypto/mldsa.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <net.h>
#include <signet.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <algorithm>
#include <string>
#include <vector>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_tests, BasicTestingSetup)

static void TestBlockSubsidyHalvings(const Consensus::Params& consensusParams)
{
    int maxHalvings = 64;
    CAmount nInitialSubsidy = consensusParams.nInitialSubsidy;

    CAmount nPreviousSubsidy = nInitialSubsidy * 2; // for height == 0
    BOOST_CHECK_EQUAL(nPreviousSubsidy, nInitialSubsidy * 2);
    for (int nHalvings = 0; nHalvings < maxHalvings; nHalvings++) {
        int nHeight = nHalvings * consensusParams.nSubsidyHalvingInterval;
        CAmount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
        BOOST_CHECK(nSubsidy <= nInitialSubsidy);
        BOOST_CHECK_EQUAL(nSubsidy, nPreviousSubsidy / 2);
        nPreviousSubsidy = nSubsidy;
    }
    BOOST_CHECK_EQUAL(GetBlockSubsidy(maxHalvings * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
}

static void TestBlockSubsidyHalvings(int nSubsidyHalvingInterval)
{
    Consensus::Params consensusParams;
    consensusParams.nSubsidyHalvingInterval = nSubsidyHalvingInterval;
    consensusParams.nInitialSubsidy = 50 * COIN;
    TestBlockSubsidyHalvings(consensusParams);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    TestBlockSubsidyHalvings(chainParams->GetConsensus()); // As in main
    TestBlockSubsidyHalvings(150); // As in regtest
    TestBlockSubsidyHalvings(1000); // Just another interval
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test)
{
    // AURA mainnet: 40 AURA per block, halving every 875,000 blocks, never above the 70M cap.
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto& consensus = chainParams->GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nInitialSubsidy, 40 * COIN);
    BOOST_CHECK_EQUAL(consensus.nSubsidyHalvingInterval, 875000);
    BOOST_CHECK_EQUAL(consensus.nPowTargetSpacing, 150);
    BOOST_CHECK_EQUAL(MAX_MONEY, 70'000'000 * COIN);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(0, consensus), 40 * COIN);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(874999, consensus), 40 * COIN);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(875000, consensus), 20 * COIN);
    CAmount nSum = 0;
    for (int nHeight = 0; nHeight < 64 * 875000; nHeight += 1000) {
        CAmount nSubsidy = GetBlockSubsidy(nHeight, consensus);
        BOOST_CHECK(nSubsidy <= 40 * COIN);
        nSum += nSubsidy * 1000;
        BOOST_CHECK(MoneyRange(nSum));
    }
    BOOST_CHECK_EQUAL(nSum, CAmount{6999999988625000});
}

BOOST_AUTO_TEST_CASE(aura_mainnet_params_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK_EQUAL(chainParams->GetConsensus().hashGenesisBlock.GetHex(),
                      "ab811cb783e4826ad404a188026ddfe59ca5ab70f86b49727e1ae7183d9aeb95");
    BOOST_CHECK_EQUAL(chainParams->GetDefaultPort(), 7333);
    BOOST_CHECK_EQUAL(chainParams->Bech32HRP(), "aura");
    BOOST_CHECK_EQUAL(chainParams->GenesisBlock().vtx[0]->vout[0].nValue, 40 * COIN);
}

BOOST_AUTO_TEST_CASE(aura_dev_fund_and_maturity_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const Consensus::Params& c{chainParams->GetConsensus()};
    BOOST_CHECK_EQUAL(c.nCoinbaseMaturity, 400);
    BOOST_CHECK_EQUAL(c.nDevFundPercent, 10);
    BOOST_CHECK_EQUAL(c.nDevFundEndHeight, 875000);

    BOOST_CHECK_EQUAL(GetDevFundAmount(0, c), 0);          // genesis
    BOOST_CHECK_EQUAL(GetDevFundAmount(1, c), 4 * COIN);   // 10% of 40 AURA
    BOOST_CHECK_EQUAL(GetDevFundAmount(874999, c), 4 * COIN);
    BOOST_CHECK_EQUAL(GetDevFundAmount(875000, c), 0);     // ends with the first era
    // Total over the first era: 874,999 blocks x 4 AURA, just under 3.5 million.
    BOOST_CHECK_EQUAL(GetDevFundAmount(1, c) * (c.nDevFundEndHeight - 1), 3'499'996 * COIN);

    // Mainnet pays the keyholders' 2-of-3 ML-DSA-65 multisig (witness v2), not the placeholder.
    const CScript dev_script(c.devFundScript.begin(), c.devFundScript.end());
    BOOST_CHECK(!dev_script.IsUnspendable());
    BOOST_CHECK_EQUAL(HexStr(c.devFundScript), "5220720979bdd3443b747d08ccdd98c5ffba85a8d9b3c900771ec0e203f6498d3cf7");

    // Regtest is Bitcoin-compatible unless -test=devfund is given.
    BOOST_CHECK_EQUAL(GetDevFundAmount(1, CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus()), 0);
    BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().nCoinbaseMaturity, 100);
    ArgsManager devfund_args;
    devfund_args.ForceSetArg("-test", "devfund");
    const auto reg{CreateChainParams(devfund_args, ChainType::REGTEST)};
    BOOST_CHECK_EQUAL(GetDevFundAmount(1, reg->GetConsensus()), 5 * COIN); // 10% of regtest's 50
    BOOST_CHECK_EQUAL(GetDevFundAmount(150, reg->GetConsensus()), 0);
}

BOOST_AUTO_TEST_CASE(aura_dev_fund_multisig_script_test)
{
    // Three dummy ML-DSA-65 keys from seeds 01 00.., 02 00.., 03 00... Never use these for real funds.
    std::vector<std::string> hex_keys;
    for (unsigned char i : {1, 2, 3}) {
        const std::array<unsigned char, 32> seed{i};
        std::vector<unsigned char> pk;
        mldsa65::SecretKey sk;
        BOOST_REQUIRE(mldsa65::KeyPairFromSeed(seed, pk, sk));
        hex_keys.push_back(HexStr(pk));
    }
    const auto& k1{hex_keys[0]};
    const auto& k2{hex_keys[1]};
    const auto& k3{hex_keys[2]};
    BOOST_CHECK_EQUAL(k1.size(), 3904U);

    const auto witness_script{AuraDevFundWitnessScript(hex_keys)};
    BOOST_REQUIRE(witness_script);
    const auto script{AuraDevFundMultisigScript(hex_keys)};
    BOOST_REQUIRE(script);

    // Same result as a hand-built 2-of-3 CHECKSIGADD script, hashed for witness v2.
    std::vector<std::vector<unsigned char>> sorted{ParseHex(k1), ParseHex(k2), ParseHex(k3)};
    std::sort(sorted.begin(), sorted.end());
    const CScript expected_ws = CScript() << sorted[0] << OP_CHECKSIG << sorted[1] << OP_CHECKSIGADD << sorted[2] << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL;
    BOOST_CHECK(*witness_script == expected_ws);
    BOOST_CHECK_EQUAL(witness_script->size(), 5870U);
    uint256 hash;
    CSHA256().Write(expected_ws.data(), expected_ws.size()).Finalize(hash.begin());
    const CScript expected = CScript() << OP_2 << std::vector<unsigned char>(hash.begin(), hash.end());
    BOOST_CHECK(*script == std::vector<unsigned char>(expected.begin(), expected.end()));
    // Fixed vector, computed independently with OpenSSL's ML-DSA keys (test_framework/aura_pq.py).
    BOOST_CHECK_EQUAL(HexStr(*script), "522006626ceceaeeb5f51d1cf30c37f404111941d700ae260997c1100a682f8cfa32");
    const CScript out(script->begin(), script->end());
    BOOST_CHECK(IsQuantumSafeOutput(out));
    BOOST_CHECK(!out.IsUnspendable());

    // Key order does not matter.
    BOOST_CHECK(AuraDevFundMultisigScript(std::vector<std::string>{k3, k1, k2}) == script);

    // Bad input is refused: too few keys, a repeated key, a classical key, a short key, bad hex.
    BOOST_CHECK(!AuraDevFundMultisigScript(std::vector<std::string>{k1, k2}));
    BOOST_CHECK(!AuraDevFundMultisigScript(std::vector<std::string>{k1, k1, k2}));
    BOOST_CHECK(!AuraDevFundMultisigScript(std::vector<std::string>{k1, k2, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}));
    BOOST_CHECK(!AuraDevFundMultisigScript(std::vector<std::string>{k1, k2, k3.substr(0, 3902)}));
    BOOST_CHECK(!AuraDevFundMultisigScript(std::vector<std::string>{k1, k2, "zz" + k3.substr(2)}));
}

BOOST_AUTO_TEST_CASE(signet_parse_tests)
{
    ArgsManager signet_argsman;
    signet_argsman.ForceSetArg("-signetchallenge", "51"); // set challenge to OP_TRUE
    const auto signet_params = CreateChainParams(signet_argsman, ChainType::SIGNET);
    CBlock block;
    BOOST_CHECK(signet_params->GetConsensus().signet_challenge == std::vector<uint8_t>{OP_TRUE});
    CScript challenge{OP_TRUE};

    // empty block is invalid
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no witness commitment
    CMutableTransaction cb;
    cb.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    block.vtx.push_back(MakeTransactionRef(cb)); // Add dummy tx to exercise merkle root code
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no header is treated valid
    std::vector<uint8_t> witness_commitment_section_141{0xaa, 0x21, 0xa9, 0xed};
    for (int i = 0; i < 32; ++i) {
        witness_commitment_section_141.push_back(0xff);
    }
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no data after header, valid
    std::vector<uint8_t> witness_commitment_section_325{0xec, 0xc7, 0xda, 0xa2};
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Premature end of data, invalid
    witness_commitment_section_325.push_back(0x01);
    witness_commitment_section_325.push_back(0x51);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // has data, valid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Extraneous data, invalid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));
}

//! Test retrieval of valid assumeutxo values.
BOOST_AUTO_TEST_CASE(test_assumeutxo)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);

    // These heights don't have assumeutxo configurations associated, per the contents
    // of kernel/chainparams.cpp.
    std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    for (auto empty : bad_heights) {
        const auto out = params->AssumeutxoForHeight(empty);
        BOOST_CHECK(!out);
    }

    const auto out110 = *params->AssumeutxoForHeight(110);
    BOOST_CHECK_EQUAL(out110.hash_serialized.ToString(), "86e9a1205b418b16dde3a18a78c730e30137e28466bda5dbf6b33ab8fc05447c");
    BOOST_CHECK_EQUAL(out110.m_chain_tx_count, 111U);

    const auto out110_2 = *params->AssumeutxoForBlockhash(uint256{"135eec25a6fb277884e5824e7aa7d052c4868161c99a5122170b5266f86c273d"});
    BOOST_CHECK_EQUAL(out110_2.hash_serialized.ToString(), "86e9a1205b418b16dde3a18a78c730e30137e28466bda5dbf6b33ab8fc05447c");
    BOOST_CHECK_EQUAL(out110_2.m_chain_tx_count, 111U);
}

BOOST_AUTO_TEST_CASE(block_malleation)
{
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock& block, bool check_witness_root) {
        bool mutated{IsBlockMutated(block, check_witness_root)};
        block.fChecked = false;
        block.m_checked_witness_commitment = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock& block, bool check_witness_root) {
        return !is_mutated(block, check_witness_root);
    };

    // Test utilities to create coinbase transactions and insert witness
    // commitments.
    //
    // Note: this will not include the witness stack by default to avoid
    // triggering the "no witnesses allowed for blocks that don't commit to
    // witnesses" rule when testing other malleation vectors.
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        if (include_witness) {
            coinbase.vin[0].scriptWitness = CScriptWitness{{std::vector<unsigned char>(32, 0x00)}};
        }

        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    auto insert_witness_commitment = [](CBlock& block, uint256 commitment) {
        assert(!block.vtx.empty() && block.vtx[0]->IsCoinBase() && !block.vtx[0]->vout.empty());

        CMutableTransaction mtx{*block.vtx[0]};
        CHash256().Write(commitment).Write(std::vector<unsigned char>(32, 0x00)).Finalize(commitment);
        memcpy(&mtx.vout[0].scriptPubKey[6], commitment.begin(), 32);
        block.vtx[0] = MakeTransactionRef(mtx);
    };

    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the coinbase tx's hash.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(block.vtx[0]->GetHash().ToUint256() != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = block.vtx[0]->GetHash().ToUint256();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if the merkle root does not
        // match the double sha256 of the concatenation of the two transaction
        // hashes.
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        HashWriter hasher;
        hasher.write(block.vtx[0]->GetHash());
        hasher.write(block.vtx[1]->GetHash());
        block.hashMerkleRoot = hasher.GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            HashWriter hasher;
            hasher.write(block.vtx[0]->GetHash());
            hasher.write(block.vtx[1]->GetHash());
            block.hashMerkleRoot = hasher.GetHash();
            BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = block.vtx.back()->GetHash().ToUint256();
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(TX_NO_WITNESS(block.vtx.back())) == 64);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));
    }

    {
        // Test merkle root malleation

        // Pseudo code to mine transactions tx{1,2,3}:
        //
        // ```
        // loop {
        //   tx1 = random_tx()
        //   tx2 = random_tx()
        //   tx3 = deserialize_tx(txid(tx1) || txid(tx2));
        //   if serialized_size_without_witness(tx3) == 64 {
        //     print(hex(tx3))
        //     break
        //   }
        // }
        // ```
        //
        // The `random_tx` function used to mine the txs below simply created
        // empty transactions with a random version field.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "ff204bd0000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "8ae53c92000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", /*try_no_witness=*/true, /*try_witness=*/false));
        {
            // Verify that double_sha256(txid1||txid2) == txid3
            HashWriter hasher;
            hasher.write(tx1.GetHash());
            hasher.write(tx2.GetHash());
            assert(hasher.GetHash() == tx3.GetHash().ToUint256());
            // Verify that tx3 is 64 bytes in size (without witness).
            assert(GetSerializeSize(TX_NO_WITNESS(tx3)) == 64);
        }

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        uint256 merkle_root = block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Mutate the block by replacing the two transactions with one 64-byte
        // transaction that serializes into the concatenation of the txids of
        // the transactions in the unmutated block.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(BlockMerkleRoot(block) == merkle_root);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
    }

    {
        CBlock block;
        block.vtx.push_back(create_coinbase_tx(/*include_witness=*/true));
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vin[0].scriptWitness = CScriptWitness{{{0}}};
            block.vtx.push_back(MakeTransactionRef(mtx));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Block with witnesses is considered mutated if the witness commitment
        // is not validated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        // Block with invalid witness commitment is considered mutated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));

        // Block with valid commitment is not mutated
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Malleating witnesses should be caught by `IsBlockMutated`.
        {
            CMutableTransaction mtx{*block.vtx[1]};
            assert(!mtx.vin[0].scriptWitness[0].empty());
            auto stack = mtx.vin[0].scriptWitness.ToVectors();
            ++stack[0][0];
            mtx.vin[0].scriptWitness = CScriptWitness{stack};
            block.vtx[1] = MakeTransactionRef(mtx);
        }
        // Without also updating the witness commitment, the merkle root should
        // not change when changing one of the witnesses.
        BOOST_CHECK(block.hashMerkleRoot == BlockMerkleRoot(block));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Test malleating the coinbase witness reserved value
        {
            CMutableTransaction mtx{*block.vtx[0]};
            mtx.vin[0].scriptWitness = {};
            block.vtx[0] = MakeTransactionRef(mtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
    }
}

BOOST_AUTO_TEST_SUITE_END()
