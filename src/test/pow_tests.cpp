// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <randomx_hash.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <test/util/random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

namespace {
/** Bitcoin mainnet's proof-of-work parameters. The difficulty tests below replay
 *  real Bitcoin block headers, so they check the retarget code against Bitcoin's
 *  rules. AURA's own chains are covered by the sanity checks at the end. */
struct BitcoinPowParams {
    Consensus::Params consensus;
    const Consensus::Params& GetConsensus() const { return consensus; }
};
std::unique_ptr<const BitcoinPowParams> BitcoinMainPowParams(const ArgsManager& args)
{
    auto params{std::make_unique<BitcoinPowParams>()};
    params->consensus = CreateChainParams(args, ChainType::MAIN)->GetConsensus();
    params->consensus.powLimit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    params->consensus.nPowTargetSpacing = 10 * 60;
    params->consensus.nPowTargetTimespan = 14 * 24 * 60 * 60;
    params->consensus.fPowAllowMinDifficultyBlocks = false;
    params->consensus.fPowNoRetargeting = false;
    params->consensus.enforce_BIP94 = false;
    params->consensus.nLwmaWindow = 0; // Bitcoin's 2016-block retarget
    return params;
}
} // namespace

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = BitcoinMainPowParams(*m_node.args);
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;

    // Here (and below): expected_nbits is calculated in
    // CalculateNextWorkRequired(); redoing the calculation here would be just
    // reimplementing the same code that is written in pow.cpp. Rather than
    // copy that code, we just hardcode the expected result.
    unsigned int expected_nbits = 0x1d00d86aU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = BitcoinMainPowParams(*m_node.args);
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    unsigned int expected_nbits = 0x1d00ffffU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = BitcoinMainPowParams(*m_node.args);
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that reducing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits-1;
    BOOST_CHECK(!PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* Test that the largest permitted difficulty increase is not itself rejected
 * when the new target is not exactly representable in compact form. */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_rounding)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;
    pindexLast.nBits = 0x1c05a3f5; // Mantissa is not a multiple of four
    int64_t nLastRetargetTime = pindexLast.nTime - consensus.nPowTargetTimespan/4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the lower bound for a negative actual time taken, which is possible
 * because timestamps only have to exceed the median of the previous eleven. */
BOOST_AUTO_TEST_CASE(get_next_work_negative_actual)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    int64_t nLastRetargetTime = 1279297671; // Later than pindexLast.nTime
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279008237;
    pindexLast.nBits = 0x1c05a3f4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = BitcoinMainPowParams(*m_node.args);
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    unsigned int expected_nbits = 0x1d00e1fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that increasing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits+1;
    BOOST_CHECK(!PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* Test that the retarget window starts at the timestamp of the first block
 * of the window, not its median time past. */
BOOST_AUTO_TEST_CASE(get_next_work_first_block_time)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    const int64_t interval{consensus.DifficultyAdjustmentInterval()};

    // Two retarget windows, so that the first block of the second one has
    // ancestors and hence a median time past earlier than its own time.
    std::vector<CBlockIndex> blocks(2 * interval);
    for (int64_t i = 0; i < 2 * interval; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * consensus.nPowTargetSpacing;
        blocks[i].nBits = 0x1c05a3f4;
    }

    const CBlockIndex& first{blocks[interval]};
    const CBlockIndex& last{blocks[2 * interval - 1]};
    BOOST_CHECK_NE(first.GetBlockTime(), first.GetMedianTimePast());
    unsigned int expected_nbits = 0x1c05a33c;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&last, nullptr, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, last.nHeight+1, last.nBits, expected_nbits));
}

/* Test that nbits is only permitted to change at a difficulty adjustment. */
BOOST_AUTO_TEST_CASE(permitted_difficulty_transition_no_retarget)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    const int64_t height{consensus.DifficultyAdjustmentInterval() + 1}; // Not a retarget height

    const unsigned int nbits{0x1c05a3f4};
    BOOST_CHECK(PermittedDifficultyTransition(consensus, height, nbits, nbits));
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, height, nbits, nbits - 1));
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, height, nbits, nbits + 1));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = BitcoinMainPowParams(*m_node.args)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBitsProof_test)
{
    // Targets that are zero, negative or overflow encode no work.
    BOOST_CHECK_EQUAL(GetBitsProof(0x00000000), arith_uint256{0});
    BOOST_CHECK_EQUAL(GetBitsProof(0x01003456), arith_uint256{0});
    BOOST_CHECK_EQUAL(GetBitsProof(0x04923456), arith_uint256{0});
    BOOST_CHECK_EQUAL(GetBitsProof(0xff123456), arith_uint256{0});
    // The exponent byte is unsigned, so this is a large exponent that overflows.
    BOOST_CHECK_EQUAL(GetBitsProof(0x80010203), arith_uint256{0});
    // The two overflows above shift every mantissa bit out of 256 bits, so they would
    // also give zero work without the overflow check. This one keeps the low bits of
    // its mantissa when truncated.
    BOOST_CHECK_EQUAL(GetBitsProof(0x21012345), arith_uint256{0});
    // The genesis block target.
    BOOST_CHECK_EQUAL(GetBitsProof(0x1d00ffff), arith_uint256{0x100010001});
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = BitcoinMainPowParams(*m_node.args);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

/* AURA: per-block difficulty adjustment (LWMA-1). */
namespace {
std::vector<CBlockIndex> MakeChain(int64_t n, int64_t spacing, uint32_t nbits)
{
    std::vector<CBlockIndex> blocks(n);
    for (int64_t i = 0; i < n; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1796256000 + i * spacing;
        blocks[i].nBits = nbits;
    }
    return blocks;
}
arith_uint256 Target(uint32_t nbits) { arith_uint256 t; t.SetCompact(nbits); return t; }
} // namespace

BOOST_AUTO_TEST_CASE(aura_lwma_params)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nLwmaWindow, 90);
    BOOST_CHECK_EQUAL(consensus.nPowTargetSpacing, 150);
    BOOST_CHECK_EQUAL(consensus.nMaxFutureBlockTime, 600);
    for (const auto chain : {ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, chain)->GetConsensus().nLwmaWindow, 90);
    }
    BOOST_CHECK_EQUAL(CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().nLwmaWindow, 0);
}

BOOST_AUTO_TEST_CASE(aura_lwma_steady_and_limits)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    const int64_t T{consensus.nPowTargetSpacing};
    const uint32_t nbits{0x1d0fffff};
    const arith_uint256 target{Target(nbits)};

    // Too little history: keep the genesis difficulty.
    auto short_chain{MakeChain(50, T, nbits)};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&short_chain.back(), nullptr, consensus), nbits);

    // Blocks exactly on schedule: difficulty stays (within compact rounding).
    auto steady{MakeChain(200, T, nbits)};
    const arith_uint256 next{Target(GetNextWorkRequired(&steady.back(), nullptr, consensus))};
    BOOST_CHECK(next <= target && next >= target - target / 1000);

    // Blocks twice as fast: target halves (difficulty doubles).
    auto fast{MakeChain(200, T / 2, nbits)};
    const arith_uint256 harder{Target(GetNextWorkRequired(&fast.back(), nullptr, consensus))};
    BOOST_CHECK(harder <= target / 2 && harder >= target / 2 - target / 1000);

    // Very slow blocks: each solve time is capped at 6T, and the target never exceeds powLimit.
    auto slow{MakeChain(200, 100 * T, nbits)};
    const arith_uint256 easier{Target(GetNextWorkRequired(&slow.back(), nullptr, consensus))};
    BOOST_CHECK(easier <= target * 6 && easier >= target * 6 - target / 100);
    auto at_limit{MakeChain(200, 100 * T, UintToArith256(consensus.powLimit).GetCompact())};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&at_limit.back(), nullptr, consensus), UintToArith256(consensus.powLimit).GetCompact());

    // Out-of-order timestamps don't produce negative solve times.
    auto jumbled{MakeChain(200, T, nbits)};
    for (size_t i = 1; i < jumbled.size(); i += 2) jumbled[i].nTime -= 3 * T;
    const arith_uint256 j_next{Target(GetNextWorkRequired(&jumbled.back(), nullptr, consensus))};
    BOOST_CHECK(j_next > 0 && j_next <= target * 6);

    // Any nBits is a permitted header transition under LWMA.
    BOOST_CHECK(PermittedDifficultyTransition(consensus, 1000, nbits, nbits + 1));
}

BOOST_AUTO_TEST_CASE(aura_randomx_test_vector)
{
    // First test vector from the RandomX README (tevador/RandomX v1.2.1).
    const std::string key{"test key 000"};
    const std::string input{"This is a test"};
    const uint256 hash{RandomXHashLight(MakeUCharSpan(key), MakeUCharSpan(input))};
    BOOST_CHECK_EQUAL(HexStr(hash), "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f");
    // A second key, then the first again (exercises the two-key cache).
    const std::string key2{"test key 001"};
    BOOST_CHECK(RandomXHashLight(MakeUCharSpan(key2), MakeUCharSpan(input)) != hash);
    BOOST_CHECK_EQUAL(HexStr(RandomXHashLight(MakeUCharSpan(key), MakeUCharSpan(input))), HexStr(hash));
}

BOOST_AUTO_TEST_CASE(aura_randomx_params_and_genesis)
{
    const auto main{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const auto& consensus{main->GetConsensus()};
    BOOST_CHECK(consensus.fPowRandomX);
    BOOST_CHECK(CreateChainParams(*m_node.args, ChainType::TESTNET4)->GetConsensus().fPowRandomX);
    // Signet blocks are signed, so signet keeps SHA256d. Regtest keeps it unless -test=randomx.
    BOOST_CHECK(!CreateChainParams(*m_node.args, ChainType::SIGNET)->GetConsensus().fPowRandomX);
    BOOST_CHECK(!CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().fPowRandomX);
    ArgsManager rx_args;
    rx_args.ForceSetArg("-test", "randomx");
    BOOST_CHECK(CreateChainParams(rx_args, ChainType::REGTEST)->GetConsensus().fPowRandomX);

    // Weekly keys: same within an epoch, different across the boundary.
    // The epoch is floor(nTime / 604800); the genesis needn't sit on a boundary.
    const uint32_t genesis_time{main->GenesisBlock().nTime};
    const uint32_t epoch_start{genesis_time - genesis_time % uint32_t(consensus.nRandomXEpochSeconds)};
    BOOST_CHECK_EQUAL(HexStr(GetRandomXKey(genesis_time, consensus)), "f060f3a79febe71374ee77239fa2140c247915328d84b4fa5fd677fd5d3ef7a2");
    BOOST_CHECK(GetRandomXKey(epoch_start + 604799, consensus) == GetRandomXKey(genesis_time, consensus));
    BOOST_CHECK(GetRandomXKey(epoch_start + 604800, consensus) != GetRandomXKey(genesis_time, consensus));
    BOOST_CHECK(GetRandomXKey(epoch_start - 1, consensus) != GetRandomXKey(genesis_time, consensus));

    // Both genesis blocks meet their target by RandomX; their SHA256d ids don't need to.
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET4}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        CBlockHeader header{static_cast<const CBlockHeader&>(params->GenesisBlock())};
        BOOST_CHECK(CheckBlockProofOfWork(header, params->GetConsensus()));
        BOOST_CHECK(!CheckProofOfWork(header.GetHash(), header.nBits, params->GetConsensus()));
    }
    // Mainnet starts at about 65,000 expected hashes per block, above the powLimit floor.
    BOOST_CHECK_EQUAL(main->GenesisBlock().nBits, 0x1f00ffffU);
    CBlockHeader bad{static_cast<const CBlockHeader&>(main->GenesisBlock())};
    bad.nNonce = 0;
    BOOST_CHECK(!CheckBlockProofOfWork(bad, consensus));
    bad.nBits = 0x2100ffff; // above powLimit: refused before any hashing
    BOOST_CHECK(!CheckBlockProofOfWork(bad, consensus));
    // The cached result for a header matches a fresh computation.
    const CBlockHeader good{static_cast<const CBlockHeader&>(main->GenesisBlock())};
    BOOST_CHECK(GetBlockPoWHash(good, consensus) == GetBlockPoWHash(good, consensus, /*use_cache=*/false));
}

BOOST_AUTO_TEST_CASE(aura_randomx_input_layout)
{
    // The RandomX input is the header with its nonce moved to byte 39 (xmrig's nonce offset).
    CBlockHeader header{static_cast<const CBlockHeader&>(CreateChainParams(*m_node.args, ChainType::MAIN)->GenesisBlock())};
    header.nNonce = 0x04030201;
    DataStream ss;
    ss << header;
    const auto ser{MakeUCharSpan(ss)};
    const auto input{GetRandomXInput(header)};
    BOOST_CHECK(std::equal(ser.begin(), ser.begin() + 39, input.begin()));
    BOOST_CHECK_EQUAL(input[39], 0x01);
    BOOST_CHECK_EQUAL(input[40], 0x02);
    BOOST_CHECK_EQUAL(input[41], 0x03);
    BOOST_CHECK_EQUAL(input[42], 0x04);
    BOOST_CHECK(std::equal(ser.begin() + 39, ser.begin() + 76, input.begin() + 43));
    // Every nonce byte changes the input where a Monero-style miner writes it, and nowhere else.
    CBlockHeader other{header};
    other.nNonce = 0xff030201;
    const auto input2{GetRandomXInput(other)};
    for (size_t i{0}; i < 80; ++i) BOOST_CHECK_EQUAL(input[i] != input2[i], i == 42);
}

BOOST_AUTO_TEST_CASE(aura_randomx_batch)
{
    // The parallel batch gives the same hashes as one-at-a-time hashing.
    const std::string key{"test key 000"};
    std::vector<std::vector<unsigned char>> inputs;
    for (int i{0}; i < 9; ++i) {
        const std::string text{"input " + util::ToString(i)};
        inputs.emplace_back(text.begin(), text.end());
    }
    for (unsigned threads : {1u, 3u, 16u}) {
        const auto batch{RandomXHashLightBatch(MakeUCharSpan(key), inputs, threads)};
        BOOST_REQUIRE_EQUAL(batch.size(), inputs.size());
        for (size_t i{0}; i < inputs.size(); ++i) {
            BOOST_CHECK(batch[i] == RandomXHashLight(MakeUCharSpan(key), inputs[i]));
        }
    }
    BOOST_CHECK(RandomXHashLightBatch(MakeUCharSpan(key), {}, 4).empty());

    // Headers: all valid passes; one bad header (wrong nonce, or nBits above powLimit) fails the batch.
    const auto main{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const auto& consensus{main->GetConsensus()};
    const CBlockHeader genesis{static_cast<const CBlockHeader&>(main->GenesisBlock())};
    std::vector<CBlockHeader> headers{genesis, genesis};
    BOOST_CHECK(CheckHeadersProofOfWork(headers, consensus));
    headers[1].nNonce = 0;
    BOOST_CHECK(!CheckHeadersProofOfWork(headers, consensus));
    headers[1] = genesis;
    headers[1].nBits = 0x2100ffff;
    BOOST_CHECK(!CheckHeadersProofOfWork(headers, consensus));
    // A batch that straddles a weekly key change: the second header uses the next key
    // and (almost surely) fails, while the genesis alone still passes.
    headers[1] = genesis;
    headers[1].nTime += consensus.nRandomXEpochSeconds;
    BOOST_CHECK(GetRandomXKey(headers[1].nTime, consensus) != GetRandomXKey(genesis.nTime, consensus));
    BOOST_CHECK_EQUAL(CheckHeadersProofOfWork(headers, consensus), CheckBlockProofOfWork(headers[1], consensus));
    BOOST_CHECK(CheckHeadersProofOfWork(std::vector<CBlockHeader>{genesis}, consensus));
}

BOOST_AUTO_TEST_CASE(aura_lwma_follows_hashrate)
{
    // Simulate a launch rush: hash rate jumps 100x at block 300. With Bitcoin's 2016-block
    // retarget, thousands of blocks would come in minutes; LWMA brings block times back
    // near 2.5 minutes within a few windows.
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    const int64_t T{consensus.nPowTargetSpacing};
    const arith_uint256 start_target{UintToArith256(consensus.powLimit)};
    double hashrate{1.0}; // in units where the powLimit target takes T seconds on average
    std::vector<CBlockIndex> blocks(1200);
    blocks[0].nHeight = 0;
    blocks[0].nTime = 1796256000;
    blocks[0].nBits = start_target.GetCompact();
    for (size_t i = 1; i < blocks.size(); i++) {
        if (i == 300) hashrate = 100.0;
        blocks[i].pprev = &blocks[i - 1];
        blocks[i].nHeight = i;
        blocks[i].nBits = GetNextWorkRequired(&blocks[i - 1], nullptr, consensus);
        // Expected solve time = T * (start_target / target) / hashrate (no randomness).
        const double difficulty{start_target.getdouble() / Target(blocks[i].nBits).getdouble()};
        const int64_t solvetime{std::max<int64_t>(1, static_cast<int64_t>(T * difficulty / hashrate))};
        blocks[i].nTime = blocks[i - 1].nTime + solvetime;
    }
    // Before the rush, at the limit: about T per block.
    BOOST_CHECK_LE(blocks[299].nTime - blocks[199].nTime, 100 * T * 11 / 10);
    // Well after the rush: average solve time is back within 10% of T.
    const int64_t avg{static_cast<int64_t>((blocks[1199].nTime - blocks[899].nTime) / 300)};
    BOOST_CHECK_MESSAGE(avg >= T * 9 / 10 && avg <= T * 11 / 10, "average solve time " << avg);
}

BOOST_AUTO_TEST_CASE(aura_lwma_exact_values)
{
    // Exact results for uneven block times (some out of order, some over the 6T cap) and changing
    // difficulty. The expected values come from a separate Python version of the rule, not from
    // this code, so any change to the weights, the cap or the out-of-order handling shows up.
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    std::vector<CBlockIndex> blocks(333);
    int64_t time{1796256000};
    for (int64_t i = 0; i < int64_t(blocks.size()); i++) {
        if (i > 0) time += (i * i * 37 % 1500) - 200;
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = time;
        blocks[i].nBits = i ? 0x1c100000 + (i * 7919 % 4096) * 256 : 0x1d0fffff;
    }
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[89], nullptr, consensus), 0x1d0fffffU); // still the genesis difficulty
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[90], nullptr, consensus), 0x1c557878U); // first LWMA result
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[91], nullptr, consensus), 0x1c544baeU);
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[149], nullptr, consensus), 0x1c514de2U);
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[199], nullptr, consensus), 0x1c484162U);
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[332], nullptr, consensus), 0x1c546e24U);

    // At an absurd difficulty the average rounds to zero. The result must stay a valid target.
    auto tiny{MakeChain(200, consensus.nPowTargetSpacing, 0x03000001)};
    BOOST_CHECK_EQUAL(Target(GetNextWorkRequired(&tiny.back(), nullptr, consensus)).GetLow64(), 1U);
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    if (consensus.nLwmaWindow > 0) {
        // LWMA multiplies an average target by up to 6x its weighted solve times over
        // k = N(N+1)T/2, so it is safe while powLimit < 2^253.
        BOOST_CHECK(UintToArith256(consensus.powLimit) < (arith_uint256{1} << 253));
    } else if (!consensus.fPowNoRetargeting) {
        // check max target * 4*nPowTargetTimespan doesn't overflow -- see pow.cpp:CalculateNextWorkRequired()
        arith_uint256 targ_max{UintToArith256(uint256{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
        targ_max /= consensus.nPowTargetTimespan*4;
        BOOST_CHECK(UintToArith256(consensus.powLimit) < targ_max);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

BOOST_AUTO_TEST_SUITE_END()
