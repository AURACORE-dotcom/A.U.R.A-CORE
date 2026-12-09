// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <randomx_hash.h>
#include <hash.h>
#include <primitives/block.h>
#include <uint256.h>
#include <streams.h>
#include <sync.h>
#include <util/check.h>
#include <util/hasher.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <algorithm>
#include <deque>
#include <map>
#include <thread>
#include <vector>
#include <string>
#include <unordered_map>

unsigned int LwmaCalculateNextWorkRequired(const CBlockIndex* pindexLast, const Consensus::Params& params)
{
    // LWMA-1 by zawy12: the next target is the average target of the last N blocks, scaled by
    // their linearly weighted average solve time (recent blocks count most) over the target spacing.
    assert(pindexLast != nullptr);
    const int64_t T{params.nPowTargetSpacing};
    const int64_t N{params.nLwmaWindow};
    const int64_t k{N * (N + 1) * T / 2};
    const int64_t height{pindexLast->nHeight};
    const arith_uint256 pow_limit{UintToArith256(params.powLimit)};

    // Not enough history yet: keep the genesis block's difficulty. On AURA
    // mainnet that is set above powLimit so the first blocks are not mined in seconds.
    if (height < N) return pindexLast->GetAncestor(0)->nBits;

    arith_uint256 sum_target;
    int64_t weighted_solvetimes{0};
    int64_t previous_timestamp{pindexLast->GetAncestor(height - N)->GetBlockTime()};
    for (int64_t i{height - N + 1}, j{1}; i <= height; ++i, ++j) {
        const CBlockIndex* block{pindexLast->GetAncestor(i)};
        // Timestamps can go backwards; treat out-of-order blocks as 1 second after the
        // previous one, and cap each solve time at 6T so one slow block can't crash difficulty.
        const int64_t this_timestamp{std::max(block->GetBlockTime(), previous_timestamp + 1)};
        const int64_t solvetime{std::min(6 * T, this_timestamp - previous_timestamp)};
        previous_timestamp = this_timestamp;
        weighted_solvetimes += solvetime * j;

        arith_uint256 target;
        target.SetCompact(block->nBits);
        sum_target += target / (k * N);
    }

    arith_uint256 next_target{sum_target * static_cast<uint64_t>(weighted_solvetimes)};
    if (next_target > pow_limit) next_target = pow_limit;
    // Dividing each target by k*N first (to avoid overflow) rounds targets below k*N
    // (~5.5e7) down to zero. That needs an absurd difficulty and can't happen on a real
    // chain, but a zero target would be an invalid nBits and halt the chain, so never
    // return one. (Found by the aura_lwma fuzz target.)
    if (next_target == 0) next_target = 1;
    return next_target.GetCompact();
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    if (params.nLwmaWindow > 0) return LwmaCalculateNextWorkRequired(pindexLast, params);
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;
    // AURA: with per-block LWMA there is no fixed retarget schedule to check headers against.
    // Low-work header spam is still stopped by the headers presync minimum-chain-work check.
    if (params.nLwmaWindow > 0) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

uint256 GetRandomXKey(uint32_t block_time, const Consensus::Params& params)
{
    const int64_t epoch{block_time / params.nRandomXEpochSeconds};
    return Hash("AURA/RandomX/Epoch/" + util::ToString(epoch));
}

namespace {
Mutex g_pow_cache_mutex;
struct PoWCache {
    std::unordered_map<uint256, uint256, SaltedUint256Hasher> map;
    std::deque<uint256> order;
};
//! Built on first use: SaltedUint256Hasher draws random salt, which must not happen during
//! static initialization (it breaks the test and fuzz harnesses' deterministic seeding).
PoWCache& GetPoWCache() EXCLUSIVE_LOCKS_REQUIRED(g_pow_cache_mutex)
{
    static PoWCache cache;
    return cache;
}
constexpr size_t POW_CACHE_SIZE{16384}; // well above one headers message (2,000)
} // namespace

namespace {
void CachePoWHash(const uint256& block_id, const uint256& pow_hash) EXCLUSIVE_LOCKS_REQUIRED(g_pow_cache_mutex)
{
    if (GetPoWCache().map.emplace(block_id, pow_hash).second) {
        GetPoWCache().order.push_back(block_id);
        if (GetPoWCache().order.size() > POW_CACHE_SIZE) {
            GetPoWCache().map.erase(GetPoWCache().order.front());
            GetPoWCache().order.pop_front();
        }
    }
}
} // namespace

std::array<unsigned char, 80> GetRandomXInput(const CBlockHeader& header)
{
    DataStream header_stream;
    header_stream << header;
    const auto bytes{MakeUCharSpan(header_stream)};
    assert(bytes.size() == 80);
    std::array<unsigned char, 80> input;
    std::copy(bytes.begin(), bytes.begin() + RANDOMX_NONCE_OFFSET, input.begin());
    std::copy(bytes.begin() + 76, bytes.end(), input.begin() + RANDOMX_NONCE_OFFSET);
    std::copy(bytes.begin() + RANDOMX_NONCE_OFFSET, bytes.begin() + 76, input.begin() + RANDOMX_NONCE_OFFSET + 4);
    return input;
}

uint256 GetBlockPoWHash(const CBlockHeader& header, const Consensus::Params& params, bool use_cache)
{
    const uint256 block_id{header.GetHash()};
    if (!params.fPowRandomX) return block_id;
    if (use_cache) {
        LOCK(g_pow_cache_mutex);
        if (auto it{GetPoWCache().map.find(block_id)}; it != GetPoWCache().map.end()) return it->second;
    }
    const uint256 key{GetRandomXKey(header.nTime, params)};
    const uint256 pow_hash{RandomXHashLight(key, GetRandomXInput(header))};
    if (use_cache) {
        LOCK(g_pow_cache_mutex);
        CachePoWHash(block_id, pow_hash);
    }
    return pow_hash;
}

bool CheckBlockProofOfWork(const CBlockHeader& header, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism() || !params.fPowRandomX) {
        return CheckProofOfWork(header.GetHash(), header.nBits, params);
    }
    // Reject an invalid nBits before paying for a RandomX hash.
    if (!DeriveTarget(header.nBits, params.powLimit)) return false;
    return CheckProofOfWorkImpl(GetBlockPoWHash(header, params), header.nBits, params);
}

bool CheckHeadersProofOfWork(std::span<const CBlockHeader> headers, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism() || !params.fPowRandomX) {
        return std::ranges::all_of(headers, [&](const auto& h) { return CheckBlockProofOfWork(h, params); });
    }
    // Reject any invalid nBits before paying for RandomX.
    for (const auto& h : headers) {
        if (!DeriveTarget(h.nBits, params.powLimit)) return false;
    }
    // AURA anti-DoS: a light-mode RandomX hash costs ~30 ms and a new key's cache
    // ~0.5 s, while forging a header costs nothing. So never hash a batch whose
    // size is out of proportion to the valid work already seen in it: check the
    // headers in order, in chunks that double (1, 2, 4, ...) only while every
    // header so far was valid, and start a new chunk of one at each change of
    // RandomX key. A forger then makes us do at most about twice the hashing
    // (and at most one cache build per valid header) that its own valid proof
    // of work cost it, instead of up to 2,000 hashes and 2,000 cache builds for
    // a free message.
    std::vector<uint256> ids;
    ids.reserve(headers.size());
    for (const auto& h : headers) ids.push_back(h.GetHash());
    const unsigned threads{std::max(1u, std::thread::hardware_concurrency())};
    size_t pos{0};
    size_t chunk{1};
    while (pos < headers.size()) {
        const uint256 key{GetRandomXKey(headers[pos].nTime, params)};
        size_t end{pos + 1};
        while (end < headers.size() && end - pos < chunk && GetRandomXKey(headers[end].nTime, params) == key) ++end;
        std::vector<size_t> todo;
        {
            LOCK(g_pow_cache_mutex);
            for (size_t i{pos}; i < end; ++i) {
                if (!GetPoWCache().map.contains(ids[i])) todo.push_back(i);
            }
        }
        if (!todo.empty()) {
            std::vector<std::vector<unsigned char>> inputs;
            inputs.reserve(todo.size());
            for (size_t i : todo) {
                const auto input{GetRandomXInput(headers[i])};
                inputs.emplace_back(input.begin(), input.end());
            }
            const std::vector<uint256> hashes{RandomXHashLightBatch(key, inputs, threads)};
            LOCK(g_pow_cache_mutex);
            for (size_t j{0}; j < todo.size(); ++j) CachePoWHash(ids[todo[j]], hashes[j]);
        }
        // (A header evicted from the cache by a concurrent caller is simply hashed again.)
        for (size_t i{pos}; i < end; ++i) {
            if (!CheckProofOfWorkImpl(GetBlockPoWHash(headers[i], params), headers[i].nBits, params)) return false;
        }
        // A key change starts over at one header; otherwise grow the next chunk.
        const bool key_changes{end < headers.size() && GetRandomXKey(headers[end].nTime, params) != key};
        chunk = key_changes ? 1 : std::min<size_t>(chunk * 2, 4096);
        pos = end;
    }
    return true;
}
