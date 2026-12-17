// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/randomx_miner.h>

#include <arith_uint256.h>
#include <pow.h>
#include <primitives/block.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/log.h>

#include <randomx.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <string>
#include <limits>
#include <memory>
#include <thread>
#include <vector>

namespace node {
namespace {

/** The 2 GiB RandomX dataset for one key, kept between calls. */
struct FullDataset {
    uint256 key;
    randomx_flags flags{RANDOMX_FLAG_DEFAULT};
    randomx_dataset* dataset{nullptr};

    FullDataset() = default;
    FullDataset(const FullDataset&) = delete;
    FullDataset& operator=(const FullDataset&) = delete;
    ~FullDataset()
    {
        if (dataset) randomx_release_dataset(dataset);
    }
};

Mutex g_dataset_mutex;
std::unique_ptr<FullDataset> g_dataset GUARDED_BY(g_dataset_mutex);

/**
 * Whether there is room for the 2 GiB dataset. On Linux the allocation itself
 * almost always succeeds (memory overcommit), and filling it on a small server
 * would get the whole node killed by the out-of-memory killer, so check the
 * memory the kernel says is available first. Elsewhere, trust the allocation.
 */
bool EnoughMemoryForDataset()
{
#ifdef __linux__
    std::ifstream meminfo{"/proc/meminfo"};
    std::string name;
    unsigned long long kib{0};
    std::string unit;
    while (meminfo >> name >> kib) {
        std::getline(meminfo, unit);
        if (name == "MemAvailable:") {
            // Dataset (2080 MiB) plus 512 MiB headroom for the node itself.
            return kib >= (2080ULL + 512ULL) * 1024ULL;
        }
    }
#endif
    return true;
}

unsigned MinerThreads()
{
    return std::max(1u, std::thread::hardware_concurrency());
}

std::unique_ptr<FullDataset> BuildDataset(const uint256& key)
{
    if (!EnoughMemoryForDataset()) return nullptr;
    auto ds{std::make_unique<FullDataset>()};
    ds->key = key;
    const randomx_flags base{static_cast<randomx_flags>(randomx_get_flags() & ~RANDOMX_FLAG_FULL_MEM)};
    randomx_cache* cache{randomx_alloc_cache(base)};
    if (!cache) cache = randomx_alloc_cache(RANDOMX_FLAG_DEFAULT);
    if (!cache) return nullptr;
    randomx_init_cache(cache, key.data(), key.size());

    ds->flags = static_cast<randomx_flags>(base | RANDOMX_FLAG_FULL_MEM);
    ds->dataset = randomx_alloc_dataset(ds->flags);
    if (!ds->dataset) {
        randomx_release_cache(cache);
        return nullptr;
    }
    LogInfo("RandomX: building the mining dataset (2 GiB) for a new key, this takes a moment\n");
    const unsigned long items{randomx_dataset_item_count()};
    const unsigned threads{MinerThreads()};
    std::vector<std::thread> workers;
    for (unsigned t{0}; t < threads; ++t) {
        const unsigned long start{items * t / threads};
        const unsigned long end{items * (t + 1) / threads};
        workers.emplace_back([&ds, cache, start, end] { randomx_init_dataset(ds->dataset, cache, start, end - start); });
    }
    for (auto& w : workers) w.join();
    randomx_release_cache(cache);
    return ds;
}

RandomXMineResult MineLight(CBlockHeader& header, const Consensus::Params& params, uint64_t& max_tries,
                            const std::function<bool()>& interrupted)
{
    while (true) {
        if (max_tries == 0) return RandomXMineResult::OUT_OF_TRIES;
        if (interrupted()) return RandomXMineResult::INTERRUPTED;
        if (header.nNonce == std::numeric_limits<uint32_t>::max()) return RandomXMineResult::EXHAUSTED;
        if (CheckProofOfWorkImpl(GetBlockPoWHash(header, params, /*use_cache=*/false), header.nBits, params)) {
            return RandomXMineResult::FOUND;
        }
        ++header.nNonce;
        --max_tries;
    }
}

} // namespace

RandomXMineResult MineRandomX(CBlockHeader& header, const Consensus::Params& params, uint64_t& max_tries,
                              const std::function<bool()>& interrupted, unsigned threads)
{
    const unsigned n_threads{threads ? threads : MinerThreads()};
    const auto target{DeriveTarget(header.nBits, params.powLimit)};
    if (!target) return MineLight(header, params, max_tries, interrupted); // fails the same way validation does

    // Light mode is about 30x slower per hash but needs no 2 GiB dataset.
    const arith_uint256 expected_hashes{~arith_uint256{} / (*target + 1)};
    if (expected_hashes < 4096) return MineLight(header, params, max_tries, interrupted);

    const uint256 key{GetRandomXKey(header.nTime, params)};
    LOCK(g_dataset_mutex);
    if (!g_dataset || g_dataset->key != key) {
        g_dataset.reset();
        g_dataset = BuildDataset(key);
        if (!g_dataset) {
            LogWarning("RandomX: not enough memory for the mining dataset, mining in light mode\n");
            return MineLight(header, params, max_tries, interrupted);
        }
    }

    const auto rx_input{GetRandomXInput(header)};
    const std::vector<unsigned char> blob(rx_input.begin(), rx_input.end());
    constexpr size_t NONCE_OFFSET{RANDOMX_NONCE_OFFSET};

    constexpr uint64_t BATCH{64};
    const uint64_t first_nonce{header.nNonce};
    const uint64_t last_nonce{std::numeric_limits<uint32_t>::max()}; // exclusive, as in the SHA256d miner
    std::atomic<uint64_t> next_nonce{first_nonce};
    std::atomic<uint64_t> tries{0};
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> found_nonce{std::numeric_limits<uint64_t>::max()};
    const uint64_t tries_limit{max_tries};

    auto worker = [&]() {
        randomx_vm* vm{randomx_create_vm(g_dataset->flags, nullptr, g_dataset->dataset)};
        if (!vm) vm = randomx_create_vm(RANDOMX_FLAG_FULL_MEM, nullptr, g_dataset->dataset);
        if (!vm) {
            stop = true;
            return;
        }
        std::vector<unsigned char> input{blob};
        while (!stop) {
            const uint64_t begin{next_nonce.fetch_add(BATCH)};
            if (begin >= last_nonce) break;
            const uint64_t end{std::min(begin + BATCH, last_nonce)};
            for (uint64_t nonce{begin}; nonce < end && !stop; ++nonce) {
                if (tries.fetch_add(1) >= tries_limit) {
                    stop = true;
                    break;
                }
                const uint32_t n{static_cast<uint32_t>(nonce)};
                input[NONCE_OFFSET + 0] = n & 0xff;
                input[NONCE_OFFSET + 1] = (n >> 8) & 0xff;
                input[NONCE_OFFSET + 2] = (n >> 16) & 0xff;
                input[NONCE_OFFSET + 3] = (n >> 24) & 0xff;
                uint256 hash;
                randomx_calculate_hash(vm, input.data(), input.size(), hash.begin());
                if (UintToArith256(hash) <= *target) {
                    uint64_t none{std::numeric_limits<uint64_t>::max()};
                    // If two threads win at once, keep the lower nonce.
                    while (nonce < none && !found_nonce.compare_exchange_weak(none, nonce)) {}
                    stop = true;
                    break;
                }
            }
            if (interrupted()) stop = true;
        }
        randomx_destroy_vm(vm);
    };

    std::vector<std::thread> workers;
    for (unsigned t{0}; t < n_threads; ++t) workers.emplace_back(worker);
    for (auto& w : workers) w.join();

    const uint64_t used{std::min(tries.load(), tries_limit)};
    max_tries -= used;
    if (found_nonce != std::numeric_limits<uint64_t>::max()) {
        header.nNonce = static_cast<uint32_t>(found_nonce.load());
        return RandomXMineResult::FOUND;
    }
    if (interrupted()) {
        // Every nonce below next_nonce was handed to a thread, so resume from there if this
        // same header is mined again (the caller keeps it when its template didn't change).
        header.nNonce = static_cast<uint32_t>(std::min<uint64_t>(next_nonce.load(), last_nonce));
        return RandomXMineResult::INTERRUPTED;
    }
    if (next_nonce >= last_nonce) {
        header.nNonce = std::numeric_limits<uint32_t>::max();
        return RandomXMineResult::EXHAUSTED;
    }
    return RandomXMineResult::OUT_OF_TRIES;
}

} // namespace node
