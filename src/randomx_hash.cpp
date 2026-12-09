// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <randomx_hash.h>

#include <sync.h>

#include <randomx.h>

#include <algorithm>
#include <atomic>
#include <deque>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

struct LightContext {
    std::vector<unsigned char> key;
    randomx_cache* cache{nullptr};
    randomx_vm* vm{nullptr};
    randomx_flags flags{RANDOMX_FLAG_DEFAULT}; //!< flags the cache and vm were made with

    LightContext() = default;
    LightContext(const LightContext&) = delete;
    LightContext& operator=(const LightContext&) = delete;
    ~LightContext()
    {
        if (vm) randomx_destroy_vm(vm);
        if (cache) randomx_release_cache(cache);
    }
};

Mutex g_light_mutex;
//! Most recently used first. At most MAX_LIGHT_CONTEXTS entries.
std::deque<std::unique_ptr<LightContext>> g_light_contexts GUARDED_BY(g_light_mutex);
constexpr size_t MAX_LIGHT_CONTEXTS{2};

randomx_flags LightFlags()
{
    // Light mode never uses the 2 GiB dataset.
    return static_cast<randomx_flags>(randomx_get_flags() & ~RANDOMX_FLAG_FULL_MEM);
}

std::unique_ptr<LightContext> MakeLightContext(std::span<const unsigned char> key)
{
    auto ctx{std::make_unique<LightContext>()};
    ctx->key.assign(key.begin(), key.end());
    randomx_flags flags{LightFlags()};
    ctx->cache = randomx_alloc_cache(flags);
    if (!ctx->cache) {
        // JIT or large pages can be unavailable (for example under a strict W^X policy).
        flags = RANDOMX_FLAG_DEFAULT;
        ctx->cache = randomx_alloc_cache(flags);
    }
    if (!ctx->cache) throw std::runtime_error("RandomX: cannot allocate cache");
    randomx_init_cache(ctx->cache, ctx->key.data(), ctx->key.size());
    ctx->vm = randomx_create_vm(flags, ctx->cache, nullptr);
    if (!ctx->vm) {
        flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_JIT);
        ctx->vm = randomx_create_vm(flags, ctx->cache, nullptr);
    }
    ctx->flags = flags;
    if (!ctx->vm) throw std::runtime_error("RandomX: cannot create virtual machine");
    return ctx;
}

} // namespace

namespace {
//! The context for `key`, made the most recent; built if needed.
LightContext& UseLightContext(std::span<const unsigned char> key) EXCLUSIVE_LOCKS_REQUIRED(g_light_mutex)
{
    auto it{g_light_contexts.begin()};
    for (; it != g_light_contexts.end(); ++it) {
        if (std::ranges::equal((*it)->key, key)) break;
    }
    if (it == g_light_contexts.end()) {
        g_light_contexts.push_front(MakeLightContext(key));
        while (g_light_contexts.size() > MAX_LIGHT_CONTEXTS) g_light_contexts.pop_back();
    } else if (it != g_light_contexts.begin()) {
        auto ctx{std::move(*it)};
        g_light_contexts.erase(it);
        g_light_contexts.push_front(std::move(ctx));
    }
    return *g_light_contexts.front();
}
} // namespace

uint256 RandomXHashLight(std::span<const unsigned char> key, std::span<const unsigned char> input)
{
    LOCK(g_light_mutex);
    LightContext& ctx{UseLightContext(key)};
    uint256 result;
    randomx_calculate_hash(ctx.vm, input.data(), input.size(), result.begin());
    return result;
}

std::vector<uint256> RandomXHashLightBatch(std::span<const unsigned char> key,
                                           std::span<const std::vector<unsigned char>> inputs,
                                           unsigned threads)
{
    std::vector<uint256> results(inputs.size());
    if (inputs.empty()) return results;
    LOCK(g_light_mutex); // keeps the cache alive while the workers use it
    LightContext& ctx{UseLightContext(key)};
    threads = std::clamp<unsigned>(threads, 1, inputs.size());
    if (threads == 1) {
        for (size_t i{0}; i < inputs.size(); ++i) {
            randomx_calculate_hash(ctx.vm, inputs[i].data(), inputs[i].size(), results[i].begin());
        }
        return results;
    }
    // The cache is read-only once built, so several virtual machines can share it.
    std::atomic<size_t> next{0};
    auto worker = [&](randomx_vm* vm) {
        for (size_t i{next++}; i < inputs.size(); i = next++) {
            randomx_calculate_hash(vm, inputs[i].data(), inputs[i].size(), results[i].begin());
        }
    };
    std::vector<std::thread> pool;
    std::vector<randomx_vm*> vms;
    for (unsigned t{1}; t < threads; ++t) {
        randomx_vm* vm{randomx_create_vm(ctx.flags, ctx.cache, nullptr)};
        if (!vm) break; // fewer threads is fine; the calling thread always works
        vms.push_back(vm);
        pool.emplace_back(worker, vm);
    }
    worker(ctx.vm);
    for (auto& t : pool) t.join();
    for (randomx_vm* vm : vms) randomx_destroy_vm(vm);
    return results;
}

int RandomXRecommendedFlags()
{
    return randomx_get_flags();
}
