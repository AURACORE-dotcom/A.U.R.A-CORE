// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/aura_miner.h>

#include <chain.h>
#include <consensus/merkle.h>
#include <node/block_template_manager.h>
#include <node/miner.h>
#include <node/randomx_miner.h>
#include <pow.h>
#include <primitives/block.h>
#include <util/log.h>
#include <util/signalinterrupt.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>

#include <chrono>
#include <limits>
#include <memory>
#include <optional>

namespace node {

BackgroundMiner::BackgroundMiner(ChainstateManager& chainman, BlockTemplateManager& templates)
    : m_chainman{chainman}, m_templates{templates} {}

BackgroundMiner::~BackgroundMiner()
{
    Stop();
}

void BackgroundMiner::Start(const CScript& script, const std::string& address, unsigned threads)
{
    LOCK(m_control_mutex);
    StopLocked();
    {
        LOCK(m_mutex);
        m_status = BackgroundMinerStatus{};
        m_status.running = true;
        m_status.threads = threads ? threads : std::max(1u, std::thread::hardware_concurrency());
        m_status.address = address;
    }
    m_stop = false;
    m_thread = std::thread{&util::TraceThread, "auraminer", [this, script, threads] { Loop(script, threads); }};
}

void BackgroundMiner::Stop()
{
    LOCK(m_control_mutex);
    StopLocked();
}

void BackgroundMiner::StopLocked()
{
    m_stop = true;
    if (m_thread.joinable()) m_thread.join();
    LOCK(m_mutex);
    m_status.running = false;
    m_status.hashrate = 0;
}

BackgroundMinerStatus BackgroundMiner::Status() const
{
    LOCK(m_mutex);
    return m_status;
}

void BackgroundMiner::Loop(CScript script, unsigned threads)
{
    const Consensus::Params& consensus{m_chainman.GetConsensus()};
    LogInfo("AURA miner: started with %u thread(s)\n", WITH_LOCK(m_mutex, return m_status.threads));
    // The header we last mined without finding a block. A fresh template can come out
    // identical (same parent, transactions and timestamp, e.g. while our clock is behind the
    // median time past, which pins nTime); continue from its nonce instead of hashing the
    // same nonces again.
    std::optional<CBlockHeader> last_unsolved;
    while (!m_stop && !bool(m_chainman.m_interrupt)) {
        // Don't mine on an old tip while catching up with headers we already know about.
        const bool syncing{WITH_LOCK(::cs_main, return m_chainman.m_best_header && m_chainman.m_best_header->nChainWork > m_chainman.ActiveChain().Tip()->nChainWork)};
        if (syncing) {
            for (int i{0}; i < 10 && !m_stop; ++i) UninterruptibleSleep(std::chrono::milliseconds{100});
            continue;
        }

        CBlock block;
        try {
            block = m_templates.CreateNewTemplate({.coinbase_output_script = script})->block;
        } catch (const std::exception& e) {
            LogWarning("AURA miner: could not create a block template: %s\n", e.what());
            for (int i{0}; i < 50 && !m_stop; ++i) UninterruptibleSleep(std::chrono::milliseconds{100});
            continue;
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        if (last_unsolved && last_unsolved->nNonce < std::numeric_limits<uint32_t>::max()) {
            CBlockHeader same{static_cast<const CBlockHeader&>(block)};
            same.nNonce = last_unsolved->nNonce;
            if (same.GetHash() == last_unsolved->GetHash()) block.nNonce = last_unsolved->nNonce;
        }

        const uint256 prev{block.hashPrevBlock};
        const auto start{SteadyClock::now()};
        std::atomic<int64_t> last_check_ms{0};
        std::atomic<bool> stale{false};
        auto interrupted = [&]() -> bool {
            if (m_stop || bool(m_chainman.m_interrupt) || stale) return true;
            const int64_t now_ms{Ticks<std::chrono::milliseconds>(SteadyClock::now() - start)};
            int64_t last{last_check_ms.load()};
            if (now_ms - last < 250 || !last_check_ms.compare_exchange_strong(last, now_ms)) return false;
            if (now_ms > MINER_TEMPLATE_REFRESH_SECONDS * 1000 ||
                WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Tip()->GetBlockHash()) != prev) {
                stale = true;
            }
            return stale;
        };

        constexpr uint64_t ALL_TRIES{std::numeric_limits<uint64_t>::max()};
        uint64_t tries_left{ALL_TRIES};
        bool found{false};
        if (consensus.fPowRandomX) {
            found = MineRandomX(block, consensus, tries_left, interrupted, threads) == RandomXMineResult::FOUND;
        } else {
            // SHA256d chains (signet, regtest): one thread is plenty.
            while (block.nNonce < std::numeric_limits<uint32_t>::max() && !interrupted()) {
                --tries_left;
                if (CheckProofOfWork(block.GetHash(), block.nBits, consensus)) {
                    found = true;
                    break;
                }
                ++block.nNonce;
            }
        }
        const uint64_t used{ALL_TRIES - tries_left};
        const double secs{std::chrono::duration<double>(SteadyClock::now() - start).count()};
        {
            LOCK(m_mutex);
            m_status.hashes += used;
            if (secs > 0.5) m_status.hashrate = used / secs;
        }
        if (!found || m_stop) {
            last_unsolved = static_cast<const CBlockHeader&>(block);
            continue;
        }
        last_unsolved.reset();

        auto shared_block{std::make_shared<const CBlock>(std::move(block))};
        bool new_block{false};
        if (m_chainman.ProcessNewBlock(shared_block, /*force_processing=*/true, /*min_pow_checked=*/true, &new_block) && new_block) {
            const int height{WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(shared_block->GetHash())->nHeight)};
            LogInfo("AURA miner: found block %s at height %d\n", shared_block->GetHash().ToString(), height);
            LOCK(m_mutex);
            ++m_status.blocks_found;
        } else {
            LogWarning("AURA miner: block %s was not accepted\n", shared_block->GetHash().ToString());
        }
    }
    LogInfo("AURA miner: stopped\n");
}

} // namespace node
