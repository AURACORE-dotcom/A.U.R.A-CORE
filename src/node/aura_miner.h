// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_AURA_MINER_H
#define BITCOIN_NODE_AURA_MINER_H

#include <script/script.h>
#include <sync.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

class ChainstateManager;

namespace node {
class BlockTemplateManager;

/** Default -minethreads: 0 means one thread per CPU core. */
static constexpr unsigned DEFAULT_MINE_THREADS{0};
/** A block template is rebuilt at least this often, to pick up new transactions and a fresh time. */
static constexpr int MINER_TEMPLATE_REFRESH_SECONDS{30};

struct BackgroundMinerStatus {
    bool running{false};
    unsigned threads{0};
    std::string address;
    double hashrate{0};        //!< hashes per second over the last template
    uint64_t hashes{0};        //!< hashes tried since started
    uint64_t blocks_found{0};  //!< blocks found and accepted since started
};

/**
 * AURA's built-in CPU miner (-mineaddress, or the setmining RPC). It mines
 * the node's own block templates (quantum-safe coinbase to `address`, with the
 * dev-fund output when the chain requires it) on a background thread, using
 * the RandomX dataset on AURA mainnet and testnet, and submits blocks it finds
 * to the node. A new template is started when the tip changes, and at least
 * every MINER_TEMPLATE_REFRESH_SECONDS.
 */
class BackgroundMiner
{
public:
    BackgroundMiner(ChainstateManager& chainman, BlockTemplateManager& templates);
    ~BackgroundMiner();

    /** Start mining to `script` (stopping any earlier run). threads 0 = one per core. */
    void Start(const CScript& script, const std::string& address, unsigned threads) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_control_mutex);
    void Stop() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !m_control_mutex);
    BackgroundMinerStatus Status() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    void Loop(CScript script, unsigned threads) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void StopLocked() EXCLUSIVE_LOCKS_REQUIRED(m_control_mutex, !m_mutex);

    ChainstateManager& m_chainman;
    BlockTemplateManager& m_templates;

    Mutex m_control_mutex; //!< serializes Start and Stop
    std::thread m_thread GUARDED_BY(m_control_mutex);
    std::atomic<bool> m_stop{false};

    mutable Mutex m_mutex;
    BackgroundMinerStatus m_status GUARDED_BY(m_mutex);
};

} // namespace node

#endif // BITCOIN_NODE_AURA_MINER_H
