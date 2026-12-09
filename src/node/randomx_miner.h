// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_RANDOMX_MINER_H
#define BITCOIN_NODE_RANDOMX_MINER_H

#include <consensus/params.h>

#include <cstdint>
#include <functional>

class CBlockHeader;

namespace node {

enum class RandomXMineResult {
    FOUND,       //!< header.nNonce now satisfies the RandomX proof of work
    EXHAUSTED,   //!< no nonce up to UINT32_MAX - 1 worked; header.nNonce is UINT32_MAX
    OUT_OF_TRIES,
    INTERRUPTED,
};

/**
 * Search header.nNonce, starting at its current value, for a RandomX proof of
 * work that meets header.nBits. Decrements max_tries by the hashes tried.
 *
 * Easy targets (under ~4,000 expected hashes, such as regtest) use light mode
 * on one thread. Harder targets build the 2 GiB RandomX dataset once per key
 * (kept for later calls) and mine on every CPU core, falling back to light
 * mode if the memory is not available. `threads` limits the mining threads
 * (0 = one per CPU core).
 */
RandomXMineResult MineRandomX(CBlockHeader& header, const Consensus::Params& params, uint64_t& max_tries,
                              const std::function<bool()>& interrupted, unsigned threads = 0);

} // namespace node

#endif // BITCOIN_NODE_RANDOMX_MINER_H
