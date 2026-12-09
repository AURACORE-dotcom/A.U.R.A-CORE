// Copyright (c) 2026 The AURA developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RANDOMX_HASH_H
#define BITCOIN_RANDOMX_HASH_H

#include <uint256.h>

#include <span>
#include <vector>

/**
 * RandomX hash of `input` under `key`, in light (verification) mode.
 *
 * Light mode needs a 256 MiB cache per key, which takes about a second to
 * build. The two most recently used keys are kept, so a key change at an
 * epoch boundary does not rebuild caches back and forth. Thread-safe; calls
 * are serialized. Throws std::runtime_error if memory cannot be allocated.
 */
uint256 RandomXHashLight(std::span<const unsigned char> key, std::span<const unsigned char> input);

/**
 * RandomX hashes of several inputs under one key, in light mode, spread over up
 * to `threads` threads (each with its own virtual machine on the shared cache).
 * Same results as calling RandomXHashLight() for each input.
 */
std::vector<uint256> RandomXHashLightBatch(std::span<const unsigned char> key,
                                           std::span<const std::vector<unsigned char>> inputs,
                                           unsigned threads);

/** The RandomX flags recommended for this CPU (JIT, hardware AES, Argon2 SIMD). */
int RandomXRecommendedFlags();

#endif // BITCOIN_RANDOMX_HASH_H
