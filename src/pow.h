// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <consensus/params.h>

#include <array>
#include <cstdint>
#include <span>

class CBlockHeader;
class CBlockIndex;
class uint256;
class arith_uint256;

/**
 * Convert nBits value to target.
 *
 * @param[in] nBits     compact representation of the target
 * @param[in] pow_limit PoW limit (consensus parameter)
 *
 * @return              the proof-of-work target or nullopt if the nBits value
 *                      is invalid (due to overflow or exceeding pow_limit)
 */
std::optional<arith_uint256> DeriveTarget(unsigned int nBits, uint256 pow_limit);

/** AURA per-block difficulty (LWMA-1); used when params.nLwmaWindow > 0. */
unsigned int LwmaCalculateNextWorkRequired(const CBlockIndex* pindexLast, const Consensus::Params& params);
unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/** AURA: the RandomX key for a header with timestamp block_time: SHA256d("AURA/RandomX/Epoch/<n>"). */
uint256 GetRandomXKey(uint32_t block_time, const Consensus::Params& params);

/**
 * AURA: where the nonce sits in the RandomX input. xmrig and other
 * Monero-style RandomX miners write a 4-byte nonce at byte 39 of the job blob,
 * so the RandomX input is the 80-byte header with its nonce moved there.
 */
static constexpr size_t RANDOMX_NONCE_OFFSET{39};

/**
 * AURA: the 80-byte RandomX input for a header: bytes 0-38 of its
 * serialization, then nNonce (little-endian), then bytes 39-75. The block's
 * own serialization and id are unchanged.
 */
std::array<unsigned char, 80> GetRandomXInput(const CBlockHeader& header);

/**
 * The hash a header's proof of work is judged by: RandomX on chains with
 * fPowRandomX, else the block id (SHA256d). RandomX results are cached by
 * block id unless use_cache is false (miners grinding nonces).
 */
uint256 GetBlockPoWHash(const CBlockHeader& header, const Consensus::Params& params, bool use_cache = true);

/**
 * Check several headers' proof of work (all must pass). On RandomX chains the
 * headers not already cached are hashed in parallel on all CPU cores, in order,
 * in chunks that only grow while every header so far was valid (anti-DoS: a
 * forged batch costs at most about as much hashing as its valid prefix).
 */
bool CheckHeadersProofOfWork(std::span<const CBlockHeader> headers, const Consensus::Params& params);

/** Check a header's proof of work against its nBits, with the chain's PoW hash. */
bool CheckBlockProofOfWork(const CBlockHeader& header, const Consensus::Params& params);

/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

#endif // BITCOIN_POW_H
