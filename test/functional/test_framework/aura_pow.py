#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Independent Python version of AURA's per-block difficulty (LWMA-1), for tests."""
from .messages import uint256_from_compact

AURA_POW_LIMIT = 0x00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
AURA_TARGET_SPACING = 150
AURA_LWMA_WINDOW = 90


def compact_from_uint256(target):
    """Same as arith_uint256::GetCompact() for non-negative targets."""
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mantissa = target << (8 * (3 - size))
    else:
        mantissa = target >> (8 * (size - 3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def lwma_next_nbits(timestamps, nbits, *, T=AURA_TARGET_SPACING, N=AURA_LWMA_WINDOW, pow_limit=AURA_POW_LIMIT):
    """nBits for the block after the last one, given all block timestamps and nBits
    from genesis (index 0) to the current tip."""
    height = len(timestamps) - 1
    if height < N:
        return nbits[0]  # keep the genesis difficulty until there are N blocks of history
    k = N * (N + 1) * T // 2
    sum_target = 0
    weighted = 0
    previous = timestamps[height - N]
    for j, i in enumerate(range(height - N + 1, height + 1), start=1):
        this = max(timestamps[i], previous + 1)
        solvetime = min(6 * T, this - previous)
        previous = this
        weighted += solvetime * j
        sum_target += uint256_from_compact(nbits[i]) // (k * N)
    next_target = max(min(sum_target * weighted, pow_limit), 1)
    return compact_from_uint256(next_target)
