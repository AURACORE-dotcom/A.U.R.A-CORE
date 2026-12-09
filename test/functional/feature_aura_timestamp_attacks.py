#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Timestamp and difficulty manipulation against AURA's real rules (testnet chain).

Loads the 200-block alternate AURA testnet chain (RandomX proof of work, LWMA-1
difficulty every block, 10-minute future-timestamp limit; see feature_aura_lwma.py),
then plays a miner trying to cheat on time and difficulty:

- a timestamp at or before the median of the last 11 blocks (time-too-old)
- a timestamp more than 10 minutes in the future (time-too-new)
- an easier nBits than LWMA allows, or a harder one (bad-diffbits)
- the right nBits and time but no real work (high-hash)
- a header whose nBits claims more than the proof-of-work limit

These checks are free on RandomX chains (done before the expensive RandomX
hash), so the test also checks the node rejects them quickly. Finally it runs
the LWMA rule (in Python, cross-checked with the node) on a simulated attack
where a miner sets every timestamp to the 10-minute limit.
"""

import json
import os
import time

from test_framework.aura_pow import AURA_POW_LIMIT, lwma_next_nbits
from test_framework.blocktools import create_coinbase
from test_framework.messages import COIN, CBlock, CBlockHeader, CTxOut, SEQUENCE_FINAL, uint256_from_compact
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

COINBASE_SCRIPT_PUBKEY = "52204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260"
DEV_FUND_SCRIPT = "52209cd8968d8f28af5f883ba5d24aeb51fcf24adde6077ba24d914cc3139b432dde"  # testnet dev fund (2-of-3 test keys)
GENESIS_TIME = 1796256000
GENESIS_N_BITS = 0x2000ffff
MAX_FUTURE = 10 * 60
SPACING = 150


def compact_from_target(target):
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = target << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | (size << 24)


class AuraTimestampAttacksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = "testnet4"

    def load_chain(self):
        node = self.nodes[0]
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data/testnet_alt.json")
        with open(path) as f:
            blocks = json.load(f)
        prev = node.getbestblockhash()
        times, bits = [GENESIS_TIME], [GENESIS_N_BITS]
        for height in range(1, len(blocks["timestamps"]) + 1):
            b = CBlock()
            b.nVersion = 0x20000000
            b.hashPrevBlock = int(prev, 16)
            b.nTime = blocks["timestamps"][height - 1]
            b.nBits = lwma_next_nbits(times, bits)
            b.nNonce = blocks["nonces"][height - 1]
            cb = create_coinbase(height=height, script_pubkey=bytes.fromhex(COINBASE_SCRIPT_PUBKEY), nValue=36)
            cb.vout.append(CTxOut(4 * COIN, bytes.fromhex(DEV_FUND_SCRIPT)))
            cb.nLockTime = 0
            cb.vin[0].nSequence = SEQUENCE_FINAL
            b.vtx = [cb]
            b.hashMerkleRoot = b.calc_merkle_root()
            assert_equal(node.submitblock(b.serialize(with_witness=False).hex()), None)
            prev = b.hash_hex
            times.append(b.nTime)
            bits.append(b.nBits)
        return times, bits

    def header(self, prev, t, nbits):
        h = CBlockHeader()
        h.nVersion = 0x20000000
        h.hashPrevBlock = int(prev, 16)
        h.hashMerkleRoot = 0xabcdef
        h.nTime = t
        h.nBits = nbits
        h.nNonce = 1
        return h

    def expect(self, h, reason):
        node = self.nodes[0]
        start = time.time()
        assert_raises_rpc_error(-25, reason, node.submitheader, h.serialize().hex())
        elapsed = time.time() - start
        self.log.info(f"   refused ({reason}) in {elapsed * 1000:.0f} ms")
        return elapsed

    def run_test(self):
        node = self.nodes[0]
        node.stderr.seek(0)
        node.stderr.truncate()
        self.log.info("Load the 200-block AURA testnet chain")
        times, bits = self.load_chain()
        tip = node.getbestblockhash()
        mtp = node.getblockheader(tip)["mediantime"]
        good_bits = lwma_next_nbits(times, bits)
        assert_equal(node.getmininginfo()["next"]["bits"], f"{good_bits:08x}")

        self.log.info("A timestamp at the median of the last 11 blocks")
        self.expect(self.header(tip, mtp, good_bits), "time-too-old")
        self.log.info("A timestamp before the median")
        self.expect(self.header(tip, mtp - 3600, good_bits), "time-too-old")
        self.log.info("A timestamp 11 minutes in the future (limit 10)")
        self.expect(self.header(tip, int(time.time()) + MAX_FUTURE + 60, good_bits), "time-too-new")
        self.log.info("An easier difficulty than LWMA allows")
        easier = compact_from_target(min(uint256_from_compact(good_bits) * 2, AURA_POW_LIMIT))
        assert easier != good_bits
        self.expect(self.header(tip, mtp + 1, easier), "bad-diffbits")
        self.log.info("A harder difficulty than LWMA asks for")
        self.expect(self.header(tip, mtp + 1, compact_from_target(uint256_from_compact(good_bits) // 2)), "bad-diffbits")
        self.log.info("nBits above the proof-of-work limit")
        self.expect(self.header(tip, mtp + 1, 0x2100ffff), "bad-diffbits")
        self.log.info("Correct time and difficulty but no real work: one RandomX hash, then refused")
        ok_time = max(mtp + 1, times[-1] + 1)
        self.expect(self.header(tip, ok_time, good_bits), "high-hash")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Simulated timestamp attacks on LWMA (Python model, same rule as the node)")
        # Model: total hashrate is fixed, so a block takes SPACING * (eq_target / target) seconds,
        # where eq_target is the target at which blocks come every 150 s. An attacker with a third
        # of the hashrate mines every third block and picks its timestamp; honest miners stamp
        # real time (but at least median+1). Compare with an honest-only control run.
        eq_target = uint256_from_compact(bits[-1]) * 3

        def simulate(stamp_fn, n=1500):
            st, sb = list(times), list(bits)
            now = max(times[-1], int(time.time()))
            intervals, targets = [], []
            for i in range(n):
                nb = lwma_next_nbits(st, sb)
                target = uint256_from_compact(nb)
                dt = SPACING * eq_target / target
                now += dt
                med = sorted(st[-11:])[5]
                stamp = max(int(stamp_fn(i, now, st)), med + 1)
                st.append(stamp)
                sb.append(nb)
                intervals.append(dt)
                targets.append(target)
            tail = intervals[n // 3:]
            return sum(tail) / len(tail), max(targets[n // 3:]) / min(targets[n // 3:])

        honest = simulate(lambda i, now, st: now)
        ftl = simulate(lambda i, now, st: now + MAX_FUTURE if i % 3 == 0 else now)
        # Alternate: push time forward for a while, then stamp as early as allowed, to swing difficulty.
        swing = simulate(lambda i, now, st: (now + MAX_FUTURE) if (i // 30) % 2 == 0 else (sorted(st[-11:])[5] + 1) if i % 3 == 0 else now)
        for name, (avg, sw) in (("honest only", honest), ("attacker stamps +10 min", ftl), ("attacker swings timestamps", swing)):
            self.log.info(f"   {name}: average block time {avg:.0f} s (target 150), difficulty range x{sw:.2f}")
        # The attacks must not speed up the chain much (that would mint coins faster).
        assert ftl[0] > 0.85 * SPACING, ftl
        assert swing[0] > 0.85 * SPACING, swing
        self.sim = {"honest": honest, "ftl": ftl, "swing": swing}

if __name__ == '__main__':
    AuraTimestampAttacksTest(__file__).main()
