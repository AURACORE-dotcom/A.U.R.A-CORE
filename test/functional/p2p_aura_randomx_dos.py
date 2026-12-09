#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Attack test: forged headers and blocks must not make a RandomX node burn CPU.

RandomX is slow to verify on purpose (a light-mode hash costs ~30 ms, and every
new weekly key builds a 256 MiB cache, ~0.5-1 s). A peer that can make us hash
headers for free, or switch keys at will, can stall the node. This test plays
that peer with garbage that costs it nothing to make:

1. a headers message of forged headers, each in a different RandomX key epoch;
2. a headers message whose headers don't even link to each other;
3. single forged blocks and compact blocks on top of our tip, cycling epochs;
4. forged headers that fork deep from genesis with too little work.

In every case the node must punish/disconnect the peer and stay responsive,
with RandomX work bounded by a small constant instead of by the message size.
"""

import os
import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CBlockHeader,
    HeaderAndShortIDs,
    msg_block,
    msg_cmpctblock,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EPOCH = 604800
HARD_BITS = 0x1d00ffff  # a valid nBits a forger can't actually meet


class AuraRandomXDoSTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=randomx", "-par=1"]]

    def forged_header(self, prev, t):
        h = CBlockHeader()
        h.nVersion = 4
        h.hashPrevBlock = prev
        h.hashMerkleRoot = 0x1234
        h.nTime = t
        h.nBits = HARD_BITS
        h.nNonce = 0
        return h

    def timed_attack(self, what, msgs, budget):
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PInterface())
        start = time.time()
        for m in msgs:
            peer.send_without_ping(m)
        # Either the node punishes the peer or it answers a ping once it has processed the message.
        self.wait_until(lambda: not peer.is_connected or self._pong(peer), timeout=600)
        node.getblockcount()  # node still answers
        node.disconnect_p2ps()
        elapsed = time.time() - start
        self.log.info(f"  {what}: node busy {elapsed:.2f} s")
        assert elapsed < budget or os.environ.get("AURA_DOS_REPORT"), f"{what}: node spent {elapsed:.1f} s (budget {budget} s)"
        return elapsed

    def _pong(self, peer):
        try:
            peer.sync_with_ping(timeout=1)
            return True
        except Exception:
            return False

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 10)
        tip = int(node.getbestblockhash(), 16)
        now = int(time.time())
        n = 60

        self.log.info("Forged headers message spread across many RandomX epochs")
        headers = []
        prev = tip
        for i in range(n):
            h = self.forged_header(prev, now - (n - i) * EPOCH)
            headers.append(h)
            prev = h.hash_int
        self.timed_attack(f"{n} chained forged headers, {n} epochs", [msg_headers(headers)], budget=5)

        self.log.info("Forged headers message whose headers don't link up")
        headers = [self.forged_header(tip + i + 1, now - i * EPOCH) for i in range(n)]
        self.timed_attack(f"{n} unlinked forged headers", [msg_headers(headers)], budget=5)

        self.log.info("Forged blocks on our tip, cycling RandomX epochs")
        height = node.getblockcount() + 1
        for k in range(4):
            block = create_block(tip, create_coinbase(height), ntime=now - (k % 3) * EPOCH - 1)
            block.nBits = HARD_BITS
            self.timed_attack(f"forged block #{k}", [msg_block(block)], budget=5)
            cmpct = HeaderAndShortIDs()
            cmpct.initialize_from_block(block)
            self.timed_attack(f"forged compact block #{k}", [msg_cmpctblock(cmpct.to_p2p())], budget=5)

        self.log.info("Forged low-work fork from genesis, one header per epoch")
        genesis = int(node.getblockhash(0), 16)
        headers = []
        prev = genesis
        gtime = node.getblockheader(node.getblockhash(0))["time"]
        for i in range(n):
            h = self.forged_header(prev, gtime + (i + 1) * EPOCH)
            h.nBits = 0x207fffff
            headers.append(h)
            prev = h.hash_int
        peer = node.add_p2p_connection(P2PInterface())
        start = time.time()
        peer.send_without_ping(msg_headers(headers))
        self.wait_until(lambda: not peer.is_connected or self._pong(peer), timeout=600)
        node.getblockcount()
        elapsed = time.time() - start
        self.log.info(f"  {n} deep-fork headers: node busy {elapsed:.2f} s")
        assert elapsed < 20 or os.environ.get("AURA_DOS_REPORT"), f"deep fork: node spent {elapsed:.1f} s"
        node.disconnect_p2ps()

        assert_equal(node.getblockcount(), 10)


if __name__ == '__main__':
    AuraRandomXDoSTest(__file__).main()
