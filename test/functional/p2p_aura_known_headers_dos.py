#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Attack test: replayed or half-known headers must not make a RandomX node hash.

RandomX costs ~30 ms per light-mode hash and ~0.5-1 s per new weekly key (a
256 MiB cache build). Two cheap tricks used to make a node pay that for free:

1. Replay headers we already have. They are public, so they cost the sender
   nothing, but a node whose proof-of-work cache doesn't hold them (after a
   restart, or once the chain is longer than the cache) hashed every one of
   them again, up to 2,000 per message, and was not punished because they are
   valid. A node must not re-check proof of work for headers already in its
   block index: they were checked when they were first accepted.
2. Start a headers message with a header we already know (free, and it
   "connects"), followed by a forged header in a fresh RandomX key epoch. The
   first-header checks passed on the known header, the known header counted as
   valid work, and the forged one then cost a full cache build. The cheap
   checks must apply to the first header we don't know yet.
"""

import os
import time

from test_framework.messages import CBlockHeader, from_hex, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

EPOCH = 604800
HARD_BITS = 0x1d00ffff  # a valid nBits that a forger can't actually meet
CHAIN_LENGTH = 200


class AuraKnownHeadersDoSTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=randomx", "-par=1"]]

    def header(self, height):
        node = self.nodes[0]
        return from_hex(CBlockHeader(), node.getblockheader(node.getblockhash(height), False))

    def forged_header(self, prev, t, bits=HARD_BITS):
        h = CBlockHeader()
        h.nVersion = 4
        h.hashPrevBlock = prev
        h.hashMerkleRoot = 0x1234
        h.nTime = t
        h.nBits = bits
        h.nNonce = 0
        return h

    def run_test(self):
        node = self.nodes[0]
        self.log.info(f"Mine {CHAIN_LENGTH} RandomX blocks")
        self.generate(node, CHAIN_LENGTH)
        headers = [self.header(h) for h in range(1, CHAIN_LENGTH + 1)]

        self.log.info("Restart, so the node's proof-of-work cache is empty")
        self.restart_node(0)

        self.log.info("Replaying headers the node already has costs it no RandomX work")
        # Light-mode RandomX is ~30 ms per hash here; re-checking all of them would take
        # seconds. Without hashing, the whole message takes a few milliseconds.
        peer = node.add_p2p_connection(P2PInterface())
        for _ in range(3):
            start = time.time()
            peer.send_and_ping(msg_headers(headers))
            elapsed = time.time() - start
            self.log.info(f"  {len(headers)} known headers: {elapsed:.2f} s")
            assert elapsed < 1.0 or os.environ.get("AURA_DOS_REPORT"), f"node spent {elapsed:.2f} s re-hashing known headers"
        assert peer.is_connected
        node.disconnect_p2ps()

        self.log.info("A known header can't vouch for a forged one in a fresh RandomX epoch")
        tip_header = headers[-1]
        now = int(time.time())
        for k in range(1, 6):
            peer = node.add_p2p_connection(P2PInterface())
            forged = self.forged_header(tip_header.hash_int, now - (k * 50) * EPOCH)
            start = time.time()
            with node.assert_debug_log(expected_msgs=["Misbehaving"],
                                       unexpected_msgs=[] if os.environ.get("AURA_DOS_REPORT") else ["invalid proof of work"]):
                peer.send_without_ping(msg_headers([tip_header, forged]))
                peer.wait_for_disconnect()
            elapsed = time.time() - start
            self.log.info(f"  known tip + forged header, epoch -{k * 50}: {elapsed:.2f} s")
            assert elapsed < 0.5 or os.environ.get("AURA_DOS_REPORT"), f"node spent {elapsed:.2f} s on a forged header"

        self.log.info("Known headers followed by a real new header are still accepted")
        new_block = self.generateblock(node, node.get_deterministic_priv_key().address, [], False)["hex"]
        new_header = from_hex(CBlockHeader(), new_block[:160])
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_headers(headers[-50:] + [new_header]))
        assert peer.is_connected
        assert_equal(node.getblockheader(new_header.hash_hex)["height"], CHAIN_LENGTH + 1)
        node.disconnect_p2ps()

if __name__ == '__main__':
    AuraKnownHeadersDoSTest(__file__).main()
