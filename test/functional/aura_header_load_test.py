#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Load test for the RandomX header defences (review finding 103 and follow-ups).

Not part of the regular suite (it runs for minutes). For each attack, peers
flood node 0 for DURATION seconds while node 1 mines a block every few
seconds. Reports node 0's CPU use, RPC latency and how quickly it gets node 1's
blocks.

    AURA_LOAD_SECONDS=60 test/functional/aura_header_load_test.py
"""

import os
import random
import statistics
import threading
import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, from_hex, msg_block, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import AuthServiceProxy

EPOCH = 604800
HARD_BITS = 0x1d00ffff
DURATION = int(os.environ.get("AURA_LOAD_SECONDS", "45"))


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(")", 1)[1].split()
    return (int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK")


class AuraHeaderLoadTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-test=randomx"], ["-test=randomx"]]

    def forged(self, prev, t, bits=HARD_BITS):
        h = CBlockHeader()
        h.nVersion = 4
        h.hashPrevBlock = prev
        h.hashMerkleRoot = random.getrandbits(256)
        h.nTime = t
        h.nBits = bits
        h.nNonce = 0
        return h

    def known_headers(self, n):
        node = self.nodes[0]
        tip = node.getblockcount()
        return [from_hex(CBlockHeader(), node.getblockheader(node.getblockhash(h), False)) for h in range(max(1, tip - n + 1), tip + 1)]

    def run_attack(self, name, make_msgs):
        only = os.environ.get("AURA_LOAD_ONLY")
        if only and only not in name:
            return
        node, miner = self.nodes
        stop = threading.Event()
        lat, prop = [], []

        # Each thread gets its own RPC connection (one connection can't be shared between threads).
        probe_rpc = AuthServiceProxy(node.url, timeout=120)
        miner_rpc = AuthServiceProxy(miner.url, timeout=120)
        watch_rpc = AuthServiceProxy(node.url, timeout=120)
        address = miner.get_deterministic_priv_key().address

        def rpc_probe():
            while not stop.is_set():
                t = time.time()
                probe_rpc.getblockcount()
                lat.append(time.time() - t)
                time.sleep(0.2)

        def honest_miner():
            while not stop.is_set():
                t = time.time()
                h = miner_rpc.generatetoaddress(1, address)[0]
                while not stop.is_set() and watch_rpc.getbestblockhash() != h:
                    time.sleep(0.05)
                if not stop.is_set():
                    prop.append(time.time() - t)
                time.sleep(3)

        threads = [threading.Thread(target=rpc_probe), threading.Thread(target=honest_miner)]
        cpu0 = cpu_seconds(node.process.pid)
        start = time.time()
        for th in threads:
            th.start()
        sent = 0
        while time.time() - start < DURATION:
            peer = node.add_p2p_connection(P2PInterface(), wait_for_verack=True)
            for m in make_msgs():
                try:
                    peer.send_without_ping(m)
                except OSError:  # the node disconnected us
                    break
                sent += 1
            try:
                peer.sync_with_ping(timeout=60)
            except Exception:
                pass
            try:
                if peer.is_connected:
                    peer.peer_disconnect()
                peer.wait_for_disconnect()
            except Exception:
                pass
            node.disconnect_p2ps()
        stop.set()
        for th in threads:
            th.join()
        wall = time.time() - start
        cpu = cpu_seconds(node.process.pid) - cpu0
        p99 = sorted(lat)[int(0.99 * (len(lat) - 1))] if lat else float("nan")
        self.log.info(f"{name}: {sent} msgs in {wall:.0f} s; node CPU {cpu / wall * 100:.0f}% of one core; "
                      f"RPC p50 {statistics.median(lat) * 1000:.0f} ms p99 {p99 * 1000:.0f} ms; "
                      f"honest blocks {len(prop)}, arrival p50 {statistics.median(prop) if prop else float('nan'):.2f} s "
                      f"max {max(prop) if prop else float('nan'):.2f} s")
        self.results.append((name, sent, wall, cpu, statistics.median(lat), p99, len(prop), max(prop) if prop else None))

    def run_test(self):
        self.results = []
        node, miner = self.nodes
        self.generate(miner, 150)
        self.restart_node(0)  # empty proof-of-work cache, as after any restart
        self.connect_nodes(1, 0)
        self.sync_blocks()
        now = int(time.time())

        self.run_attack("baseline (no attack)", lambda: [])

        def unconnecting():
            return [msg_headers([self.forged(random.getrandbits(256), now - random.randrange(1, 500) * EPOCH) for _ in range(2000)])] * 5
        self.run_attack("unconnecting forged headers, random epochs (finding 103)", unconnecting)

        def known_then_forged():
            tip = self.known_headers(1)[0]
            return [msg_headers([tip, self.forged(tip.hash_int, now - random.randrange(1, 500) * EPOCH)])]
        self.run_attack("known header + forged header in a new epoch", known_then_forged)

        def replay():
            return [msg_headers(self.known_headers(150))] * 5
        self.run_attack("replay of 150 known headers", replay)

        def forged_on_tip():
            tip = int(node.getbestblockhash(), 16)
            bits = int(node.getblocktemplate({"rules": ["segwit"]})["bits"], 16)
            h = self.forged(tip, int(time.time()), bits)
            return [msg_headers([h])]
        self.run_attack("forged header on tip with right difficulty (costs us 1 hash)", forged_on_tip)

        def forged_block():
            tmpl_tip = int(node.getbestblockhash(), 16)
            height = node.getblockcount() + 1
            b = create_block(tmpl_tip, create_coinbase(height), ntime=int(time.time()))
            b.nBits = int(node.getblocktemplate({"rules": ["segwit"]})["bits"], 16)
            return [msg_block(b)]
        self.run_attack("forged full block on tip with right difficulty", forged_block)

        self.log.info(f"node0 tip {node.getblockcount()} / miner tip {miner.getblockcount()}")
        self.log.info("Summary (name, msgs, wall s, node CPU s, RPC p50 s, RPC p99 s, honest blocks, worst arrival s):")
        for r in self.results:
            self.log.info(f"  {r}")


if __name__ == '__main__':
    AuraHeaderLoadTest(__file__).main()
