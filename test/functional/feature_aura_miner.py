#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA built-in CPU miner (-mineaddress, -minethreads, setmining).

Runs on regtest with RandomX proof of work (-test=randomx), the
quantum-safe-only output rule (-test=pqonly) and the dev-fund output
(-test=devfund), so mined blocks carry everything a mainnet block does.
"""
import time

from test_framework.script import CScript, OP_TRUE
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error
from test_framework.aura_pq import PQKey, sha256

DEVFUND_KEYS = [PQKey(bytes([i]) * 32).pubkey.hex() for i in (1, 2, 3)]
CHAIN_ARGS = ["-test=randomx", "-test=pqonly", "-test=devfund"] + [f"-devfundpubkey={k}" for k in DEVFUND_KEYS]


class AuraMinerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.addr = encode_segwit_address("bcrt", 2, sha256(bytes(CScript([OP_TRUE]))))
        self.extra_args = [CHAIN_ARGS + [f"-mineaddress={self.addr}", "-minethreads=2"], CHAIN_ARGS]

    def wait_height(self, node, height):
        self.wait_until(lambda: node.getblockcount() >= height, timeout=120)

    def run_test(self):
        n0, n1 = self.nodes
        self.log.info("-mineaddress mines blocks in the background, and they reach other nodes")
        self.wait_height(n0, 5)
        info = n0.getmininginfo()["localminer"]
        assert_equal(info["running"], True)
        assert_equal(info["threads"], 2)
        assert_equal(info["address"], self.addr)
        assert_greater_than(info["hashes"], 0)
        assert_greater_than(info["blocks_found"], 0)
        self.wait_until(lambda: n1.getblockcount() >= 5)

        self.log.info("Mined blocks pay the miner's quantum-safe address and the dev fund")
        tpl_devfund = n0.getblocktemplate({"rules": ["segwit"]})["devfund"]
        cb = n0.getblock(n0.getblockhash(3), 2)["tx"][0]
        scripts = [o["scriptPubKey"]["hex"] for o in cb["vout"]]
        assert self.addr in [o["scriptPubKey"].get("address") for o in cb["vout"]]
        assert tpl_devfund["script"] in scripts

        self.log.info("setmining false stops it")
        st = n0.setmining(False)
        assert_equal(st["running"], False)
        h = n0.getblockcount()
        time.sleep(3)
        assert_equal(n0.getblockcount(), h)
        assert_equal(n0.getmininginfo()["localminer"]["running"], False)

        self.log.info("setmining starts it on a node that had no -mineaddress")
        st = n1.setmining(True, self.addr, 1)
        assert_equal(st["running"], True)
        assert_equal(st["threads"], 1)
        self.wait_height(n1, h + 3)
        n1.setmining(False)
        self.sync_blocks()

        self.log.info("Only quantum-safe addresses are accepted on a quantum-safe-only chain")
        classical = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
        assert_raises_rpc_error(-5, "quantum-safe", n1.setmining, True, classical)
        assert_raises_rpc_error(-8, "An address is needed", n1.setmining, True)
        assert_raises_rpc_error(-5, "Invalid address", n1.setmining, True, "nonsense")
        assert_raises_rpc_error(-8, "threads", n1.setmining, True, self.addr, -1)

        self.log.info("Bad -mineaddress values stop startup")
        self.stop_node(1)
        n1.assert_start_raises_init_error(CHAIN_ARGS + [f"-mineaddress={classical}"], "quantum-safe", match=ErrorMatch.PARTIAL_REGEX)
        n1.assert_start_raises_init_error(CHAIN_ARGS + ["-mineaddress=nonsense"], "Invalid -mineaddress", match=ErrorMatch.PARTIAL_REGEX)
        n1.assert_start_raises_init_error(CHAIN_ARGS + [f"-mineaddress={self.addr}", "-minethreads=-1"], "-minethreads", match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("A node that is mining shuts down cleanly")
        n0.setmining(True, self.addr, 2)
        self.stop_node(0)


if __name__ == '__main__':
    AuraMinerTest(__file__).main()
