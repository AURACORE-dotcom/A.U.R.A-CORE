#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the node's RandomX miner and validation on regtest with -test=randomx

AURA mainnet and testnet judge proof of work by RandomX. Regtest keeps SHA256d
so Bitcoin's tests still work, unless started with -test=randomx (which also
uses a regtest genesis block whose nonce passes RandomX).
"""

from test_framework.messages import hash256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class AuraRandomXTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-test=randomx"], ["-test=randomx"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node0, node1 = self.nodes
        assert_equal(node0.getblockchaininfo()['chain'], 'regtest')

        self.log.info("generatetoaddress mines RandomX blocks, and a peer accepts them")
        address = node0.getnewaddress()
        hashes = self.generatetoaddress(node0, 20, address)
        assert_equal(len(hashes), 20)
        assert_equal(node1.getbestblockhash(), hashes[-1])

        self.log.info("Blocks mined by the peer flow back")
        self.generate(node1, 5)
        assert_equal(node0.getblockcount(), 25)

        self.log.info("getblocktemplate tells external miners the RandomX key")
        tmpl = node0.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["randomx"]["epoch_seconds"], 604800)
        expected_key = hash256(f"AURA/RandomX/Epoch/{tmpl['curtime'] // 604800}".encode()).hex()
        assert_equal(tmpl["randomx"]["key"], expected_key)

        self.log.info("The RandomX chain survives a restart and a reindex")
        tip = node0.getbestblockhash()
        self.restart_node(0, extra_args=["-test=randomx", "-reindex"])
        self.wait_until(lambda: node0.getblockcount() == 25)
        assert_equal(node0.getbestblockhash(), tip)


if __name__ == '__main__':
    AuraRandomXTest(__file__).main()
