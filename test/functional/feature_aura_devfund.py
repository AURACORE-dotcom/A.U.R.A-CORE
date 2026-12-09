#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test AURA's development fund rule on regtest (-test=devfund).

During the first era (regtest: blocks 1-149) the coinbase must pay 10% of the
block subsidy to the dev fund script (OP_TRUE on regtest). Check that the
miner and getblocktemplate include it, and that blocks without it are rejected.
"""
from decimal import Decimal

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import COIN, CTxOut
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DEV_FUND_SCRIPT = CScript([OP_TRUE])
DEV_FUND = 5 * COIN  # 10% of regtest's 50 coin subsidy
ERA_END = 150


class AuraDevFundTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=devfund"]]

    def submit(self, coinbase_outputs):
        node = self.nodes[0]
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        coinbase = create_coinbase(height=tmpl["height"])
        coinbase.vout = coinbase_outputs
        block = create_block(tmpl=tmpl, coinbase=coinbase)
        add_witness_commitment(block)
        block.solve()
        return node.submitblock(block.serialize().hex())

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Miner pays the dev fund in the first era")
        self.generate(node, 1)
        cb = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        dev_outs = [o for o in cb["vout"] if o["scriptPubKey"]["hex"] == DEV_FUND_SCRIPT.hex()]
        assert_equal(len(dev_outs), 1)
        assert_equal(dev_outs[0]["value"], Decimal("5"))
        assert_equal(cb["vout"][0]["value"], Decimal("45"))

        self.log.info("getblocktemplate reports the dev fund and leaves it out of coinbasevalue")
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["devfund"], {"script": DEV_FUND_SCRIPT.hex(), "amount": DEV_FUND})
        assert_equal(tmpl["coinbasevalue"], 50 * COIN - DEV_FUND)
        assert "default_witness_commitment" in tmpl

        self.log.info("Blocks that skip or underpay the dev fund are rejected")
        miner_spk = CScript([OP_TRUE, OP_TRUE])
        assert_equal(self.submit([CTxOut(50 * COIN, miner_spk)]), "bad-cb-devfund")
        assert_equal(self.submit([CTxOut(45 * COIN + 1, miner_spk), CTxOut(DEV_FUND - 1, DEV_FUND_SCRIPT)]), "bad-cb-devfund")

        self.log.info("A block that pays the dev fund is accepted")
        assert_equal(self.submit([CTxOut(45 * COIN, miner_spk), CTxOut(DEV_FUND, DEV_FUND_SCRIPT)]), None)

        self.log.info("After the first era no dev fund is required")
        self.generate(node, ERA_END - 1 - node.getblockcount())
        assert_equal(node.getblockcount(), ERA_END - 1)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["height"], ERA_END)
        assert "devfund" not in tmpl
        assert_equal(self.submit([CTxOut(25 * COIN, miner_spk)]), None)  # era 2 subsidy, all to the miner


if __name__ == '__main__':
    AuraDevFundTest(__file__).main()
