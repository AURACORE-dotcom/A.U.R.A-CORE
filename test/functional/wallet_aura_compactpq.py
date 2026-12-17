#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA wallet: PROPOSED compact (witness v3, ML-DSA-44) addresses. Prototype test.

- A wallet on a network with the "compactpq" deployment keeps pq44() descriptors,
  but refuses to hand out or pay compact addresses until the rules are active.
- After activation (miner signalling), it receives to and signs from compact
  addresses with ML-DSA-44, and the spend is about a quarter smaller.
- Older wallets add compact addresses with createwalletdescriptor.
- -addresstype=compact makes compact the default, change included.
"""

from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

VBPARAMS = "-vbparams=compactpq:0:9999999999"
PERIOD = 144


class WalletAuraCompactPQTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # node1 starts without the deployment (an older setup) and is restarted with it.
        self.extra_args = [["-test=pqonly", VBPARAMS], ["-test=pqonly"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def pay_from(self, wallet, utxo, dest, amount):
        """Pay `amount` to `dest` from exactly this coin (change back to the wallet)."""
        raw = wallet.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], [{dest: amount}])
        funded = wallet.fundrawtransaction(raw, {"add_inputs": False})
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"]
        return {"txid": wallet.sendrawtransaction(signed["hex"])}

    def run_test(self):
        node, node1 = self.nodes
        node.createwallet("alice")
        alice = node.get_wallet_rpc("alice")
        node1.createwallet("old")
        old = node1.get_wallet_rpc("old")

        self.log.info("The wallet keeps compact descriptors, but standard pq stays the default")
        types = [d["desc"].split("(")[0] for d in alice.listdescriptors()["descriptors"]]
        assert_equal(types.count("pq"), 2)
        assert_equal(types.count("pq44"), 2)
        assert all("/9001h/1h/0h]" in d["desc"] for d in alice.listdescriptors()["descriptors"] if d["desc"].startswith("pq44("))
        assert alice.getnewaddress().startswith("bcrt1z")
        assert "pq44" not in [d["desc"].split("(")[0] for d in old.listdescriptors()["descriptors"]]

        self.log.info("Before activation: no compact addresses, and no payments to them")
        assert_raises_rpc_error(-12, "not switched them on", alice.getnewaddress, "", "compact")
        assert_raises_rpc_error(-12, "not switched them on", alice.getrawchangeaddress, "compact")
        pq44_desc = next(d["desc"] for d in alice.listdescriptors(True)["descriptors"] if d["desc"].startswith("pq44(") and "/0/*" in d["desc"])
        early_compact = node.deriveaddresses(pq44_desc, [0, 0])[0]
        assert early_compact.startswith("bcrt1r"), early_compact

        mine_addr = alice.getnewaddress()
        self.generatetoaddress(node, COINBASE_MATURITY + 5, mine_addr, sync_fun=self.no_op)
        assert_raises_rpc_error(-6, "not switched them on", alice.sendtoaddress, early_compact, 1)

        self.log.info("Miners signal; the rules switch on")
        self.generatetoaddress(node, 3 * PERIOD - node.getblockcount(), mine_addr, sync_fun=self.no_op)
        assert node.getdeploymentinfo()["deployments"]["compactpq"]["active"]

        self.log.info("After activation: receive to a compact address and spend from it with ML-DSA-44")
        compact = alice.getnewaddress("", "compact")
        assert compact.startswith("bcrt1r"), compact
        info = alice.getaddressinfo(compact)
        assert info["ismine"] and info["solvable"], info
        assert_equal(info["witness_version"], 3)
        assert info["parent_desc"].startswith("pq44("), info["parent_desc"]
        fund = alice.sendtoaddress(compact, 20)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        utxo = next(u for u in alice.listunspent() if u["address"] == compact)
        assert_equal(utxo["amount"], Decimal("20"))
        assert utxo["desc"].startswith("pq44("), utxo["desc"]

        dest = alice.getnewaddress()
        spend = self.pay_from(alice, utxo, dest, 5)
        tx = alice.gettransaction(spend["txid"], verbose=True)["decoded"]
        witness = tx["vin"][0]["txinwitness"]
        assert_equal(len(witness[0]) // 2, 2420)   # ML-DSA-44 signature
        assert_equal(len(witness[1]) // 2, 1316)   # <1312-byte key> OP_CHECKSIG
        compact_vsize = tx["vsize"]
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        assert spend["txid"] in node.getblock(node.getbestblockhash())["tx"]

        # The same payment from a standard pq coin, for comparison.
        pq_coin = alice.getnewaddress()
        alice.sendtoaddress(pq_coin, 20)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        pq_utxo = next(u for u in alice.listunspent() if u["address"] == pq_coin)
        pq_spend = self.pay_from(alice, pq_utxo, dest, 5)
        pq_vsize = alice.gettransaction(pq_spend["txid"], verbose=True)["decoded"]["vsize"]
        self.log.info(f"1-in 2-out wallet payment: standard {pq_vsize} vB, compact {compact_vsize} vB")
        assert compact_vsize < pq_vsize * 0.76
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)

        self.log.info("Fee estimates are right for compact inputs (fundrawtransaction)")
        compact2 = alice.getnewaddress("", "compact")
        alice.sendtoaddress(compact2, 3)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        u2 = next(u for u in alice.listunspent() if u["address"] == compact2)
        raw = alice.createrawtransaction([{"txid": u2["txid"], "vout": u2["vout"]}], [{dest: 1}])
        funded = alice.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": 2})
        signed = alice.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"]
        actual_vsize = node.decoderawtransaction(signed["hex"])["vsize"]
        assert abs(funded["fee"] * 10**8 / 2 - actual_vsize) <= 2, (funded["fee"], actual_vsize)
        node.sendrawtransaction(signed["hex"])

        self.log.info("An older wallet adds compact addresses with createwalletdescriptor")
        self.restart_node(1, extra_args=["-test=pqonly", VBPARAMS])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        node1.loadwallet("old")
        old = node1.get_wallet_rpc("old")
        old.createwalletdescriptor("compact")
        old_compact = old.getnewaddress("", "compact")
        assert old_compact.startswith("bcrt1r")
        alice.sendtoaddress(old_compact, 2)
        self.generatetoaddress(node, 1, mine_addr)
        assert_equal(old.getbalance(), Decimal("2"))
        txid = old.sendtoaddress(alice.getnewaddress(), 1)
        self.sync_mempools()
        self.generatetoaddress(node, 1, mine_addr)
        assert_equal(old.gettransaction(txid)["confirmations"], 1)

        self.log.info("-addresstype=compact: compact addresses and change by default")
        self.restart_node(0, extra_args=["-test=pqonly", VBPARAMS, "-addresstype=compact"])
        self.connect_nodes(0, 1)
        node.loadwallet("alice")
        alice = node.get_wallet_rpc("alice")
        assert alice.getnewaddress().startswith("bcrt1r")
        txid = alice.sendtoaddress(old.getnewaddress(), 1)
        outs = alice.gettransaction(txid, verbose=True)["decoded"]["vout"]
        assert any(o["scriptPubKey"]["address"].startswith("bcrt1r") for o in outs), outs
        self.generatetoaddress(node, 1, mine_addr)


if __name__ == '__main__':
    WalletAuraCompactPQTest(__file__).main()
