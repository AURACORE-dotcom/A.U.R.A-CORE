#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA dev fund: three keyholders on separate nodes run the 2-of-3 from their wallets.

1. Each keyholder makes an ML-DSA-65 key with aura-util pqkey-generate and
   shares only the public key file.
2. Each one runs aura-util devfund-wallet-descriptor with their own secret key
   file and the other two public key files, and imports the result into a
   wallet on their own node. All three wallets watch the same dev-fund address,
   and each can sign with its own key only.
3. One holder builds and signs a spend (signrawtransactionwithwallet), which
   leaves it half-signed. They pass the hex to a second holder, whose wallet
   adds the second signature. Then anyone can broadcast it.
"""

import json
import subprocess
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

MATURITY = 100


class WalletAuraDevFundTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_bitcoin_util()

    def setup_network(self):
        # Nodes start in run_test, once the keys exist.
        self.add_nodes(self.num_nodes)

    def util(self, *args):
        res = subprocess.run(self.bins.util_argv() + list(args), capture_output=True, text=True)
        assert_equal(res.returncode, 0)
        return res.stdout

    def run_test(self):
        self.bins = self.get_binaries()
        self.log.info("Each keyholder makes a key on their own device")
        d = self.options.tmpdir
        secret = [f"{d}/holder{i}.secret" for i in range(3)]
        public = [f"{d}/holder{i}.pub" for i in range(3)]
        for i in range(3):
            self.util("pqkey-generate", secret[i], public[i])
        pubhex = [next(l for l in open(p).read().splitlines() if l.startswith("pubkey:")).split(":", 1)[1].strip() for p in public]
        args = ["-test=devfund", "-test=pqonly"] + [f"-devfundpubkey={k}" for k in pubhex]
        for i in range(3):
            self.start_node(i, args)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        fund_addr = json.loads(self.util("-regtest", "devfund-address", *public))["address"]

        self.log.info("Each keyholder imports the dev-fund descriptor (with only their own secret) into their wallet")
        wallets = []
        for i in range(3):
            others = [public[j] for j in range(3) if j != i]
            out = json.loads(self.util("-regtest", "devfund-wallet-descriptor", secret[i], *others))
            assert out["descriptor"].startswith("pqmulti(2,mldsaseed(")
            node = self.nodes[i]
            node.createwallet("devfund", blank=True)
            w = node.get_wallet_rpc("devfund")
            res = w.importdescriptors([{"desc": out["descriptor"], "timestamp": "now"}])
            assert res[0]["success"], res
            # Exactly one secret: the other two keys are public only.
            assert "Not all private keys provided" in res[0].get("warnings", [""])[0]
            wallets.append(w)
        for w in wallets:
            [desc] = w.listdescriptors()["descriptors"]
            assert desc["desc"].startswith("pqmulti(2,")
            assert "mldsaseed" not in desc["desc"]  # the public form never shows the secret
            assert_equal(w.getaddressinfo(fund_addr)["ismine"], True)
            assert_equal(w.getaddressinfo(fund_addr)["solvable"], True)
        # The private export holds the holder's own seed and nobody else's.
        priv = wallets[0].listdescriptors(private=True)["descriptors"][0]["desc"]
        assert_equal(priv.count("mldsaseed("), 1)

        self.log.info("Mine: every block pays 10% to the dev fund")
        miner = self.nodes[0]
        miner.createwallet("miner")
        mw = miner.get_wallet_rpc("miner")
        mine_to = mw.getnewaddress()
        self.generatetoaddress(miner, MATURITY + 3, mine_to)
        for w in wallets:
            assert_equal(w.getbalance(), Decimal("15"))  # 3 mature dev-fund outputs of 5
            assert_equal(w.getbalances()["mine"]["immature"], Decimal("500"))

        self.log.info("Holder 0 builds and signs a payment: half-signed")
        payee = mw.getnewaddress()
        raw = wallets[0].createrawtransaction([], [{payee: 12}])
        funded = wallets[0].fundrawtransaction(raw, {"changeAddress": fund_addr})
        half = wallets[0].signrawtransactionwithwallet(funded["hex"])
        assert_equal(half["complete"], False)
        # Signing again with the same key adds nothing.
        again = wallets[0].signrawtransactionwithwallet(half["hex"])
        assert_equal(again["complete"], False)
        assert_equal(again["hex"], half["hex"])
        res = miner.testmempoolaccept([half["hex"]])[0]
        assert not res["allowed"]

        self.log.info("Holder 2 (on another node) adds the second signature: complete")
        full = wallets[2].signrawtransactionwithwallet(half["hex"])
        assert_equal(full["complete"], True)
        decoded = self.nodes[2].decoderawtransaction(full["hex"])
        for vin in decoded["vin"]:
            wit = vin["txinwitness"]
            assert_equal(len(wit), 4)  # three key slots (one empty) + the 2-of-3 script
            assert_equal(sorted(len(x) // 2 for x in wit[:3]), [0, 3309, 3309])
        self.log.info(f"{len(decoded['vin'])}-input dev-fund spend: {decoded['vsize']} vbytes")
        txid = self.nodes[2].sendrawtransaction(full["hex"])
        self.sync_mempools()
        self.generatetoaddress(miner, 1, mine_to)
        assert_equal(mw.gettransaction(txid)["confirmations"], 1)
        for w in wallets:
            assert_greater_than(Decimal("15") - 12 + Decimal("5"), w.getbalance())  # 15 - 12 - fee + one new 5

        self.log.info("Any two of the three work: holder 1 starts, holder 0 finishes")
        raw = wallets[1].createrawtransaction([], [{payee: 3}])
        funded = wallets[1].fundrawtransaction(raw, {"changeAddress": fund_addr})
        half = wallets[1].signrawtransactionwithwallet(funded["hex"])
        assert_equal(half["complete"], False)
        full = wallets[0].signrawtransactionwithwallet(half["hex"])
        assert_equal(full["complete"], True)
        self.nodes[0].sendrawtransaction(full["hex"])

        self.log.info("A wallet without any of the three keys cannot sign")
        miner.createwallet("outsider")
        assert_equal(miner.get_wallet_rpc("outsider").signrawtransactionwithwallet(half["hex"])["complete"], False)

        self.log.info("The holder's key survives a restart (stored like any wallet key)")
        self.restart_node(2, args)
        self.nodes[2].loadwallet("devfund")
        self.connect_nodes(1, 2)
        w2 = self.nodes[2].get_wallet_rpc("devfund")
        raw = wallets[0].createrawtransaction([], [{payee: 1}])
        funded = wallets[0].fundrawtransaction(raw, {"changeAddress": fund_addr})
        half = wallets[0].signrawtransactionwithwallet(funded["hex"])
        assert_equal(w2.signrawtransactionwithwallet(half["hex"])["complete"], True)


if __name__ == '__main__':
    WalletAuraDevFundTest(__file__).main()
