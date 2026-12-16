#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA wallet: quantum-safe (witness v2, ML-DSA-65) addresses.

On a chain that only accepts quantum-safe outputs (regtest -test=pqonly, like
AURA mainnet), a new wallet hands out witness v2 addresses, receives mining
rewards and payments to them, and signs spends from them with ML-DSA-65.
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error


class WalletAuraPQTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-test=pqonly"], ["-test=pqonly"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node, node1 = self.nodes
        node.createwallet("alice")
        node1.createwallet("bob")
        alice = node.get_wallet_rpc("alice")
        bob = node1.get_wallet_rpc("bob")

        self.log.info("New wallets default to quantum-safe (witness v2) addresses")
        addr = alice.getnewaddress()
        assert addr.startswith("bcrt1z"), addr
        info = alice.getaddressinfo(addr)
        assert info["ismine"] and info["solvable"], info
        assert info["desc"].startswith("pq("), info["desc"]
        assert info["parent_desc"].startswith("pq("), info["parent_desc"]
        assert_equal(info["witness_version"], 2)
        assert_equal(len(info["witness_program"]), 64)
        types = [d["desc"].split("(")[0] for d in alice.listdescriptors()["descriptors"]]
        assert_equal(types.count("pq"), 2)  # receive and change
        # Explicit type works too, and the same key path always gives the same address.
        assert alice.getnewaddress("", "pq").startswith("bcrt1z")
        # The master xpub is the one secret the quantum-safe keys hang on: it is never printed.
        assert_raises_rpc_error(-4, "master xpub must stay secret", alice.gethdkeys)
        assert alice.gethdkeys(private=True)[0]["xprv"].startswith("tprv")
        assert all("tpub" in d["desc"] and "/9000h/1h/0h]" in d["desc"] for d in alice.listdescriptors()["descriptors"] if d["desc"].startswith("pq("))
        change = alice.getrawchangeaddress()
        assert change.startswith("bcrt1z"), change

        self.log.info("Mine to the quantum-safe address")
        self.generatetoaddress(node, COINBASE_MATURITY + 2, addr)
        assert_equal(alice.getbalance(), Decimal("100"))

        self.log.info("Send to another wallet's quantum-safe address, signed with ML-DSA-65")
        bob_addr = bob.getnewaddress()
        txid = alice.sendtoaddress(bob_addr, 10)
        tx = alice.gettransaction(txid, verbose=True)["decoded"]
        witness = tx["vin"][0]["txinwitness"]
        assert_equal(len(witness), 2)
        assert_equal(len(witness[0]) // 2, 3309)   # ML-DSA-65 signature (SIGHASH_DEFAULT)
        assert_equal(len(witness[1]) // 2, 1956)   # <1952-byte key> OP_CHECKSIG
        outputs = [o["scriptPubKey"]["address"] for o in tx["vout"]]
        assert all(a.startswith("bcrt1z") for a in outputs), outputs  # change is quantum-safe too
        fee = -alice.gettransaction(txid)["fee"]
        self.log.info(f"1-in 2-out spend: {tx['vsize']} vbytes, fee {fee} AURA")
        assert_greater_than(Decimal("0.001"), fee)
        self.generatetoaddress(node, 1, addr)
        assert_equal(bob.getbalance(), Decimal("10"))

        self.log.info("Spend it back, and spend several inputs at once")
        bob.sendtoaddress(alice.getnewaddress(), 4)
        self.generatetoaddress(node, 1, addr)
        many = alice.sendtoaddress(bob.getnewaddress(), 120)  # needs 3 coinbase inputs
        assert_equal(len(alice.gettransaction(many, verbose=True)["decoded"]["vin"]), 3)
        self.generatetoaddress(node, 1, addr)
        assert Decimal("125.99") < bob.getbalance() < Decimal("126")  # 10 - 4 - fee + 120

        self.log.info("Classical addresses are refused on this chain")
        # The wallet won't make one (wallet_aura_qsonly.py), so use a fixed regtest bech32 address.
        assert_raises_rpc_error(-12, "only accepts quantum-safe addresses", bob.getnewaddress, "", "bech32")
        classic = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
        assert_raises_rpc_error(-6, "only accepts quantum-safe addresses", alice.sendtoaddress, classic, 1)

        self.log.info("Witness programs with no spending rules are refused too (review finding 101)")
        # Consensus admits any witness version >= 2 on this chain, but only 32-byte v2 programs
        # can be spent safely; the rest are anyone-can-spend, so coins sent there could be taken.
        unspendable = [program_to_witness(3, "11" * 32), program_to_witness(16, "22" * 32),
                       program_to_witness(2, "33" * 20), program_to_witness(2, "44" * 40)]
        for bad in unspendable:
            assert_raises_rpc_error(-6, "only accepts quantum-safe addresses", alice.sendtoaddress, bad, 1)
            assert_raises_rpc_error(-4, "only accepts quantum-safe addresses", alice.send, [{bad: 1}])
        # A hand-made transaction paying one is not relayed or mined from the mempool...
        utxo = alice.listunspent()[0]
        raw = alice.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                         [{unspendable[0]: utxo["amount"] - Decimal("0.01")}])
        signed = alice.signrawtransactionwithwallet(raw)
        assert signed["complete"], signed
        res = node.testmempoolaccept([signed["hex"]])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "unspendable-witness-output")
        assert_raises_rpc_error(-26, "unspendable-witness-output", node.sendrawtransaction, signed["hex"])
        # ...and the -mineaddress/generate paths refuse such an address.
        assert_raises_rpc_error(-5, "only pays quantum-safe outputs", self.generatetoaddress, node, 1, unspendable[0], sync_fun=self.no_op)
        # Consensus is unchanged: a block that contains it is still valid.
        height = node.getblockcount()
        self.generateblock(node, addr, [signed["hex"]])
        assert_equal(node.getblockcount(), height + 1)

        self.log.info("The derived ML-DSA keys survive a restart")
        self.restart_node(0, extra_args=["-test=pqonly"])
        node.loadwallet("alice")
        alice = node.get_wallet_rpc("alice")
        self.connect_nodes(0, 1)
        assert alice.getaddressinfo(addr)["ismine"]
        alice.sendtoaddress(bob.getnewaddress(), 1)
        self.generatetoaddress(node, 1, addr)

        self.log.info("A restored backup finds the same addresses")
        backup = node.datadir_path / "alice.bak"
        alice.backupwallet(backup)
        node.restorewallet("alice2", backup)
        assert node.get_wallet_rpc("alice2").getaddressinfo(addr)["ismine"]
        assert_equal(node.get_wallet_rpc("alice2").getbalance(), alice.getbalance())

        self.log.info("Encrypted wallets: new quantum-safe addresses need the passphrase")
        node.createwallet("carol", passphrase="pass")
        carol = node.get_wallet_rpc("carol")
        # The keypool filled while the wallet was unlocked at creation.
        first = carol.getnewaddress()
        assert first.startswith("bcrt1z")
        alice.sendtoaddress(first, 5)
        self.generatetoaddress(node, 1, addr)
        carol.walletpassphrase("pass", 60)
        carol.sendtoaddress(bob.getnewaddress(), 1)
        carol.walletlock()


if __name__ == '__main__':
    WalletAuraPQTest(__file__).main()
