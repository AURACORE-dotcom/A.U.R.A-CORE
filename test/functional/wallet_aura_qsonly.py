#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA wallet: on a quantum-safe-only chain the wallet never makes, shows as payable
or imports a classical (non-quantum-safe) address.

A user found that the v1.0 GUI could show a legacy base58 address that the
network refuses to pay. This checks the wallet side (RPC/CLI) of the fix:
- new wallets only get pq() descriptors;
- getnewaddress / getrawchangeaddress / createwalletdescriptor refuse classical types;
- -addresstype / -changetype for classical types are ignored with a warning;
- classical descriptors can't be imported;
- an older wallet that has classical descriptors loads with a warning and still
  hands out only quantum-safe addresses;
- validateaddress and deriveaddresses mark classical addresses as unpayable;
- sends (including sendall) to classical recipients or a classical change address
  are refused, and
  the network refuses a raw transaction that pays one.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

CLASSICAL_TYPES = ["legacy", "p2sh-segwit", "bech32", "bech32m"]
LEGACY_ADDR = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"  # regtest P2PKH
QS_ONLY = "This network only accepts quantum-safe addresses"


class WalletAuraQuantumSafeOnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Start on a chain where classical outputs are allowed, to make an "old" wallet first.
        self.extra_args = [["-test=pq"]]
        self.wallet_names = []  # wallets are made by the test itself

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Make a wallet with the classical descriptor set (as v1.0 wallets have)")
        node.createwallet("old")
        old_types = sorted({d["desc"].split("(")[0] for d in node.get_wallet_rpc("old").listdescriptors()["descriptors"]})
        assert "pkh" in old_types and "pq" in old_types, old_types
        node.unloadwallet("old")

        self.log.info("Restart on a quantum-safe-only chain with classical -addresstype/-changetype")
        self.restart_node(0, extra_args=["-test=pqonly", "-addresstype=bech32", "-changetype=legacy"])
        res = node.loadwallet("old")
        warnings = " ".join(res.get("warnings", []))
        assert "-addresstype=bech32 is ignored" in warnings, warnings
        assert "-changetype=legacy is ignored" in warnings, warnings
        assert "also has old non-quantum-safe address types" in warnings, warnings
        old = node.get_wallet_rpc("old")
        assert old.getnewaddress().startswith("bcrt1z")
        assert old.getrawchangeaddress().startswith("bcrt1z")
        for t in CLASSICAL_TYPES:
            assert_raises_rpc_error(-12, QS_ONLY, old.getnewaddress, "", t)

        self.log.info("New wallets only get quantum-safe descriptors")
        node.createwallet("new")
        w = node.get_wallet_rpc("new")
        types = [d["desc"].split("(")[0] for d in w.listdescriptors()["descriptors"]]
        assert_equal(types, ["pq", "pq"])
        assert w.getnewaddress().startswith("bcrt1z")
        for t in CLASSICAL_TYPES:
            assert_raises_rpc_error(-12, QS_ONLY, w.getnewaddress, "", t)
            assert_raises_rpc_error(-12, QS_ONLY, w.getrawchangeaddress, t)
            assert_raises_rpc_error(-5, QS_ONLY, w.createwalletdescriptor, t)

        self.log.info("Classical descriptors can't be imported")
        res = w.importdescriptors([{"desc": descsum_create(f"addr({LEGACY_ADDR})"), "timestamp": "now"}])
        assert_equal(res[0]["success"], False)
        assert QS_ONLY in res[0]["error"]["message"]

        self.log.info("validateaddress / deriveaddresses flag classical addresses")
        info = node.validateaddress(LEGACY_ADDR)
        assert_equal(info["isvalid"], True)
        assert_equal(info["quantum_safe"], False)
        assert QS_ONLY in info["error"]
        qs = w.getnewaddress()
        assert_equal(node.validateaddress(qs)["quantum_safe"], True)
        assert "error" not in node.validateaddress(qs)
        pk = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        assert_raises_rpc_error(-5, QS_ONLY, node.deriveaddresses, descsum_create(f"pkh({pk})"))
        assert_raises_rpc_error(-5, QS_ONLY, node.createmultisig, 1, [pk])
        assert_raises_rpc_error(-3, "can't sign messages yet", w.signmessage, qs, "hello")

        self.log.info("Sends to classical recipients or change addresses are refused")
        self.generatetoaddress(node, COINBASE_MATURITY + 1, qs)
        assert_raises_rpc_error(-6, QS_ONLY, w.sendtoaddress, LEGACY_ADDR, 1)
        assert_raises_rpc_error(-4, QS_ONLY, w.send, [{w.getnewaddress(): 1}], options={"change_address": LEGACY_ADDR})
        assert_raises_rpc_error(-4, QS_ONLY, w.send, [{w.getnewaddress(): 1}], options={"change_type": "bech32"})
        balance = w.getbalance()
        assert_raises_rpc_error(-5, QS_ONLY, w.sendall, [LEGACY_ADDR])
        assert_raises_rpc_error(-5, QS_ONLY, w.sendall, [w.getnewaddress(), LEGACY_ADDR])
        assert_equal(w.getbalance(), balance)  # nothing was signed or kept

        self.log.info("The network refuses a raw transaction paying a classical address")
        utxo = w.listunspent()[0]
        raw = w.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                     {LEGACY_ADDR: 1, w.getnewaddress(): utxo["amount"] - 2})
        signed = w.signrawtransactionwithwallet(raw)["hex"]
        assert_equal(node.testmempoolaccept([signed])[0]["reject-reason"], "bad-txns-classical-output")

        self.log.info("A quantum-safe send still works")
        txid = w.sendtoaddress(w.getnewaddress(), 1)
        assert txid in node.getrawmempool()

        self.log.info("PSBT-based sends (send, walletprocesspsbt, sendall) finish quantum-safe inputs")
        res = w.send([{w.getnewaddress(): 1}])
        assert_equal(res["complete"], True)
        assert res["txid"] in node.getrawmempool()
        psbt = w.walletcreatefundedpsbt([], [{w.getnewaddress(): 1}])["psbt"]
        processed = w.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        assert_equal(node.analyzepsbt(processed["psbt"])["next"], "extractor")
        res = w.sendall([w.getnewaddress()])
        assert_equal(res["complete"], True)
        assert res["txid"] in node.getrawmempool()


if __name__ == '__main__':
    WalletAuraQuantumSafeOnlyTest(__file__).main()
