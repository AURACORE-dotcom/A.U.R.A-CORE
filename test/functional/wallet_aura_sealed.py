#!/usr/bin/env python3
# Copyright (c) 2027 The AURA Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA wallet: an encrypted wallet file keeps no plain master public key, and restoring an
encrypted backup can scan with the passphrase.

A pq() key is derived from the wallet's master private key. A future quantum computer could turn a
plain master public key back into that private key, so an encrypted wallet seals it:
- a new encrypted wallet's file holds neither the master public key nor the master xpub;
- it works while locked (new addresses, balance, restart) and after unlocking (signing);
- addresses and keys are exactly the ones an unsealed wallet has;
- a wallet made in the earlier format is sealed the first time it is unlocked, with the same
  addresses and balance, and its file is rewritten;
- backups are sealed; an older encrypted backup restored without the passphrase warns when it
  could not look far enough ahead, and restored with the passphrase it finds every payment.
"""

import os

from test_framework.address import base58_to_byte
from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PASS = "correct horse battery staple"


def master_pubkey(node_wallet):
    """The master public key and xpub of the wallet's first descriptor (the wallet must be unlocked)."""
    priv = node_wallet.listdescriptors(True)["descriptors"][0]["desc"]
    public = node_wallet.getdescriptorinfo(priv)["descriptor"]  # pq(tpub<root>/9000h/.../0/*)
    xpub = public[public.index("(") + 1:].split("/")[0]
    payload, _ = base58_to_byte(xpub)
    return payload[-33:], xpub


def file_bytes(node, name):
    with open(os.path.join(node.wallets_path, name, "wallet.dat"), "rb") as f:
        return f.read()


class WalletAuraSealedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=pqonly", "-fallbackfee=0.0001", "-keypool=10", "-deprecatedrpc=encryptwallet"]]
        self.wallet_names = []

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, node):
        self.generatetoaddress(node, 1, self.mine_addr)

    def assert_sealed(self, node, name, pubkey, xpub):
        data = file_bytes(node, name)
        assert pubkey not in data, f"{name}: master public key found in the file"
        assert xpub.encode() not in data, f"{name}: master xpub found in the file"

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        self.mine_addr = miner.getnewaddress()
        self.generatetoaddress(node, 110, self.mine_addr)

        self.log.info("A new encrypted wallet seals its master public key")
        node.createwallet(wallet_name="sealed", passphrase=PASS)
        w = node.get_wallet_rpc("sealed")
        assert "sealed_descriptors" in w.getwalletinfo()["flags"]
        addrs = [w.getnewaddress() for _ in range(3)]
        w.walletpassphrase(PASS, 60)
        pub, xpub = master_pubkey(w)
        descs_priv = w.listdescriptors(True)["descriptors"]
        w.walletlock()
        descs_pub = w.listdescriptors()["descriptors"]
        node.unloadwallet("sealed")
        self.assert_sealed(node, "sealed", pub, xpub)

        self.log.info("It works while locked, across a restart")
        self.restart_node(0)
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")
        node.loadwallet("sealed")
        w = node.get_wallet_rpc("sealed")
        assert_equal(w.listdescriptors()["descriptors"], descs_pub)
        for a in addrs:
            assert w.getaddressinfo(a)["ismine"]
            assert w.getaddressinfo(a)["solvable"]
        new_addr = w.getnewaddress()
        miner.sendtoaddress(new_addr, 5)
        self.mine(node)
        assert_equal(w.getbalance(), 5)
        assert_raises_rpc_error(-13, "walletpassphrase", w.sendtoaddress, miner.getnewaddress(), 1)

        self.log.info("After unlocking it signs, and its keys are the same as before")
        assert_raises_rpc_error(-14, "incorrect", w.walletpassphrase, "wrong", 60)
        w.walletpassphrase(PASS, 60)
        assert_equal(w.listdescriptors(True)["descriptors"][0]["desc"], descs_priv[0]["desc"])
        w.sendtoaddress(miner.getnewaddress(), 1)
        self.mine(node)
        assert w.getbalance() < 4
        w.walletlock()
        node.unloadwallet("sealed")
        self.assert_sealed(node, "sealed", pub, xpub)

        self.log.info("Passphrase change keeps the sealed wallet working")
        node.loadwallet("sealed")
        w = node.get_wallet_rpc("sealed")
        w.walletpassphrasechange(PASS, PASS + "2")
        w.walletpassphrase(PASS + "2", 60)
        w.sendtoaddress(miner.getnewaddress(), 1)
        w.walletpassphrasechange(PASS + "2", PASS)
        w.walletlock()

        self.log.info("A wallet in the earlier format is sealed on first unlock, with the same addresses")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-walletsealdescriptors=0"])
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")
        node.createwallet(wallet_name="old", passphrase=PASS)
        old = node.get_wallet_rpc("old")
        assert "sealed_descriptors" not in old.getwalletinfo()["flags"]
        old_addrs = [old.getnewaddress() for _ in range(5)]
        for a in old_addrs:
            miner.sendtoaddress(a, 1)
        self.mine(node)
        old.walletpassphrase(PASS, 60)
        old_pub, old_xpub = master_pubkey(old)
        old_priv = old.listdescriptors(True)["descriptors"]
        old.walletlock()
        node.unloadwallet("old")
        assert old_pub in file_bytes(node, "old")  # the problem being fixed
        old_backup = os.path.join(self.options.tmpdir, "old-format-backup.dat")
        with open(old_backup, "wb") as f:
            f.write(file_bytes(node, "old"))

        self.restart_node(0)
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")
        node.loadwallet("old")
        old = node.get_wallet_rpc("old")
        assert "sealed_descriptors" not in old.getwalletinfo()["flags"]  # not sealed while locked
        old.walletpassphrase(PASS, 60)
        assert "sealed_descriptors" in old.getwalletinfo()["flags"]
        assert_equal(old.listdescriptors(True)["descriptors"], old_priv)
        assert_equal(old.getbalance(), 5)
        old.sendtoaddress(miner.getnewaddress(), 1)
        old.walletlock()
        node.unloadwallet("old")
        self.assert_sealed(node, "old", old_pub, old_xpub)
        node.loadwallet("old")
        old = node.get_wallet_rpc("old")
        for a in old_addrs:
            assert old.getaddressinfo(a)["ismine"]

        self.log.info("encryptwallet seals an existing wallet")
        node.createwallet("plain")
        plain = node.get_wallet_rpc("plain")
        plain_addr = plain.getnewaddress()
        plain_pub, plain_xpub = master_pubkey(plain)
        plain.encryptwallet(PASS)
        assert "sealed_descriptors" in plain.getwalletinfo()["flags"]
        assert plain.getaddressinfo(plain_addr)["ismine"]
        node.unloadwallet("plain")
        self.assert_sealed(node, "plain", plain_pub, plain_xpub)

        self.log.info("An imported private descriptor is sealed too")
        node.loadwallet("plain")
        plain = node.get_wallet_rpc("plain")
        plain.walletpassphrase(PASS, 60)
        other_priv = old_priv[0]["desc"].split("#")[0].replace("/0/*)", "/7/*)")
        other_pub = plain.getdescriptorinfo(other_priv)["descriptor"]
        other_root = other_pub[other_pub.index("(") + 1:].split("/")[0]
        res = plain.importdescriptors([{"desc": descsum_create(other_priv), "timestamp": "now", "range": [0, 5]}])
        assert res[0]["success"], res
        plain.walletlock()
        node.unloadwallet("plain")
        assert other_root.encode() not in file_bytes(node, "plain")
        assert base58_to_byte(other_root)[0][-33:] not in file_bytes(node, "plain")
        node.loadwallet("plain")

        self.log.info("Backups are sealed")
        bak = os.path.join(self.options.tmpdir, "sealed-backup.dat")
        old.backupwallet(bak)
        with open(bak, "rb") as f:
            data = f.read()
        assert old_pub not in data and old_xpub.encode() not in data
        node.restorewallet("restored_sealed", bak)
        r = node.get_wallet_rpc("restored_sealed")
        assert_equal(r.getbalance(), old.getbalance())
        r.walletpassphrase(PASS, 60)
        assert_equal(r.listdescriptors(True)["descriptors"][0]["desc"], old_priv[0]["desc"])
        r.walletlock()

        self.log.info("An old encrypted backup: 25 payments past its 10 prepared addresses")
        node.createwallet(wallet_name="gap", passphrase=PASS)
        gap = node.get_wallet_rpc("gap")
        gap_bak = os.path.join(self.options.tmpdir, "gap-backup.dat")
        gap.backupwallet(gap_bak)
        gap.walletpassphrase(PASS, 600)
        for _ in range(25):
            miner.sendtoaddress(gap.getnewaddress(), 1)
            self.mine(node)
        assert_equal(gap.getbalance(), 25)

        res = node.restorewallet("gap_locked", gap_bak)
        assert any("could only look" in warning for warning in res.get("warnings", [])), res
        assert node.get_wallet_rpc("gap_locked").getbalance() < 25

        assert_raises_rpc_error(-4, "passphrase entered was incorrect", node.restorewallet, "gap_wrong", gap_bak, None, "wrong")
        assert not os.path.exists(os.path.join(node.wallets_path, "gap_wrong", "wallet.dat"))

        res = node.restorewallet(wallet_name="gap_unlocked", backup_file=gap_bak, passphrase=PASS)
        assert not any("could only look" in warning for warning in res.get("warnings", [])), res
        g = node.get_wallet_rpc("gap_unlocked")
        assert_equal(g.getbalance(), 25)
        assert_equal(g.getwalletinfo()["unlocked_until"], 0)  # locked again after the scan

        self.log.info("loadwallet takes the passphrase too; an unencrypted wallet ignores it with a warning")
        os.makedirs(os.path.join(node.wallets_path, "gap_copy"))
        with open(gap_bak, "rb") as src, open(os.path.join(node.wallets_path, "gap_copy", "wallet.dat"), "wb") as dst:
            dst.write(src.read())
        node.loadwallet(filename="gap_copy", passphrase=PASS)
        assert_equal(node.get_wallet_rpc("gap_copy").getbalance(), 25)

        self.log.info("The wallet restored without the passphrase finds the rest after unlock + rescanblockchain")
        gl = node.get_wallet_rpc("gap_locked")
        gl.walletpassphrase(PASS, 60)
        while gl.getbalance() < 25:
            before = gl.getbalance()
            gl.rescanblockchain()
            assert gl.getbalance() > before
        assert_equal(gl.getbalance(), 25)
        node.unloadwallet("miner")
        res = node.loadwallet(filename="miner", passphrase=PASS)
        assert any("not encrypted" in warning for warning in res["warnings"]), res

        self.log.info("The old-format backup still restores, and is sealed on unlock")
        node.restorewallet(wallet_name="from_old_backup", backup_file=old_backup, passphrase=PASS)
        ob = node.get_wallet_rpc("from_old_backup")
        assert "sealed_descriptors" in ob.getwalletinfo()["flags"]
        assert_equal(ob.getbalance(), old.getbalance())
        node.unloadwallet("from_old_backup")
        self.assert_sealed(node, "from_old_backup", old_pub, old_xpub)


if __name__ == "__main__":
    WalletAuraSealedTest(__file__).main()
