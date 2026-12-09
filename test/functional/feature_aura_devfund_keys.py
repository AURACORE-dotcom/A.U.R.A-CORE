#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA dev-fund keyholder flow, end to end, with throwaway keys.

1. Three "keyholders" each create an ML-DSA-65 key with aura-util pqkey-generate.
2. Their public keys go into the chain (here regtest -devfundpubkey, on mainnet
   AURA_DEVFUND_PUBKEYS_MAIN), so every block pays 10% to their 2-of-3.
3. Two keyholders sign a spend of matured dev-fund coins with aura-util
   pqkey-sign, contrib/devfund/devfund-spend.py combines the signatures, and
   the node accepts it under the quantum-safe-only rule (-test=pqonly).
"""

import json
import os
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

from test_framework.messages import COIN
from test_framework.script import CScript, OP_2, OP_TRUE
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.test_node import ErrorMatch
from hashlib import sha256 as _sha256


def sha256(data):
    return _sha256(data).digest()

REGTEST_SUBSIDY = 50 * COIN
DEV_FUND = REGTEST_SUBSIDY // 10
MATURITY = 100


class AuraDevFundKeysTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_bitcoin_util()

    def setup_network(self):
        # Nodes start in run_test, once the keys exist.
        self.add_nodes(self.num_nodes)

    def util(self, *args, ok=True):
        res = subprocess.run(self.bins.util_argv() + list(args), capture_output=True, text=True)
        if ok:
            assert_equal(res.returncode, 0)
            return res.stdout
        assert res.returncode != 0
        return res.stderr

    def spend_tool(self, *args, ok=True):
        script = Path(self.config["environment"]["SRCDIR"]) / "contrib" / "devfund" / "devfund-spend.py"
        res = subprocess.run([sys.executable, str(script)] + list(args), capture_output=True, text=True)
        if ok:
            assert_equal(res.returncode, 0)
            return res.stdout
        assert res.returncode != 0
        return res.stderr

    def run_test(self):
        self.bins = self.get_binaries()
        self.dir = Path(self.options.tmpdir) / "keyholders"
        self.dir.mkdir()
        self.test_keygen()
        self.test_chain_and_spend()
        self.test_bad_options()

    def test_keygen(self):
        self.log.info("Each keyholder creates a key on their own computer")
        self.secret, self.public, self.fp = [], [], []
        for name in ["key1", "key2", "key3"]:
            sk, pk = self.dir / f"{name}-SECRET.txt", self.dir / f"{name}.pub"
            out = json.loads(self.util("pqkey-generate", str(sk), str(pk)))
            if os.name != "nt":
                assert_equal(stat.S_IMODE(sk.stat().st_mode), 0o600)
            self.secret.append(sk)
            self.public.append(pk)
            self.fp.append(out["fingerprint"])
            assert_equal(self.util("pqkey-fingerprint", str(pk)).strip(), out["fingerprint"])
        assert_equal(len(set(self.fp)), 3)

        self.log.info("Never overwrite a key")
        before = self.secret[0].read_text()
        assert "refusing to overwrite" in self.util("pqkey-generate", str(self.secret[0]), str(self.dir / "x.pub"), ok=False)
        assert_equal(self.secret[0].read_text(), before)

        self.log.info("A key restored from a paper backup gives the same public key")
        seed_line = next(line for line in before.splitlines() if line.startswith("seed:"))
        check_line = next(line for line in before.splitlines() if line.startswith("check:"))
        restored = self.dir / "restored.txt"
        restored.write_text("seed:" + seed_line[5:].upper().replace(" ", "  ") + "\n" + check_line + "\n")  # case and spacing do not matter
        shown = json.loads(self.util("pqkey-show", str(restored)))
        assert_equal(shown["fingerprint"], self.fp[0])
        pub_line = next(line for line in self.public[0].read_text().splitlines() if line.startswith("pubkey:"))
        assert_equal(shown["pubkey"], pub_line.split(":", 1)[1].strip())

        self.log.info("A copying mistake is caught by the checksum")
        groups = seed_line.split()
        groups[3] = groups[3][:-1] + ("0" if groups[3][-1] != "0" else "1")
        typo = self.dir / "typo.txt"
        typo.write_text(" ".join(groups) + "\n" + check_line + "\n")
        assert "checksum does not match" in self.util("pqkey-show", str(typo), ok=False)

        self.log.info("Cross-check the key against OpenSSL's ML-DSA, if available")
        try:
            from test_framework.aura_pq import PQKey
            seed = bytes.fromhex("".join(seed_line.split(":", 1)[1].split()))
            assert_equal(PQKey(seed).pubkey.hex(), shown["pubkey"])
        except ImportError:
            self.log.info("  (python cryptography >= 47 not installed; skipped)")

    def test_chain_and_spend(self):
        node = self.nodes[0]
        pubhex = [next(l for l in p.read_text().splitlines() if l.startswith("pubkey:")).split(":", 1)[1].strip() for p in self.public]
        self.log.info("Put the three public keys in the chain parameters (regtest: -devfundpubkey)")
        self.start_node(0, ["-test=devfund", "-test=pqonly"] + [f"-devfundpubkey={k}" for k in pubhex])

        addr = json.loads(self.util("-regtest", "devfund-address", *map(str, self.public)))
        # Any order of the key files gives the same address.
        addr2 = json.loads(self.util("-regtest", "devfund-address", *map(str, reversed(self.public))))
        assert_equal(addr["address"], addr2["address"])
        assert addr["address"].startswith("bcrt1z")  # witness v2

        miner_addr = encode_segwit_address("bcrt", 2, sha256(bytes(CScript([OP_TRUE]))))
        blocks = self.generatetoaddress(node, MATURITY + 2, miner_addr)

        self.log.info("Every block pays 10% to the keyholders' 2-of-3")
        cb = node.getblock(blocks[0], 2)["tx"][0]
        devfund_out = [o for o in cb["vout"] if o["scriptPubKey"]["hex"] == addr["script_pubkey"]]
        assert_equal(len(devfund_out), 1)
        assert_equal(devfund_out[0]["value"], Decimal(DEV_FUND) / COIN)
        assert_equal(devfund_out[0]["scriptPubKey"]["address"], addr["address"])

        self.log.info("Two keyholders sign a spend of two matured dev-fund outputs")
        utxos = []
        for h in blocks[:2]:
            tx = node.getblock(h, 2)["tx"][0]
            vout = next(o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == addr["script_pubkey"])
            utxos.append({"txid": tx["txid"], "vout": vout})
        dest = encode_segwit_address("bcrt", 2, sha256(bytes(CScript([OP_TRUE]))))
        pay = Decimal(2 * DEV_FUND) / COIN - Decimal("0.01")
        unsigned = node.createrawtransaction(utxos, [{dest: pay}])
        amount = str(Decimal(DEV_FUND) / COIN)
        spend = self.dir / "spend.json"
        spend.write_text(self.spend_tool("prepare", "--tx", unsigned, "--amount", amount, "--amount", amount,
                                         *sum([["--pubkey", str(p)] for p in self.public], [])))
        prepared = json.loads(spend.read_text())
        assert_equal(prepared["script_pubkey"], addr["script_pubkey"])
        assert_equal(prepared["fee"], "0.01000000")
        assert_equal(len(prepared["sighashes"]), 2)

        def sign(who, i):
            path = self.dir / f"sig-{who}-{i}.json"
            path.write_text(self.util("pqkey-sign", str(self.secret[who]), prepared["sighashes"][i]))
            return str(path)

        # Key 0 and key 2 sign; key 1 does not.
        key1_sigs = [sign(0, i) for i in range(2)]
        key3_sigs = [sign(2, i) for i in range(2)]

        self.log.info("One signature is not enough")
        err = self.spend_tool("finalize", str(spend), *key1_sigs, ok=False)
        assert "need signatures from 2 of the 3 keys" in err

        self.log.info("A tampered signature is refused by the node")
        bad = json.loads(Path(key3_sigs[0]).read_text())
        sig = bytearray.fromhex(bad["signature"])
        sig[100] ^= 1
        bad["signature"] = sig.hex()
        bad_path = self.dir / "bad.json"
        bad_path.write_text(json.dumps(bad))
        bad_tx = self.spend_tool("finalize", str(spend), *key1_sigs, str(bad_path), key3_sigs[1]).strip()
        res = node.testmempoolaccept([bad_tx])[0]
        assert not res["allowed"]
        self.log.info(f"  refused: {res['reject-reason']}")

        self.log.info("Two good signatures: the node accepts and mines the spend")
        signed = self.spend_tool("finalize", str(spend), *key1_sigs, *key3_sigs).strip()
        res = node.testmempoolaccept([signed])[0]
        assert res["allowed"], res
        assert_greater_than(2 * 3300, res["vsize"])  # about 3,200 vbytes per 2-of-3 input
        txid = node.sendrawtransaction(signed)
        block = self.generatetoaddress(node, 1, miner_addr)[0]
        assert txid in node.getblock(block)["tx"]
        self.stop_node(0)

    def test_bad_options(self):
        self.log.info("-devfundpubkey needs -test=devfund and exactly three keys")
        k = next(l for l in self.public[0].read_text().splitlines() if l.startswith("pubkey:")).split(":", 1)[1].strip()
        self.nodes[0].assert_start_raises_init_error([f"-devfundpubkey={k}"], "-devfundpubkey requires -test=devfund", match=ErrorMatch.PARTIAL_REGEX)
        self.nodes[0].assert_start_raises_init_error(["-test=devfund", f"-devfundpubkey={k}"], "exactly three times", match=ErrorMatch.PARTIAL_REGEX)
        self.nodes[0].assert_start_raises_init_error(["-test=devfund"] + [f"-devfundpubkey={k}"] * 3, "three different", match=ErrorMatch.PARTIAL_REGEX)


if __name__ == "__main__":
    AuraDevFundKeysTest(__file__).main()
