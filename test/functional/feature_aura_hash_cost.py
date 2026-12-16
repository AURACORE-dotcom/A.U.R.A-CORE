#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Attack test: witness v2 scripts that hash large stack items over and over.

Witness v2 has no opcode limit (like tapscript) but allows stack items of up to
4,096 bytes (policy: 3,310, to fit ML-DSA-65 signatures) where Bitcoin's
tapscript policy allows 80. A script that repeats OP_DUP OP_RIPEMD160 OP_DROP
hashes a whole item for every 3 bytes of script: one standard-sized
transaction hashed ~280 MB and took over a second to check, and a peer could
make it fail at the very end so it never pays a fee.

Policy now allows at most MAX_STANDARD_PQ_SCRIPT_HASH_OPS (16) hashing opcodes
in a standard witness v2 script. Consensus is unchanged: with AURA_DOS_REPORT=1
the test also times a full 4 MB block of such spends (miners can still make one).
"""

from decimal import Decimal
import os
import time

from test_framework.aura_pq import pq_output_script
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_DROP, OP_DUP, OP_EQUAL, OP_RIPEMD160, OP_SHA256, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ANYONE = CScript([OP_TRUE])
ANYONE_SPK = pq_output_script(ANYONE)


def hash_script(n_ops):
    return CScript(bytes([OP_DUP, OP_RIPEMD160, OP_DROP]) * n_ops + bytes([OP_DROP, OP_TRUE]))


class AuraHashCostTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-test=pqonly", "-acceptnonstdtxn=0", "-par=1", "-maxmempool=1000"]]

    def mine(self, n=1):
        return self.generatetodescriptor(self.nodes[0], n, f"raw({ANYONE_SPK.hex()})")

    def tx(self, inputs, outputs, witnesses):
        t = CTransaction()
        t.version = 2
        t.vin = [CTxIn(COutPoint(txid, vout)) for (txid, vout, *_) in inputs]
        t.vout = [CTxOut(v, spk) for (v, spk) in outputs]
        t.wit.vtxinwit = [CTxInWitness() for _ in inputs]
        for i, w in enumerate(witnesses):
            t.wit.vtxinwit[i].scriptWitness.stack = list(w)
        return t

    def fund(self, script, n):
        node = self.nodes[0]
        out = []
        while len(out) < n:
            txid, vout, value = self.utxos.pop()
            k = min(200, n - len(out))
            each = (value - 100_000) // k
            f = self.tx([(txid, vout)], [(each, pq_output_script(script))] * k, [[bytes(ANYONE)]])
            node.sendrawtransaction(f.serialize().hex())
            out += [(f.txid_int, i, each) for i in range(k)]
        self.mine(1)
        return out

    def run_test(self):
        node = self.nodes[0]
        self.mine(200)
        self.utxos = []
        for h in range(1, 101):
            cb = node.getblock(node.getblockhash(h), 2)["tx"][0]
            for i, o in enumerate(cb["vout"]):
                if o["scriptPubKey"]["hex"] == ANYONE_SPK.hex():
                    self.utxos.append((int(cb["txid"], 16), i, int(Decimal(str(o["value"])) * COIN)))

        self.log.info("A real hash lock (one OP_SHA256) is standard")
        preimage = b"\x42" * 32
        from test_framework.aura_pq import sha256
        lock = CScript([OP_SHA256, sha256(preimage), OP_EQUAL])
        coin = self.fund(lock, 1)
        t = self.tx(coin, [(coin[0][2] - 100_000, ANYONE_SPK)], [[preimage, bytes(lock)]])
        assert_equal(node.testmempoolaccept([t.serialize().hex()])[0]["allowed"], True)

        self.log.info("16 hashing opcodes are standard, 17 are not")
        coins = self.fund(hash_script(16), 1) + self.fund(hash_script(17), 1)
        item = b"\x01" * 3310
        ok = self.tx(coins[:1], [(coins[0][2] - 100_000, ANYONE_SPK)], [[item, bytes(hash_script(16))]])
        bad = self.tx(coins[1:], [(coins[1][2] - 100_000, ANYONE_SPK)], [[item, bytes(hash_script(17))]])
        assert_equal(node.testmempoolaccept([ok.serialize().hex()])[0]["allowed"], True)
        res = node.testmempoolaccept([bad.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")

        self.log.info("Policy-sized attack (8,000-byte script, 3,310-byte item, 32 inputs) is refused before hashing")
        script = hash_script((8000 - 2) // 3)
        assert len(script) <= 8000
        n_in = 32
        coins = self.fund(script, n_in)
        t = self.tx(coins, [(sum(c[2] for c in coins) - 2_000_000, ANYONE_SPK)], [[item, bytes(script)]] * n_in)
        weight = len(t.serialize_without_witness()) * 3 + len(t.serialize())
        start = time.time()
        res = node.testmempoolaccept([t.serialize().hex()])[0]
        elapsed = time.time() - start
        hashed = n_in * ((8000 - 2) // 3) * 3310
        self.log.info(f"  weight {weight}, would hash {hashed / 1e6:.0f} MB: allowed={res['allowed']} "
                      f"{res.get('reject-reason', '')}, mempool check {elapsed:.2f} s")
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "bad-witness-nonstandard")
        assert elapsed < 0.5, f"mempool check took {elapsed:.2f} s"

        if not os.environ.get("AURA_DOS_REPORT"):
            return
        self.log.info("Consensus still allows it: a full block of 10,000-byte scripts over 4,096-byte items")
        script = hash_script((10000 - 2) // 3)
        item = b"\x01" * 4096
        per_input = len(script) + len(item) + 4 + 41 * 4
        n_in = (3_990_000 - 4000) // per_input
        coins = self.fund(script, n_in)
        txs = []
        for i in range(0, n_in, 20):
            chunk = coins[i:i + 20]
            txs.append(self.tx(chunk, [(sum(c[2] for c in chunk) - 100_000, ANYONE_SPK)], [[item, bytes(script)]] * len(chunk)))
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        cb = create_coinbase(height=tmpl["height"])
        cb.vout = [CTxOut(tmpl["coinbasevalue"], ANYONE_SPK)]
        b = create_block(tmpl=tmpl, coinbase=cb, txlist=txs)
        add_witness_commitment(b)
        b.solve()
        weight = len(b.serialize(with_witness=False)) * 3 + len(b.serialize())
        start = time.time()
        res = node.submitblock(b.serialize().hex())
        elapsed = time.time() - start
        hashed = n_in * ((10000 - 2) // 3) * 4096
        self.log.info(f"  block weight {weight}, {n_in} inputs, submitblock -> {res}, "
                      f"{hashed / 1e9:.2f} GB hashed, validation {elapsed:.2f} s (-par=1)")
        assert_equal(res, None)


if __name__ == '__main__':
    AuraHashCostTest(__file__).main()
