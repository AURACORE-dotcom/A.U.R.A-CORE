#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA witness v2: post-quantum (ML-DSA-65) outputs, end to end.

Signatures are made with OpenSSL's ML-DSA (Python cryptography), not aurad's
library. Regtest uses -test=pq (witness v2 on) and -test=pqonly (witness v2 on,
and every new output must be quantum-safe), the rule AURA chains can switch on.
"""

from decimal import Decimal

from test_framework.aura_pq import (
    PQKey,
    PQ_SIGNATURE_SIZE,
    pq_multi_script,
    pq_output_script,
    pq_sign,
    pq_single_script,
)
from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import CScript, OP_RETURN, OP_TRUE, SIGHASH_ALL, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet


class AuraPQTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # node0 and node1 share a -test=pq chain; node2 runs -test=pqonly on its own.
        self.extra_args = [["-test=pq"], ["-test=pq"], ["-test=pqonly"]]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def sync_all(self, nodes=None):
        # node2 is on its own chain.
        super().sync_all(nodes or self.nodes[:2])

    def spend(self, prev_tx, vout, script, value, out_spk, witness_fn):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(prev_tx.txid_int, vout))]
        tx.vout = [CTxOut(value, out_spk)]
        spent = [prev_tx.vout[vout]]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness_fn(tx, spent) + [bytes(script)]
        return tx

    def run_test(self):
        self.test_pq_chain()
        self.test_pq_only_chain()

    def test_pq_chain(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, COINBASE_MATURITY + 1)

        self.log.info("Fund a single-key witness v2 output (OP_2 <SHA256(script)>)")
        alice = PQKey(bytes(range(32)))
        alice_script = pq_single_script(alice)
        funding = wallet.send_to(from_node=node, scriptPubKey=pq_output_script(alice_script), amount=10 * COIN)
        self.generate(node, 1)
        assert_equal(node.gettxout(funding["txid"], 1)["scriptPubKey"]["type"], "witness_unknown")

        self.log.info("Build a 2-of-3 witness v2 output: pk1 CHECKSIG pk2 CHECKSIGADD pk3 CHECKSIGADD 2 NUMEQUAL")
        keys = [PQKey(bytes([i]) * 32) for i in (1, 2, 3)]
        multi_script, sorted_keys = pq_multi_script(2, keys)
        multi_spk = pq_output_script(multi_script)

        def alice_wit(hash_type=0):
            return lambda tx, spent: [pq_sign(alice, tx, spent, 0, alice_script, hash_type)]

        value = 10 * COIN - 20000
        tx = self.spend(funding["tx"], 1, alice_script, value, multi_spk, alice_wit())
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[0]), PQ_SIGNATURE_SIZE)

        self.log.info("A wrong signature is refused by the mempool")
        bob = PQKey(bytes([9]) * 32)
        bad = self.spend(funding["tx"], 1, alice_script, value, multi_spk, lambda tx, spent: [pq_sign(bob, tx, spent, 0, alice_script)])
        res = node.testmempoolaccept([bad.serialize().hex()])[0]
        assert not res["allowed"]
        assert "Invalid ML-DSA-65 signature" in res["reject-reason"], res["reject-reason"]
        tampered = self.spend(funding["tx"], 1, alice_script, value, multi_spk, alice_wit())
        sig = bytearray(tampered.wit.vtxinwit[0].scriptWitness.stack[0])
        sig[5] ^= 1
        tampered.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(sig)
        assert not node.testmempoolaccept([tampered.serialize().hex()])[0]["allowed"]
        # The signature commits to the outputs: change one and it no longer verifies.
        moved = self.spend(funding["tx"], 1, alice_script, value - 1, multi_spk, alice_wit())
        moved.wit.vtxinwit[0].scriptWitness.stack[0] = tx.wit.vtxinwit[0].scriptWitness.stack[0]
        assert not node.testmempoolaccept([moved.serialize().hex()])[0]["allowed"]

        self.log.info("A good signature spends it, through the mempool, into a block, and node1 validates that block")
        for hash_type in (SIGHASH_ALL, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY):
            alt = self.spend(funding["tx"], 1, alice_script, value, multi_spk, alice_wit(hash_type))
            assert node.testmempoolaccept([alt.serialize().hex()])[0]["allowed"]
        txid = node.sendrawtransaction(tx.serialize().hex())
        self.sync_mempools([self.nodes[0], self.nodes[1]])
        assert txid in self.nodes[1].getrawmempool()
        block = self.generate(node, 1)[0]
        assert txid in self.nodes[1].getblock(block)["tx"]

        self.log.info("Spend the 2-of-3 with any two of the three keys")
        out_spk = pq_output_script(alice_script)
        k1, k2, k3 = sorted_keys

        def multi_wit(signers):
            # Arguments are consumed last key first.
            return lambda t, spent: [pq_sign(k, t, spent, 0, multi_script) if k in signers else b"" for k in (k3, k2, k1)]

        one_sig = self.spend(tx, 0, multi_script, value - 50000, out_spk, multi_wit([k1]))
        assert not node.testmempoolaccept([one_sig.serialize().hex()])[0]["allowed"]
        for signers in ([k1, k2], [k1, k3], [k2, k3]):
            ok = self.spend(tx, 0, multi_script, value - 50000, out_spk, multi_wit(signers))
            assert node.testmempoolaccept([ok.serialize().hex()])[0]["allowed"]
        spend_txid = node.sendrawtransaction(ok.serialize().hex())
        self.sync_mempools([self.nodes[0], self.nodes[1]])
        block = self.generate(node, 1)[0]
        assert spend_txid in self.nodes[1].getblock(block)["tx"]
        weight = node.getrawtransaction(spend_txid, True, block)["weight"]
        self.log.info(f"2-of-3 spend weight: {weight} WU ({weight / 4:.0f} vbytes)")

        self.log.info("Classical outputs still work on -test=pq (the quantum-safe-only rule is off)")
        wallet.send_self_transfer(from_node=node)
        self.generate(node, 1)

        self.log.info("Restart node1 with -reindex: blocks with ML-DSA spends validate from disk")
        self.restart_node(1, extra_args=["-test=pq", "-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks([self.nodes[0], self.nodes[1]])

    def test_pq_only_chain(self):
        node = self.nodes[2]
        self.log.info("-test=pqonly: a miner cannot pay a classical address")
        classical = MiniWallet(node)  # pays a witness v0 (P2WSH) output
        assert_raises_rpc_error(-5, "quantum-safe", self.generatetoaddress, node, 1, classical.get_address(), sync_fun=self.no_op)

        self.log.info("Mine to a witness v2 output instead")
        anyone = CScript([OP_TRUE])
        anyone_spk = pq_output_script(anyone)
        hashes = self.generatetodescriptor(node, COINBASE_MATURITY + 1, f"raw({anyone_spk.hex()})", sync_fun=self.no_op)
        coinbase = node.getblock(hashes[0], 2)["tx"][0]
        cb_tx = CTransaction()
        cb_tx.vout = [CTxOut(int(Decimal(str(o["value"])) * COIN), CScript(bytes.fromhex(o["scriptPubKey"]["hex"]))) for o in coinbase["vout"]]
        cb_txid = int(coinbase["txid"], 16)

        def spend_to(spk):
            t = CTransaction()
            t.version = 2
            t.vin = [CTxIn(COutPoint(cb_txid, 0))]
            t.vout = [CTxOut(cb_tx.vout[0].nValue - 10000, spk)]
            t.wit.vtxinwit = [CTxInWitness()]
            t.wit.vtxinwit[0].scriptWitness.stack = [bytes(anyone)]
            return t

        self.log.info("New classical outputs are refused by the mempool and in blocks")
        classical_tx = spend_to(classical.get_output_script())
        res = node.testmempoolaccept([classical_tx.serialize().hex()])[0]
        assert_equal(res["reject-reason"], "bad-txns-classical-output")
        assert_raises_rpc_error(-25, "bad-txns-classical-output", self.generateblock, node, f"raw({anyone_spk.hex()})", [classical_tx.serialize().hex()], sync_fun=self.no_op)
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        mtp = node.getblockheader(tip)["mediantime"]

        def make_block(txs, coinbase_spk=anyone_spk):
            block = create_block(int(tip, 16), create_coinbase(height, script_pubkey=coinbase_spk), ntime=mtp + 1, txlist=txs)
            add_witness_commitment(block)
            block.solve()
            return block.serialize().hex()

        assert_equal(node.submitblock(make_block([classical_tx])), "bad-txns-classical-output")
        # The coinbase is held to the same rule.
        assert_equal(node.submitblock(make_block([], classical.get_output_script())), "bad-txns-classical-output")
        assert_equal(node.submitblock(make_block([])), None)

        self.log.info("Quantum-safe outputs are fine")
        key = PQKey(bytes([7]) * 32)
        good = spend_to(pq_output_script(pq_single_script(key)))
        node.sendrawtransaction(good.serialize().hex())
        self.generatetodescriptor(node, 1, f"raw({anyone_spk.hex()})", sync_fun=self.no_op)
        assert_equal(node.getmempoolinfo()["size"], 0)


if __name__ == '__main__':
    AuraPQTest(__file__).main()
