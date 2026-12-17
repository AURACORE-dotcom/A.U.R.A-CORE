#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PROPOSED soft fork "compactpq": witness v3 outputs with smaller ML-DSA-44 signatures.

Prototype test. node0 knows the deployment and its miners signal for it (BIP 9,
regtest: 144-block periods, 108 signalling blocks needed); node1 runs today's rules
(as a node that hasn't upgraded would); node2 knows the deployment but its miner
doesn't signal. Shows that:
- the rules only switch on after miners signal (started -> locked_in -> active);
- before activation, nobody can create a v3 output through relay (it would be anyone-can-spend);
- after activation, v3 outputs are created and spent with ML-DSA-44 (signed by OpenSSL);
- witness v2 (ML-DSA-65) coins keep working unchanged;
- an old node follows the upgraded chain (soft fork), but would also accept a block that
  breaks the new rules, which is why most mining power must upgrade before activation.
"""

from decimal import Decimal

from test_framework.aura_pq import (
    PQ44Key,
    PQ44_SIGNATURE_SIZE,
    PQKey,
    pq44_output_script,
    pq44_sign,
    pq_output_script,
    pq_sign,
    pq_single_script,
)
from test_framework.blocktools import COINBASE_MATURITY, add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_CHECKSIG, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PERIOD = 144
VBPARAMS = "-vbparams=compactpq:0:9999999999"
NO_SIGNAL = "-blockversion=536870912"  # 0x20000000: version bits, none set


class AuraCompactPQTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-test=pqonly", VBPARAMS, "-acceptnonstdtxn=0"],
            ["-test=pqonly", "-acceptnonstdtxn=0"],
            ["-test=pqonly", VBPARAMS, NO_SIGNAL, "-acceptnonstdtxn=0"],
        ]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def sync_all(self, nodes=None):
        super().sync_all(nodes or self.nodes[:2])

    def status(self, node):
        return node.getdeploymentinfo()["deployments"]["compactpq"]["bip9"]["status"]

    def make_tx(self, prev_txid, prev_out, outputs, witness_fn, script):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(prev_txid, 0))]
        tx.vout = outputs
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness_fn(tx, [prev_out]) + [bytes(script)]
        return tx

    def run_test(self):
        node, old = self.nodes[:2]
        anyone = CScript([OP_TRUE])
        anyone_spk = pq_output_script(anyone)
        mine_to = f"raw({anyone_spk.hex()})"
        self.log.info("Miners who don't signal never switch the rules on")
        lazy = self.nodes[2]
        self.generatetodescriptor(lazy, 3 * PERIOD, mine_to, sync_fun=self.no_op)
        assert_equal(self.status(lazy), "started")
        assert not lazy.getdeploymentinfo()["deployments"]["compactpq"]["active"]

        hashes = self.generatetodescriptor(node, COINBASE_MATURITY + 5, mine_to)

        def coinbase(i):
            cb = node.getblock(hashes[i], 2)["tx"][0]
            out = CTxOut(int(Decimal(str(cb["vout"][0]["value"])) * COIN), CScript(bytes.fromhex(cb["vout"][0]["scriptPubKey"]["hex"])))
            return int(cb["txid"], 16), out

        def from_anyone(i, spk):
            txid, out = coinbase(i)
            return self.make_tx(txid, out, [CTxOut(out.nValue - 20000, spk)], lambda t, s: [], anyone)

        alice = PQ44Key(bytes([0x44]) * 32)
        alice_script = CScript([alice.pubkey, OP_CHECKSIG])
        alice_spk = pq44_output_script(alice_script)

        self.log.info("Before activation: not active, and v3 outputs are refused by relay")
        info = node.getdeploymentinfo()["deployments"]["compactpq"]
        assert_equal(info["type"], "bip9")
        assert not info["active"]
        assert "compactpq" not in old.getdeploymentinfo()["deployments"]  # not scheduled for the old node
        early = from_anyone(0, alice_spk)
        assert_equal(node.testmempoolaccept([early.serialize().hex()])[0]["reject-reason"], "unspendable-witness-output")

        self.log.info("Signalling miners: started -> locked_in -> active")
        self.generatetodescriptor(node, 2 * PERIOD - 1 - node.getblockcount(), mine_to)
        assert_equal(self.status(node), "started")
        assert_equal(node.getblock(node.getbestblockhash())["version"] & (1 << 3), 1 << 3)
        self.generatetodescriptor(node, PERIOD - 1, mine_to)
        assert_equal(self.status(node), "locked_in")
        assert_equal(node.testmempoolaccept([early.serialize().hex()])[0]["reject-reason"], "unspendable-witness-output")
        self.generatetodescriptor(node, 1, mine_to)
        # The next block enforces the rules, so relay now accepts v3 outputs.
        assert_equal(node.getdeploymentinfo()["deployments"]["compactpq"]["bip9"]["status_next"], "active")
        assert node.testmempoolaccept([early.serialize().hex()])[0]["allowed"]
        self.generatetodescriptor(node, 1, mine_to)
        assert_equal(self.status(node), "active")
        assert node.getdeploymentinfo()["deployments"]["compactpq"]["active"]

        self.log.info("After activation: pay a witness v3 (ML-DSA-44) output")
        fund = from_anyone(1, alice_spk)
        node.sendrawtransaction(fund.serialize().hex())
        self.generatetodescriptor(node, 1, mine_to)
        assert_equal(node.gettxout(fund.txid_hex, 0)["scriptPubKey"]["address"][:6], "bcrt1r")  # mainnet: aura1r... (v2 is aura1z...)

        dest = pq_output_script(anyone)
        value = fund.vout[0].nValue - 30000

        def alice_wit(key=alice):
            return lambda t, s: [pq44_sign(key, t, s, 0, alice_script)]

        self.log.info("A wrong ML-DSA-44 signature is refused")
        thief = PQ44Key(bytes([0x45]) * 32)
        bad = self.make_tx(fund.txid_int, fund.vout[0], [CTxOut(value, dest)], alice_wit(thief), alice_script)
        res = node.testmempoolaccept([bad.serialize().hex()])[0]
        assert not res["allowed"]
        assert "ML-DSA" in res["reject-reason"], res["reject-reason"]

        self.log.info("The right signature spends it; compare its size with a witness v2 spend")
        good = self.make_tx(fund.txid_int, fund.vout[0], [CTxOut(value, dest)], alice_wit(), alice_script)
        assert_equal(len(good.wit.vtxinwit[0].scriptWitness.stack[0]), PQ44_SIGNATURE_SIZE)
        txid = node.sendrawtransaction(good.serialize().hex())
        block = self.generatetodescriptor(node, 1, mine_to)[0]
        assert txid in node.getblock(block)["tx"]
        v3_vsize = node.getrawtransaction(txid, True, block)["vsize"]

        bob = PQKey(bytes([0x65]) * 32)
        bob_script = pq_single_script(bob)
        fund2 = from_anyone(2, pq_output_script(bob_script))
        node.sendrawtransaction(fund2.serialize().hex())
        self.generatetodescriptor(node, 1, mine_to)
        v2_spend = self.make_tx(fund2.txid_int, fund2.vout[0], [CTxOut(fund2.vout[0].nValue - 30000, dest)],
                                lambda t, s: [pq_sign(bob, t, s, 0, bob_script)], bob_script)
        txid2 = node.sendrawtransaction(v2_spend.serialize().hex())
        block2 = self.generatetodescriptor(node, 1, mine_to)[0]
        v2_vsize = node.getrawtransaction(txid2, True, block2)["vsize"]
        self.log.info(f"1-in 1-out spend: witness v2 (ML-DSA-65) {v2_vsize} vB, witness v3 (ML-DSA-44) {v3_vsize} vB")
        assert v3_vsize < v2_vsize * 0.75

        self.log.info("The old node followed every block (the change is a soft fork)")
        self.sync_blocks(self.nodes[:2])
        assert_equal(old.getbestblockhash(), node.getbestblockhash())

        self.log.info("Risk: a block that steals a v3 coin is refused by upgraded nodes but accepted by old ones")
        fund3 = from_anyone(3, alice_spk)
        node.sendrawtransaction(fund3.serialize().hex())
        self.generatetodescriptor(node, 1, mine_to)
        self.sync_blocks(self.nodes[:2])
        steal = self.make_tx(fund3.txid_int, fund3.vout[0], [CTxOut(fund3.vout[0].nValue - 30000, dest)], alice_wit(thief), alice_script)
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        blk = create_block(int(tip, 16), create_coinbase(height, script_pubkey=anyone_spk), ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=[steal])
        add_witness_commitment(blk)
        blk.solve()
        self.disconnect_nodes(0, 1)
        res = node.submitblock(blk.serialize().hex())
        assert res is not None, "an upgraded node must refuse the block"
        assert_equal(old.submitblock(blk.serialize().hex()), None)
        assert_equal(old.getbestblockhash(), blk.hash_hex)
        assert node.getbestblockhash() != blk.hash_hex
        self.log.info("Upgraded and old nodes now disagree: activation must wait for most miners to upgrade")


if __name__ == '__main__':
    AuraCompactPQTest(__file__).main()
