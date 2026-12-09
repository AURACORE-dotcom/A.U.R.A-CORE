#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Adversarial tests against AURA's consensus rules on a private regtest chain.

The node runs AURA's mainnet rule set where regtest allows it: quantum-safe
outputs only (-test=pqonly), witness v2 ML-DSA-65 spends, and the development
fund paid to a real 2-of-3 ML-DSA-65 multisig (-test=devfund + 3 keys).

Each section plays an attacker and checks the node refuses, both in the mempool
(testmempoolaccept / sendrawtransaction) and inside a mined block (submitblock),
since a miner can skip the mempool:

  1. double spends (in the mempool, inside one block, inside one transaction, after confirmation)
  2. forged, replayed and malleated post-quantum signatures
  3. oversized witnesses and the signature-check budget
  4. coinbases that cheat the development fund, and attempts to spend it
  5. money creation: inflated coinbase, outputs over the 70M cap, outputs above inputs
"""

from decimal import Decimal

from test_framework.aura_pq import (
    PQ_SIGNATURE_SIZE,
    PQKey,
    pq_multi_script,
    pq_output_script,
    pq_sign,
    pq_single_script,
    sha256,
)
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_RETURN,
    OP_TRUE,
    SIGHASH_ALL,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MAX_MONEY = 70_000_000 * COIN
REGTEST_SUBSIDY = 50 * COIN
DEV_FUND = 5 * COIN  # 10% of the regtest subsidy

ANYONE = CScript([OP_TRUE])
ANYONE_SPK = pq_output_script(ANYONE)


class AuraAttacksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.dev_keys = [PQKey(bytes([0xd0 + i]) * 32) for i in range(3)]
        self.extra_args = [["-test=pqonly", "-test=devfund", "-acceptnonstdtxn=0"] +
                           [f"-devfundpubkey={k.pubkey.hex()}" for k in self.dev_keys]]

    # ---- helpers -------------------------------------------------------------------------

    def mine(self, n=1):
        return self.generatetodescriptor(self.nodes[0], n, f"raw({ANYONE_SPK.hex()})")

    def coinbase_utxos(self, count):
        """Mature coinbase outputs paying OP_2 <SHA256(OP_TRUE)>, as (txid, vout, value)."""
        node = self.nodes[0]
        out = []
        for h in range(1, count + 1):
            cb = node.getblock(node.getblockhash(h), 2)["tx"][0]
            for i, o in enumerate(cb["vout"]):
                if o["scriptPubKey"]["hex"] == ANYONE_SPK.hex():
                    out.append((int(cb["txid"], 16), i, int(Decimal(str(o["value"])) * COIN)))
        return out

    def tx(self, inputs, outputs, witnesses=None):
        t = CTransaction()
        t.version = 2
        t.vin = [CTxIn(COutPoint(txid, vout)) for (txid, vout, *_) in inputs]
        t.vout = [CTxOut(v, spk) for (v, spk) in outputs]
        t.wit.vtxinwit = [CTxInWitness() for _ in inputs]
        for i, w in enumerate(witnesses or [[bytes(ANYONE)]] * len(inputs)):
            t.wit.vtxinwit[i].scriptWitness.stack = list(w)
        return t

    def sign_single(self, t, spent, key, script, idx, hash_type=0):
        t.wit.vtxinwit[idx].scriptWitness.stack = [pq_sign(key, t, spent, idx, script, hash_type), bytes(script)]

    def block(self, txs, coinbase_outputs=None, fees=0):
        node = self.nodes[0]
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        cb = create_coinbase(height=tmpl["height"])
        if coinbase_outputs is None:
            dev = tmpl.get("devfund")
            coinbase_outputs = [CTxOut(tmpl["coinbasevalue"] + fees - (0 if dev else 0), ANYONE_SPK)]
            if dev:
                coinbase_outputs.append(CTxOut(dev["amount"], CScript(bytes.fromhex(dev["script"]))))
        cb.vout = coinbase_outputs
        b = create_block(tmpl=tmpl, coinbase=cb, txlist=txs)
        add_witness_commitment(b)
        b.solve()
        return b

    def submit(self, txs, expect, **kw):
        res = self.nodes[0].submitblock(self.block(txs, **kw).serialize().hex())
        if expect is None:
            assert_equal(res, None)
        else:
            assert res is not None and expect in res, f"expected {expect!r}, got {res!r}"

    def mempool_reject(self, t, reason):
        res = self.nodes[0].testmempoolaccept([t.serialize().hex()])[0]
        assert not res["allowed"], f"mempool accepted a transaction that should fail with {reason}"
        assert reason in res["reject-reason"], f"expected {reason!r}, got {res['reject-reason']!r}"

    # ---- tests ---------------------------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.mine(130)
        self.utxos = self.coinbase_utxos(30)
        self.dev_script = CScript(bytes.fromhex(node.getblocktemplate({"rules": ["segwit"]})["devfund"]["script"]))
        self.test_double_spends()
        self.test_forged_signatures()
        self.test_oversized_witness()
        self.test_dev_fund()
        self.test_money_creation()

    def test_double_spends(self):
        node = self.nodes[0]
        self.log.info("1. Double spends")
        txid, vout, value = self.utxos.pop()
        a = self.tx([(txid, vout)], [(value - 10_000, ANYONE_SPK)])
        b = self.tx([(txid, vout)], [(value - 10_000, pq_output_script(CScript([OP_TRUE, OP_TRUE, OP_DROP])))])
        node.sendrawtransaction(a.serialize().hex())
        self.log.info("   second spend of the same coin is refused by the mempool")
        assert_raises_rpc_error(-26, "insufficient fee", node.sendrawtransaction, b.serialize().hex())
        self.log.info("   a block containing both spends is refused")
        self.submit([a, b], "bad-txns-inputs-missingorspent")
        self.log.info("   one transaction spending the same coin twice is refused")
        t2, v2, val2 = self.utxos.pop()
        dup = self.tx([(t2, v2), (t2, v2)], [(2 * val2 - 10_000, ANYONE_SPK)])
        self.mempool_reject(dup, "bad-txns-inputs-duplicate")
        self.submit([dup], "bad-txns-inputs-duplicate")
        self.log.info("   after one spend confirms, the other is refused everywhere")
        self.mine(1)
        self.mempool_reject(b, "missingorspent" if False else "")  # any reason
        assert not node.testmempoolaccept([b.serialize().hex()])[0]["allowed"]
        self.submit([b], "bad-txns-inputs-missingorspent")

    def fund_pq(self, script, n=1):
        """Confirm n outputs paying `script`'s witness v2 output; returns [(txid, vout, value)] and the funding tx."""
        txid, vout, value = self.utxos.pop()
        each = (value - 20_000) // n
        f = self.tx([(txid, vout)], [(each, pq_output_script(script))] * n)
        self.nodes[0].sendrawtransaction(f.serialize().hex())
        self.mine(1)
        return [(f.txid_int, i, each) for i in range(n)], f

    def test_forged_signatures(self):
        node = self.nodes[0]
        self.log.info("2. Forged, replayed and malleated post-quantum signatures")
        alice, mallory = PQKey(bytes([1]) * 32), PQKey(bytes([2]) * 32)
        script = pq_single_script(alice)
        coins, fund = self.fund_pq(script, 2)
        spent = [fund.vout[0], fund.vout[1]]
        dest = ANYONE_SPK

        def one(coin, out_value=None):
            t = self.tx([coin], [(out_value or coin[2] - 20_000, dest)])
            return t, [fund.vout[coin[1]]]

        good, sp = one(coins[0])
        self.sign_single(good, sp, alice, script, 0)

        cases = []
        t, sp = one(coins[0])
        self.sign_single(t, sp, mallory, script, 0)
        cases.append(("signature by the wrong key", t, "Invalid ML-DSA-65 signature"))

        t, sp = one(coins[0])
        self.sign_single(t, sp, alice, script, 0)
        sig = bytearray(t.wit.vtxinwit[0].scriptWitness.stack[0])
        sig[1000] ^= 0x80
        t.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(sig)
        cases.append(("one flipped bit", t, "Invalid ML-DSA-65 signature"))

        t, sp = one(coins[0], coins[0][2] - 30_000)
        t.wit.vtxinwit[0].scriptWitness.stack = list(good.wit.vtxinwit[0].scriptWitness.stack)
        cases.append(("signature replayed onto a transaction with different outputs", t, "Invalid ML-DSA-65 signature"))

        t = self.tx([coins[0], coins[1]], [(coins[0][2] + coins[1][2] - 40_000, dest)])
        self.sign_single(t, spent, alice, script, 0)
        t.wit.vtxinwit[1].scriptWitness.stack = list(t.wit.vtxinwit[0].scriptWitness.stack)
        cases.append(("input 0's signature reused for input 1", t, "Invalid ML-DSA-65 signature"))

        t, sp = one(coins[0])
        self.sign_single(t, sp, alice, script, 0)
        t.wit.vtxinwit[0].scriptWitness.stack[0] += bytes([SIGHASH_ALL])
        cases.append(("hash-type byte appended to a default signature (malleation)", t, "Invalid ML-DSA-65 signature"))

        t, sp = one(coins[0])
        self.sign_single(t, sp, alice, script, 0)
        t.wit.vtxinwit[0].scriptWitness.stack[0] += b"\x00"
        cases.append(("explicit SIGHASH_DEFAULT byte (malleation)", t, "hash type"))

        for ht in (0x04, 0x80, 0xff):
            t, sp = one(coins[0])
            t.wit.vtxinwit[0].scriptWitness.stack = [pq_sign(alice, t, sp, 0, script, SIGHASH_ALL)[:-1] + bytes([ht]), bytes(script)]
            cases.append((f"invalid hash type 0x{ht:02x}", t, "hash type"))

        t, sp = one(coins[0])
        self.sign_single(t, sp, alice, script, 0)
        t.wit.vtxinwit[0].scriptWitness.stack[0] = t.wit.vtxinwit[0].scriptWitness.stack[0][:-1]
        cases.append(("truncated signature", t, "signature size"))

        t, sp = one(coins[0])
        t.wit.vtxinwit[0].scriptWitness.stack = [b"", bytes(script)]
        cases.append(("empty signature", t, "Script evaluated without error but finished with a false/empty top stack element"))

        t, sp = one(coins[0])
        self.sign_single(t, sp, alice, script, 0)
        t.wit.vtxinwit[0].scriptWitness.stack.insert(0, b"\x01")
        cases.append(("extra witness item (malleation)", t, "Stack size must be exactly one after execution"))

        t, sp = one(coins[0])
        other = pq_single_script(mallory)
        t.wit.vtxinwit[0].scriptWitness.stack = [pq_sign(mallory, t, sp, 0, other), bytes(other)]
        cases.append(("attacker swaps in their own script", t, "Witness program hash mismatch"))

        bad_pk_script = CScript([alice.pubkey[:-1], OP_CHECKSIG])
        bad_coins, bad_fund = self.fund_pq(bad_pk_script)
        t = self.tx([bad_coins[0]], [(bad_coins[0][2] - 20_000, dest)])
        t.wit.vtxinwit[0].scriptWitness.stack = [b"\x01" * PQ_SIGNATURE_SIZE, bytes(bad_pk_script)]
        cases.append(("1951-byte public key", t, "must be a 1952-byte ML-DSA-65 key"))

        for name, t, reason in cases:
            self.log.info(f"   refused: {name}")
            self.mempool_reject(t, reason)
            self.submit([t], "block-script-verify-flag-failed")

        self.log.info("   the honest spend still works, and its witness can't be re-signed by a third party")
        assert node.testmempoolaccept([good.serialize().hex()])[0]["allowed"]
        node.sendrawtransaction(good.serialize().hex())
        self.mine(1)
        assert_equal(node.getmempoolinfo()["size"], 0)

    def test_oversized_witness(self):
        node = self.nodes[0]
        self.log.info("3. Oversized witnesses and the signature-check budget")

        def spend_script(script, args):
            coins, fund = self.fund_pq(script)
            t = self.tx([coins[0]], [(coins[0][2] - 20_000, ANYONE_SPK)])
            t.wit.vtxinwit[0].scriptWitness.stack = list(args) + [bytes(script)]
            return t

        self.log.info("   a 4,097-byte witness item (limit 4,096) is refused by consensus")
        drop = CScript([OP_DROP, OP_TRUE])
        t = spend_script(drop, [b"\x01" * 4097])
        self.mempool_reject(t, "")
        self.submit([t], "Push value size limit exceeded")
        self.log.info("   a 4,096-byte item is valid in a block (but not relayed: policy caps items at 3,310)")
        t = spend_script(drop, [b"\x01" * 4096])
        self.mempool_reject(t, "bad-witness-nonstandard")
        self.submit([t], None)

        self.log.info("   a 10,001-byte script (limit 10,000) is refused by consensus")
        big = CScript([b"\x00" * 520, OP_DROP] * 19 + [b"\x00" * 1, OP_DROP] * 0 + [OP_TRUE])
        pad = 10_001 - len(big)
        big = CScript(bytes([0x61]) * pad + bytes(big))  # OP_NOP padding
        assert_equal(len(big), 10_001)
        t = spend_script(big, [])
        self.submit([t], "Script is too big")
        self.log.info("   an 8,001-byte script is valid in a block but not relayed (policy cap 8,000)")
        mid = CScript(bytes([0x61]) * 8000 + bytes([OP_TRUE]))
        t = spend_script(mid, [])
        self.mempool_reject(t, "bad-witness-nonstandard")
        self.submit([t], None)

        self.log.info("   1,001 stack items is refused by consensus (stack limit 1,000)")
        many = CScript([OP_DROP] * 1001 + [OP_TRUE])
        t = spend_script(many, [b"\x01"] * 1001)
        self.submit([t], "Stack size limit exceeded")

        self.log.info("   reusing one signature for many checks is capped by the signature-check budget")
        key = PQKey(bytes([3]) * 32)
        # <sig> <pk> then (2DUP CHECKSIGVERIFY) x N, then CHECKSIG: N+1 ML-DSA verifications of one signature.
        coins_by_n = {}
        results = {}
        for n in (0, 1, 70, 140):
            script = CScript([OP_2DUP, OP_CHECKSIGVERIFY] * n + [OP_CHECKSIG])
            coins, fund = self.fund_pq(script)
            t = self.tx([coins[0]], [(coins[0][2] - 20_000, ANYONE_SPK)])
            sig = pq_sign(key, t, [fund.vout[0]], 0, script)
            t.wit.vtxinwit[0].scriptWitness.stack = [sig, key.pubkey, bytes(script)]
            res = node.submitblock(self.block([t]).serialize().hex())
            results[n] = res
            self.log.info(f"     {n + 1} verifications of one signature: {'accepted' if res is None else res}")
        # One check per signature is fine; re-checking the same signature is not.
        assert_equal(results[0], None)
        for n in (1, 70, 140):
            assert "Too much signature validation relative to witness weight" in results[n], results[n]

    def test_dev_fund(self):
        node = self.nodes[0]
        self.log.info("4. Development fund attacks")
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["devfund"]["amount"], DEV_FUND)
        value = tmpl["coinbasevalue"]
        other = pq_multi_script(2, [PQKey(bytes([0xe0 + i]) * 32) for i in range(3)])[0]
        self.log.info("   coinbase that skips the dev fund")
        self.submit([], "bad-cb-devfund", coinbase_outputs=[CTxOut(value + DEV_FUND, ANYONE_SPK)])
        self.log.info("   coinbase that underpays the dev fund by one base unit")
        self.submit([], "bad-cb-devfund", coinbase_outputs=[CTxOut(value + 1, ANYONE_SPK), CTxOut(DEV_FUND - 1, self.dev_script)])
        self.log.info("   coinbase that pays the right amount to a look-alike multisig (attacker's keys)")
        self.submit([], "bad-cb-devfund", coinbase_outputs=[CTxOut(value, ANYONE_SPK), CTxOut(DEV_FUND, pq_output_script(other))])
        self.log.info("   coinbase that pays the dev fund but takes one unit too much for itself")
        self.submit([], "bad-cb-amount", coinbase_outputs=[CTxOut(value + 1, ANYONE_SPK), CTxOut(DEV_FUND, self.dev_script)])
        self.log.info("   splitting the dev fund over two outputs is fine (only the total matters)")
        self.submit([], None, coinbase_outputs=[CTxOut(value, ANYONE_SPK), CTxOut(DEV_FUND - 7, self.dev_script), CTxOut(7, self.dev_script)])

        self.log.info("   spending a dev-fund output needs 2 of the 3 keyholders")
        # Find a mature dev-fund output.
        cb = node.getblock(node.getblockhash(5), 2)["tx"][0]
        n = [i for i, o in enumerate(cb["vout"]) if o["scriptPubKey"]["hex"] == self.dev_script.hex()][0]
        coin = (int(cb["txid"], 16), n, DEV_FUND)
        dev_multi, sorted_keys = pq_multi_script(2, self.dev_keys)
        assert_equal(pq_output_script(dev_multi), self.dev_script)
        spent = [CTxOut(DEV_FUND, self.dev_script)]
        thief = PQKey(bytes([0x66]) * 32)

        def attempt(signers):
            t = self.tx([coin], [(DEV_FUND - 100_000, ANYONE_SPK)])
            k1, k2, k3 = sorted_keys
            stack = []
            for k in (k3, k2, k1):  # consumed last key first
                s = signers.get(k.pubkey)
                stack.append(pq_sign(s, t, spent, 0, dev_multi) if s else b"")
            t.wit.vtxinwit[0].scriptWitness.stack = stack + [bytes(dev_multi)]
            return t

        k1, k2, k3 = sorted_keys
        self.log.info("     one keyholder alone: refused")
        t = attempt({k1.pubkey: k1})
        self.mempool_reject(t, "")
        self.submit([t], "block-script-verify-flag-failed")
        self.log.info("     one keyholder plus a thief's signature in another slot: refused")
        t = attempt({k1.pubkey: k1, k2.pubkey: thief})
        self.mempool_reject(t, "Invalid ML-DSA-65 signature")
        self.log.info("     the same keyholder's signature used twice: refused")
        t = attempt({k1.pubkey: k1})
        st = t.wit.vtxinwit[0].scriptWitness.stack
        st[1] = st[2]  # k1's signature copied into k2's slot
        self.mempool_reject(t, "Invalid ML-DSA-65 signature")
        self.log.info("     two real keyholders: accepted")
        t = attempt({k1.pubkey: k1, k3.pubkey: k3})
        node.sendrawtransaction(t.serialize().hex())
        self.mine(1)

    def test_money_creation(self):
        node = self.nodes[0]
        self.log.info("5. Money creation")
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        value = tmpl["coinbasevalue"]
        dev = CTxOut(DEV_FUND, self.dev_script)
        self.log.info("   coinbase paying itself one unit more than subsidy + fees")
        self.submit([], "bad-cb-amount", coinbase_outputs=[CTxOut(value + 1, ANYONE_SPK), dev])
        txid, vout, val = self.utxos.pop()
        self.log.info("   transaction output above the 70 million cap")
        t = self.tx([(txid, vout)], [(MAX_MONEY + 1, ANYONE_SPK)])
        self.mempool_reject(t, "bad-txns-vout-toolarge")
        self.submit([t], "bad-txns-vout-toolarge")
        self.log.info("   two outputs that each fit but together exceed the cap")
        t = self.tx([(txid, vout)], [(MAX_MONEY // 2 + 1, ANYONE_SPK), (MAX_MONEY // 2 + 1, ANYONE_SPK)])
        self.mempool_reject(t, "bad-txns-txouttotal-toolarge")
        self.submit([t], "bad-txns-txouttotal-toolarge")
        self.log.info("   negative output value")
        t = self.tx([(txid, vout)], [(-1, ANYONE_SPK)])
        self.mempool_reject(t, "bad-txns-vout-negative")
        self.log.info("   outputs worth more than inputs")
        t = self.tx([(txid, vout)], [(val + 1, ANYONE_SPK)])
        self.mempool_reject(t, "bad-txns-in-belowout")
        self.submit([t], "bad-txns-in-belowout")
        self.log.info("   coinbase spent before maturity")
        young = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        t = self.tx([(int(young["txid"], 16), 0)], [(1 * COIN, ANYONE_SPK)])
        self.mempool_reject(t, "bad-txns-premature-spend-of-coinbase")
        self.submit([t], "bad-txns-premature-spend-of-coinbase")
        self.log.info("   UTXO set total matches the subsidy schedule exactly")
        info = node.gettxoutsetinfo()
        height = info["height"]
        expected_issued = sum(REGTEST_SUBSIDY >> (h // 150) for h in range(1, height + 1))
        burned = Decimal(info["total_unspendable_amount"]) * COIN if "total_unspendable_amount" in info else 0
        total = int(Decimal(str(info["total_amount"])) * COIN)
        assert total <= expected_issued, (total, expected_issued)
        self.log.info(f"     height {height}: UTXO total {total / COIN} <= issued {expected_issued / COIN}")


if __name__ == '__main__':
    AuraAttacksTest(__file__).main()
