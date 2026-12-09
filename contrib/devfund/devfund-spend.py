#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Spend AURA dev-fund coins (2-of-3 ML-DSA-65 witness v2) without sharing keys.

The built-in wallet cannot sign for witness v2 yet, so a dev-fund spend goes
in three steps, and no secret key ever leaves its holder's computer:

1. Coordinator (any computer with a node):
     aura-cli createrawtransaction '[{"txid":"..","vout":N}, ...]' '[{"<address>":<amount>}, ...]'
     devfund-spend.py prepare --tx <unsigned hex> --amount <AURA per input> ...
                              --pubkey k1.pub --pubkey k2.pub --pubkey k3.pub > spend.json
   spend.json lists one signature hash per input. Send it to two keyholders.

2. Each signing keyholder checks the outputs in spend.json ("outputs"), then for
   every input's sighash runs, on their own computer:
     aura-util pqkey-sign my-secret-key.txt <sighash> > sig-<name>-<input>.json
   and sends the .json files back (signatures are public; they are safe to send).

3. Coordinator:
     devfund-spend.py finalize spend.json sig-*.json
   prints the signed transaction; check it with `aura-cli testmempoolaccept`
   and broadcast it with `aura-cli sendrawtransaction`.

The node checks every signature when the transaction is broadcast, so a wrong
or tampered signature is refused, not accepted.
"""

import argparse
import hashlib
import json
import os
import sys
from decimal import Decimal
from io import BytesIO

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "test", "functional"))

from test_framework.key import TaggedHash  # noqa: E402
from test_framework.messages import COIN, CTransaction, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import (  # noqa: E402
    CScript,
    OP_2,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_NUMEQUAL,
    TaprootSignatureMsg,
)

PUBKEY_SIZE = 1952
SIGNATURE_SIZE = 3309
SIGHASH_TAG = "AURA/PQSighash"
KEY_VERSION = 0x02


def sha256(data):
    return hashlib.sha256(data).digest()


def fingerprint(pubkey):
    h = sha256(pubkey)[:8].hex()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def read_pubkey(path):
    with open(path, encoding="utf8") as f:
        text = f.read()
    hexkey = None
    for line in text.splitlines():
        if line.startswith("pubkey:"):
            hexkey = line[len("pubkey:"):]
    if hexkey is None:
        hexkey = text
    key = bytes.fromhex("".join(hexkey.split()))
    if len(key) != PUBKEY_SIZE:
        sys.exit(f"{path}: not an ML-DSA-65 public key")
    return key


def witness_script(pubkeys):
    """Same script as AuraDevFundWitnessScript() in src/kernel/chainparams.cpp."""
    keys = sorted(pubkeys)
    if len(keys) != 3 or len(set(keys)) != 3:
        sys.exit("need three different public keys")
    ops = []
    for i, key in enumerate(keys):
        ops += [key, OP_CHECKSIG if i == 0 else OP_CHECKSIGADD]
    return CScript(ops + [2, OP_NUMEQUAL]), keys


def sighash(tx, spent, index, script):
    """BIP341/342 message, leaf hash = SHA256(script), key_version 0x02 (doc/aura-post-quantum.md)."""
    pos = 0xffffffff
    msg = TaprootSignatureMsg(tx, spent, 0, index, scriptpath=True, leaf_script=script, codeseparator_pos=pos)
    msg = msg[:-37] + sha256(script) + bytes([KEY_VERSION]) + pos.to_bytes(4, "little")
    return TaggedHash(SIGHASH_TAG, msg)


def aura(sats):
    return f"{Decimal(sats) / COIN:.8f}"


def decode_tx(hextx):
    tx = CTransaction()
    tx.deserialize(BytesIO(bytes.fromhex(hextx)))
    return tx


def prepare(args):
    pubkeys = [read_pubkey(p) for p in args.pubkey]
    script, keys = witness_script(pubkeys)
    spk = CScript([OP_2, sha256(script)])
    tx = decode_tx(args.tx)
    if len(args.amount) != len(tx.vin):
        sys.exit(f"give --amount once per input ({len(tx.vin)} inputs)")
    spent = [CTxOut(int(Decimal(a) * COIN), spk) for a in args.amount]
    total_in = sum(o.nValue for o in spent)
    total_out = sum(o.nValue for o in tx.vout)
    if total_out > total_in:
        sys.exit("outputs exceed inputs")
    result = {
        "unsigned_tx": args.tx,
        "witness_script": script.hex(),
        "script_pubkey": spk.hex(),
        "keys_sorted_fingerprints": [fingerprint(k) for k in keys],
        "input_amounts": [aura(o.nValue) for o in spent],
        "outputs": [{"script_pubkey": o.scriptPubKey.hex(), "amount": aura(o.nValue)} for o in tx.vout],
        "fee": aura(total_in - total_out),
        "sighashes": [sighash(tx, spent, i, script).hex() for i in range(len(tx.vin))],
    }
    print(json.dumps(result, indent=2))


def finalize(args):
    with open(args.spend, encoding="utf8") as f:
        spend = json.load(f)
    script = CScript(bytes.fromhex(spend["witness_script"]))
    fps = spend["keys_sorted_fingerprints"]
    sigs = {}  # (input index, fingerprint) -> signature
    for path in args.signatures:
        with open(path, encoding="utf8") as f:
            s = json.load(f)
        if s["sighash"] not in spend["sighashes"]:
            sys.exit(f"{path}: signs a hash that is not in this spend")
        if s["fingerprint"] not in fps:
            sys.exit(f"{path}: key {s['fingerprint']} is not a dev-fund key")
        sig = bytes.fromhex(s["signature"])
        if len(sig) != SIGNATURE_SIZE:
            sys.exit(f"{path}: wrong signature size")
        sigs[(spend["sighashes"].index(s["sighash"]), s["fingerprint"])] = sig
    tx = decode_tx(spend["unsigned_tx"])
    tx.wit.vtxinwit = []
    for i in range(len(tx.vin)):
        have = [fp for fp in fps if (i, fp) in sigs]
        if len(have) < 2:
            sys.exit(f"input {i}: need signatures from 2 of the 3 keys, have {len(have)}")
        signers = set(have[:2])  # exactly two: a third would also pass, but costs 3.3 kB more
        # One witness argument per key, last key first; empty for a key that does not sign.
        stack = [sigs[(i, fp)] if fp in signers else b"" for fp in reversed(fps)]
        w = CTxInWitness()
        w.scriptWitness.stack = stack + [bytes(script)]
        tx.wit.vtxinwit.append(w)
    print(tx.serialize().hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="compute the signature hashes for an unsigned dev-fund spend")
    p.add_argument("--tx", required=True, help="unsigned transaction hex (from createrawtransaction)")
    p.add_argument("--amount", action="append", required=True, help="amount of each input in AURA, in input order")
    p.add_argument("--pubkey", action="append", required=True, help="a keyholder's public key file (three times)")
    p.set_defaults(func=prepare)
    f = sub.add_parser("finalize", help="combine two keyholders' signatures into the signed transaction")
    f.add_argument("spend", help="the JSON printed by prepare")
    f.add_argument("signatures", nargs="+", help="JSON files printed by aura-util pqkey-sign")
    f.set_defaults(func=finalize)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
