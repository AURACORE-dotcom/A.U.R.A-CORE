#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AURA witness v2 (post-quantum, ML-DSA-65) helpers for functional tests.

Keys and signatures come from OpenSSL's ML-DSA (via the Python cryptography
package, version 47 or later), an implementation independent of the one in
aurad, so the tests double as a cross-check.
"""

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from .key import TaggedHash
from .script import (
    CScript,
    OP_2,
    OP_3,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_NUMEQUAL,
    TaprootSignatureMsg,
)

PQ_PUBKEY_SIZE = 1952
PQ_SIGNATURE_SIZE = 3309
PQ_SIGNATURE_CONTEXT = b"AURA witness v2"
PQ_SIGHASH_TAG = "AURA/PQSighash"
PQ_KEY_VERSION = 0x02


def sha256(data):
    return hashlib.sha256(data).digest()


class PQKey:
    """An ML-DSA-65 key pair."""

    def __init__(self, seed=None):
        if seed is None:
            self.sk = mldsa.MLDSA65PrivateKey.generate()
        else:
            self.sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        self.pubkey = self.sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert len(self.pubkey) == PQ_PUBKEY_SIZE

    def sign(self, msg):
        sig = self.sk.sign(msg, PQ_SIGNATURE_CONTEXT)
        assert len(sig) == PQ_SIGNATURE_SIZE
        return sig


def pq_single_script(key):
    return CScript([key.pubkey, OP_CHECKSIG])


def pq_multi_script(k, keys):
    """k-of-n with OP_CHECKSIGADD, keys sorted by public key bytes."""
    keys = sorted(keys, key=lambda key: key.pubkey)
    ops = []
    for i, key in enumerate(keys):
        ops += [key.pubkey, OP_CHECKSIG if i == 0 else OP_CHECKSIGADD]
    return CScript(ops + [k, OP_NUMEQUAL]), keys


def pq_output_script(script):
    """The witness v2 scriptPubKey for a script: OP_2 <SHA256(script)>."""
    return CScript([OP_2, sha256(script)])


def pq_sighash(tx, spent_utxos, input_index, script, hash_type=0, codeseparator_pos=0xffffffff):
    """BIP341/342-style message with the script hash as the leaf hash and key_version 0x02."""
    msg = TaprootSignatureMsg(tx, spent_utxos, hash_type, input_index, scriptpath=True, leaf_script=script, codeseparator_pos=codeseparator_pos)
    msg = msg[:-37] + sha256(script) + bytes([PQ_KEY_VERSION]) + codeseparator_pos.to_bytes(4, "little")
    return TaggedHash(PQ_SIGHASH_TAG, msg)


def pq_sign(key, tx, spent_utxos, input_index, script, hash_type=0):
    sig = key.sign(pq_sighash(tx, spent_utxos, input_index, script, hash_type))
    return sig if hash_type == 0 else sig + bytes([hash_type])


# --- Proposed "compactpq" soft fork: witness v3 with ML-DSA-44 (prototype) ---

PQ44_PUBKEY_SIZE = 1312
PQ44_SIGNATURE_SIZE = 2420
PQ44_SIGNATURE_CONTEXT = b"AURA witness v3"
PQ44_KEY_VERSION = 0x03


class PQ44Key:
    """An ML-DSA-44 key pair (OpenSSL via Python cryptography)."""

    def __init__(self, seed=None):
        if seed is None:
            self.sk = mldsa.MLDSA44PrivateKey.generate()
        else:
            self.sk = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
        self.pubkey = self.sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert len(self.pubkey) == PQ44_PUBKEY_SIZE

    def sign(self, msg):
        sig = self.sk.sign(msg, PQ44_SIGNATURE_CONTEXT)
        assert len(sig) == PQ44_SIGNATURE_SIZE
        return sig


def pq44_output_script(script):
    """The witness v3 scriptPubKey for a script: OP_3 <SHA256(script)>."""
    return CScript([OP_3, sha256(script)])


def pq44_sighash(tx, spent_utxos, input_index, script, hash_type=0, codeseparator_pos=0xffffffff):
    """Same message as witness v2, but key_version 0x03."""
    msg = TaprootSignatureMsg(tx, spent_utxos, hash_type, input_index, scriptpath=True, leaf_script=script, codeseparator_pos=codeseparator_pos)
    msg = msg[:-37] + sha256(script) + bytes([PQ44_KEY_VERSION]) + codeseparator_pos.to_bytes(4, "little")
    return TaggedHash(PQ_SIGHASH_TAG, msg)


def pq44_sign(key, tx, spent_utxos, input_index, script, hash_type=0):
    sig = key.sign(pq44_sighash(tx, spent_utxos, input_index, script, hash_type))
    return sig if hash_type == 0 else sig + bytes([hash_type])
