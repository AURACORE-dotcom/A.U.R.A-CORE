# Proposed: compact quantum-safe outputs (witness v3, ML-DSA-44)

**Status: prototype only. Not scheduled on any public network.** Turning it on would be a
soft fork and needs miner signalling, an outside review and a testnet period first.

## Why

AURA's witness v2 outputs use ML-DSA-65 (FIPS 204, NIST category 3): 1,952-byte keys and
3,309-byte signatures. A one-input, two-output payment is 1,456 vbytes, so a full block holds
about 690 such payments. Witness v3 uses ML-DSA-44 (FIPS 204, category 2): 1,312-byte keys and
2,420-byte signatures, so the same payment is 1,074 vbytes (26% smaller, about 930 per block).

## Rules

Identical to witness v2 (see `aura-post-quantum.md`) except:

| | Witness v2 (today) | Witness v3 (proposed) |
|---|---|---|
| Output | `OP_2 <SHA256(script)>` (aura1z...) | `OP_3 <SHA256(script)>` (aura1r...) |
| Signature scheme | ML-DSA-65 | ML-DSA-44 |
| Key / signature size | 1,952 / 3,309 (+1 hash type byte) | 1,312 / 2,420 (+1) |
| ML-DSA context | `AURA witness v2` | `AURA witness v3` |
| Sighash key_version | 0x02 | 0x03 |
| Validation weight per signature check | 3,309 | 2,420 |

A v2 script accepts only ML-DSA-65 keys and a v3 script only ML-DSA-44 keys. The different
context string and key_version keep the two signature types apart. Witness v2 rules do not change.

## Deployment (prototype)

BIP 9 deployment `compactpq`, version bit 3: the rules switch on only after enough blocks in
one period signal for them (mainnet 1,815 of 2,016 blocks, 90%; testnet and signet as their
test deployment; regtest 108 of 144). Not scheduled on any network (`NEVER_ACTIVE`); regtest
can enable it with `-vbparams=compactpq:<start>:<timeout>`. Before activation, relay policy
refuses to create v3 outputs (they would be anyone-can-spend to today's rules) and refuses to
spend them; it accepts them from the block before activation, since that block enforces them.

Not done yet: wallet support (descriptor, signing, GUI), PSBT, fuzz targets.

## Tests

- `src/test/pq44_tests.cpp`: ML-DSA-44 cross-check against OpenSSL vectors, v3 spends, domain
  separation from v2, key types per version, soft-fork behaviour, multisig, validation weight,
  policy, measured sizes.
- `test/functional/feature_aura_compactpq.py`: miner signalling (and no activation without it), relay before/after,
  OpenSSL-signed v3 spends, v2 unchanged, an old node following the chain, and the chain split
  that happens if miners don't upgrade.
