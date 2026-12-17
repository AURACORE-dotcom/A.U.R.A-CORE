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

## Wallet

- Output type `compact`: descriptors `pq44(KEY)` and `pq44multi(k,KEY,...)` (up to 6 keys),
  default path `/9001h`. Keys come from the same wallet seed as the standard ML-DSA-65 keys,
  with their own domain tag, so the two key sets never overlap.
- New descriptor wallets get compact descriptors next to the standard ones; older wallets add
  them with `createwalletdescriptor compact`. Standard (pq) stays the default address type.
- Before the network enforces the rules, the wallet refuses to make compact addresses or change
  and refuses to pay them, with a message saying why. `validateaddress` reports
  `quantum_safe: false` with that reason, and the GUI hides the compact choice.
- `-addresstype=compact` makes compact receiving addresses and change; change falls back to
  standard while compact is not active.
- Signing works through `signrawtransactionwithwallet` and the normal send RPCs.

Not done yet: PSBT finishing for v3 (`send`/`walletprocesspsbt`), hardware/external signers,
fuzz targets, outside review.

## Testnet run (plan)

`-vbparams` works only on regtest, so a testnet run needs a test build with a start time set
for the test network.

1. Build from this branch with `compactpq` scheduled on a fresh test network (start about a
   day after launch, 2,016-block periods, 75% threshold). At 2.5-minute blocks a period is
   about 3.5 days, so activation takes 1-2 weeks.
2. Run a mix: miners on the new build signalling, at least one miner on the new build not
   signalling, and v1.0.1 nodes (which don't know v3). Check the old nodes follow the chain.
3. Before activation: check v3 payments are refused by wallets and relay. After lock-in and
   activation: make, pay and spend compact single-key and multisig addresses; batch payments;
   combine coins; spend old v2 coins; restore a wallet from backup and see compact coins.
4. Explorer and pool software: show `aura1r...` addresses and sizes correctly.
5. Try to break it: invalid v3 signatures, v2 keys in v3 scripts and the reverse, oversized
   witnesses, reorgs across the activation height.
6. Write down results; mainnet scheduling is a separate decision.

## Tests

- `src/test/pq44_tests.cpp`: ML-DSA-44 cross-check against OpenSSL vectors, v3 spends, domain
  separation from v2, key types per version, soft-fork behaviour, multisig, validation weight,
  policy, measured sizes.
- `test/functional/feature_aura_compactpq.py`: miner signalling (and no activation without it), relay before/after,
  OpenSSL-signed v3 spends, v2 unchanged, an old node following the chain, and the chain split
  that happens if miners don't upgrade.
