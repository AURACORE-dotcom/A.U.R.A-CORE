# AURA post-quantum signatures: witness v2 (ML-DSA-65)

AURA adds a new output type, **witness version 2**, whose coins can only be
spent with **ML-DSA-65** signatures (NIST FIPS 204, the lattice signature
standardised in 2024). ML-DSA is believed to resist attacks by large quantum
computers, which would break the ECDSA and Schnorr keys Bitcoin uses.

The ML-DSA code is [mldsa-native](https://github.com/pq-code-package/mldsa-native)
v2.1.0 (Linux Foundation PQ Code Package), vendored in `src/mldsa-native`. It
is a portable C implementation with formal proofs of memory safety and
constant-time behaviour. The tests cross-check it against OpenSSL's independent
ML-DSA (through the Python `cryptography` package).

Witness v2 is active from genesis on AURA mainnet, testnet and signet. Regtest
follows Bitcoin unless started with `-test=pq` (witness v2 on) or
`-test=pqonly` (witness v2 on, and only quantum-safe outputs allowed).

## Output

```
scriptPubKey: OP_2 <32-byte SHA256(script)>
witness:      <arguments...> <script>
```

As with P2WSH, the output commits to a script by its SHA256 hash and the spender
reveals the script. Addresses are bech32m with witness version 2 (`aura1z…`
on mainnet, `taura1z…` on testnet).

A single-key script is `<pubkey> OP_CHECKSIG`. A k-of-n multisig is

```
<pk1> OP_CHECKSIG <pk2> OP_CHECKSIGADD … <pkn> OP_CHECKSIGADD <k> OP_NUMEQUAL
```

with the keys sorted by their bytes. Its witness lists one argument per key,
last key first: a signature, or an empty item for a key that does not sign.

## Script rules

The script runs under tapscript-like rules (BIP342), with these changes:

| Rule | Witness v2 |
| --- | --- |
| Public keys | exactly 1,952 bytes (ML-DSA-65); any other size fails the script |
| Signatures | 3,309 bytes, or 3,310 with a trailing hash-type byte |
| Hash types | as BIP341: no byte = SIGHASH_DEFAULT; an explicit 0x00 is invalid |
| Empty signature | the check returns false (needed for k-of-n) |
| Failed non-empty signature | the script fails |
| `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD` | verify ML-DSA-65 |
| `OP_CHECKMULTISIG(VERIFY)` | disabled; use `OP_CHECKSIGADD` |
| Largest stack element / push | 4,096 bytes (Bitcoin: 520), so keys and signatures fit |
| Script size | 10,000 bytes, as for P2WSH |
| `OP_IF`/`OP_NOTIF` argument | must be empty or `0x01` (consensus, as in tapscript) |
| Signature budget | 3,309 weight units (one signature's size) per signature checked, paid by witness size; tapscript uses 50, which let one ML-DSA signature be re-checked ~100 times |
| Annex | not supported |
| P2SH-wrapped witness v2 | not defined (stays anyone-can-spend, non-standard) |

### Signature hash

The message signed is BIP341's, with the BIP342 extension, except that:

- it is hashed with the tag `AURA/PQSighash` instead of `TapSighash`;
- the "tapleaf hash" field is the SHA256 of the script (the witness program);
- `key_version` is `0x02`.

So the signature commits to the amounts and scriptPubKeys of every input, the
outputs (per hash type), the script, and the position of the last executed
`OP_CODESEPARATOR`. ML-DSA-65 signs that 32-byte hash with the context string
`AURA witness v2`, so an AURA signature can never be valid for another
protocol's use of the same key.

## Relay (policy) limits

| Item | Limit |
| --- | --- |
| Witness script | 8,000 bytes (fits a 4-of-4; a 5-key script is consensus-valid but not relayed) |
| Each argument | 3,310 bytes |
| Number of arguments | 100 |
| Hashing opcodes (OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256) | 16 per script (stops scripts that re-hash large items; consensus has no such limit) |

Sizes in practice: a 1-of-1 spend is about 1,350 vbytes, and a 2-of-3 spend
about 3,220 vbytes (a Bitcoin P2WPKH spend is about 68). Fees per transaction
are higher accordingly. The default `-blockmaxweight` on AURA (1,000,000) fits
about 75 such 2-of-3 spends, or about 190 single-key spends, per block; the
consensus limit (4,000,000) fits four times that.

## Quantum-safe-only outputs (on for AURA chains)

`consensus.fPostQuantumOutputsOnly` makes every new output, including the
coinbase, quantum-safe. Quantum-safe means witness v2 or later, OP_RETURN data,
or the keyless pay-to-anchor. Anything else is refused with
`bad-txns-classical-output`, in the mempool and in blocks, and
`generatetoaddress` refuses a classical address. Coins already in classical
outputs can still be spent, but only into quantum-safe outputs.

It is on from genesis on AURA mainnet, testnet and signet (decided
2026-12-06: quantum-safe only from launch), so no AURA coin is ever held by an
ECDSA or Schnorr key. Plain regtest leaves it off for Bitcoin Core's tests;
`-test=pqonly` turns it on.

## Dev fund

The dev-fund payout is a post-quantum 2-of-3 witness v2 output over the three
keyholders' ML-DSA-65 public keys (`AURA_DEVFUND_PUBKEYS_MAIN` for mainnet and
`AURA_DEVFUND_PUBKEYS_TEST` for testnet and signet, in
`src/kernel/chainparams.cpp`, 3,904 hex characters each). Until all three keys
of a slot are filled in, that chain pays the unspendable placeholder.
Keyholders make keys and sign with `aura-util pqkey-generate` and
`aura-util pqkey-sign`; see `doc/aura-devfund-keyholders.md`.

## Wallet

New wallets on chains with witness v2 get two more descriptors, `pq(...)` for
receiving and change. On chains that only accept quantum-safe outputs (AURA
mainnet, testnet, signet) `getnewaddress` and change use them by default, and
the wallet refuses to pay any other kind of address. Elsewhere, ask for one with
`getnewaddress "" pq`.

```
pq(<xprv>/9000h/<coin>h/0h/<0 or 1>/*)
pqmulti(<k>,<KEY>,<KEY>,...)        (k-of-n, up to 4 keys, keys sorted, all different)
```

- Each address's ML-DSA-65 seed is
  TaggedHash("AURA/MLDSA/KeyGen/v2", root secret || address secret), where the
  root is the wallet's master private key. The master key sits above hardened
  derivation steps and is never published, so a quantum computer that recovers
  EC private keys from a leaked account xpub or an address's EC public key still
  cannot rebuild the ML-DSA keys. The wallet's ordinary seed and backups cover
  the quantum-safe keys too, and a restored backup finds the same addresses.
- So the master xpub is the one thing that must stay secret: `gethdkeys`
  refuses to print it for wallets with pq() descriptors (use `private=true` on a
  trusted device for backups). `listdescriptors` shows only account-level xpubs.
  Never share an xpub from an AURA wallet with anyone.
- The ML-DSA public keys are cached in the wallet file (record
  `walletdescriptorpqcache`, 1,952 bytes per key, about 4 MB for the default
  1,000-key keypool times two).
- New addresses need the private keys, unlike ordinary addresses derived from an
  xpub. An encrypted wallet fills its keypool when created or unlocked; once
  that runs out, unlock it (or `keypoolrefill`) for more.
- A watch-only xpub can't produce these addresses. Watch them with `addr()` or
  `raw()` descriptors.
- Signatures are hedged (fresh randomness per signature, as FIPS 204 advises).
- Fee estimates count the largest witness (signature with a hash-type byte).

A typical 1-input, 2-output payment is about 1,460 vbytes.

## Dev fund from the wallet (keyholders on separate devices)

Descriptors also take standalone ML-DSA-65 keys: another holder's public key
as 3,904 hex characters, or your own key as `mldsaseed(<64 hex>)` (the seed in
an `aura-util pqkey-generate` secret file). Each keyholder runs

```
aura-util devfund-wallet-descriptor <my.secret> <other1.pub> <other2.pub>
```

and imports the printed `pqmulti(2,mldsaseed(...),<pk>,<pk>)` descriptor into a
blank wallet on their own node (`createwallet devfund blank=true`, then
`importdescriptors`). All three wallets watch the same dev-fund address, and
each can only sign with its own key. The seed is stored like any wallet private
key (encrypted with the wallet), and only `listdescriptors private=true` shows
it.

To spend: one holder runs `createrawtransaction`, then `fundrawtransaction` with
`changeAddress` set to the dev-fund address, then `signrawtransactionwithwallet`.
That gives `complete: false`. They send the hex to a second holder, whose
`signrawtransactionwithwallet` adds the second signature (`complete: true`).
Anyone can then `sendrawtransaction`. The hex carries no secrets. Each input
costs about 3,200 vbytes.

The `aura-util pqkey-sign` with `contrib/devfund/devfund-spend.py` route still
works for a holder who keeps their key off any node.

## Not done yet

- Signing messages (`signmessage`, and Sign/Verify Message in the GUI) with
  quantum-safe keys.
- Node-to-node encryption falls back to an unencrypted connection with peers
  that don't support it (see [aura-encrypted-p2p.md](aura-encrypted-p2p.md)).
  That affects privacy only, not coins.
