# AURA encrypted node-to-node connections (post-quantum hybrid BIP324)

AURA nodes encrypt their peer-to-peer connections with Bitcoin's BIP324 "v2 transport",
extended so that the key exchange is **hybrid**: the classic secp256k1 ElligatorSwift
Diffie-Hellman of BIP324 **plus ML-KEM-768** (FIPS 203, the NIST post-quantum key
encapsulation standard). Recorded traffic stays private unless an attacker breaks *both*
secp256k1 and ML-KEM-768, which protects against "harvest now, decrypt later" by a future
quantum computer.

Everything after the key exchange (garbage, garbage terminators, ChaCha20-Poly1305 packets,
rekeying every 224 packets, short message ids, decoy packets) is unchanged BIP324.

## Wire format

```
initiator -> responder:  ellswift_I (64) || ek (1184)           || garbage_I (0..4095)
responder -> initiator:  ellswift_R (64) || ct (1088)           || garbage_R (0..4095)
                         || garbage terminator_R || version packet_R
initiator -> responder:  garbage terminator_I || version packet_I
```

* `ek` is the initiator's fresh ML-KEM-768 encapsulation key (one per connection).
* `ct` is the responder's ML-KEM-768 ciphertext, encapsulated to `ek`.
* A responder sends **nothing** until it has received all 1,248 key bytes of the initiator
  (plain BIP324 responders send their key as soon as v1 is ruled out). This is unavoidable,
  because `ct` depends on `ek`. The number of round trips is unchanged.
* v1 detection is unchanged: a responder whose first 16 bytes match
  `magic || "version\0\0\0\0\0"` falls back to the old unencrypted v1 protocol.

## Key derivation

```
ecdh_secret = BIP324 ECDH secret (tagged hash of both ellswift encodings and the shared x)
kem_secret  = ML-KEM-768 shared secret
ikm         = ecdh_secret || kem_secret || SHA256(ek) || SHA256(ct)
prk         = HKDF-Extract(salt = "aura_v2pq_shared_secret" || network magic, ikm)
```

Then exactly as in BIP324: `HKDF-Expand(prk, "initiator_L" | "initiator_P" | "responder_L" |
"responder_P" | "garbage_terminators" | "session_id")`.

Hashing `ek` and `ct` into the key material binds the whole transcript (the ellswift keys are
already bound by the ECDH secret), so tampering with any key byte makes the two sides derive
different keys. The garbage terminator then never matches, or the version packet fails to
authenticate, and the connection is dropped.

## Encrypted only (`-v2only`, on by default)

From v1.0.1, AURA nodes refuse peers that use the old unencrypted v1 protocol, incoming and
outgoing. Every AURA release speaks the hybrid v2 transport, so AURA nodes still connect to
each other as before; only clients that can't (or chose not to) encrypt are cut off.

* Outgoing connections always use v2, and a failed v2 handshake is **not** retried
  unencrypted (plain BIP324 would retry with v1).
* An incoming peer that falls back to v1 is disconnected when its `version` message arrives
  (`refusing unencrypted v1 peer`, with `-debug=net`).
* `-v2only=0` is the opt-out: the node then also accepts v1 peers, as v1.0 did.
* `-v2transport=0` turns encryption off completely, and with it `-v2only` (asking for both
  `-v2only=1` and `-v2transport=0` is a startup error).
* Default: on for mainnet, testnet4 and signet; off on regtest (the local test network, whose
  test tools use v1).
* At startup the log says `Encrypted only (-v2only=1)` or `Encrypted only is off (-v2only=0)`.

Wallets, mining rewards and consensus are not affected. RPC users (explorers, the stratum
bridge, `aura-cli`) are not affected either: RPC is a separate local connection.

## Failure handling

* An `ek` that fails the FIPS 203 modulus check is refused at once
  (`V2 transport error: invalid ML-KEM data`).
* A tampered `ct` is not detected by ML-KEM itself ("implicit rejection" yields an unrelated
  secret); the handshake fails a moment later, like any other BIP324 key mismatch.
* The responder's secret ML-KEM randomness and the initiator's decapsulation key are kept in
  locked (non-swappable) memory and wiped as soon as the keys are derived.

## Costs

| | plain BIP324 | AURA hybrid |
|---|---|---|
| initiator key bytes | 64 | 1,248 |
| responder key bytes | 64 | 1,152 |
| CPU for a whole handshake (both sides, measured with `bench_bitcoin -filter=BIP324.*`) | about 0.15 ms | about 0.5 ms |

About 2.3 KB extra per new connection, once. Nothing changes per message.

## What it does and does not protect

* **Protects:** the content of everything nodes exchange (transactions, blocks, addresses)
  against passive eavesdroppers, today and against a future quantum computer that records
  traffic now. It also makes it harder to see which node first announced a transaction.
* **Does not protect against:** an *active* man-in-the-middle. Like BIP324, connections are
  not authenticated (there are no node identities). Two operators can detect a
  man-in-the-middle by comparing the `session_id` shown in `getpeerinfo` on both ends.
* **Plain-text fallback:** as in Bitcoin Core, a node still accepts and makes old unencrypted
  (v1) connections with software that does not speak v2. AURA Core itself always tries the
  encrypted protocol first (`-v2transport=1` is the default).

## Implementation

* ML-KEM-768: mlkem-native v2.1.0 (pq-code-package, formally verified C), vendored in
  `src/mlkem-native`, wrapped in `src/crypto/mlkem.{h,cpp}` (namespace `mlkem768`).
* Handshake: `BIP324Cipher` hybrid mode (`src/bip324.{h,cpp}`), `V2Transport` (`src/net.{h,cpp}`).
* Not compatible with Bitcoin's BIP324 peers, which is fine: AURA is its own network with its
  own magic bytes.

## Tests

* `test/functional/p2p_aura_v2only.py`: encrypted only refuses v1 peers both ways, does not
  retry unencrypted, accepts v1.0-style peers over v2, and `-v2only=0` restores v1.
* Unit: `bip324_tests/mlkem768_cross_check` (key pair and decapsulation checked against
  OpenSSL 4's ML-KEM), `bip324_tests/bip324_hybrid_handshake`,
  `net_tests/v2transport_hybrid_pq_test` and the full BIP324 transport scenario tests, which now
  run with the hybrid handshake.
* Fuzz: `bip324_hybrid_handshake`, and `p2p_transport_*` (hybrid).
* Functional: the Python test framework (`test_framework/v2_p2p.py`) speaks the hybrid protocol
  using OpenSSL's ML-KEM through the `cryptography` package, so every v2 test is a
  cross-implementation check; `p2p_v2_misbehaving.py` adds an invalid-ML-KEM-key case.
