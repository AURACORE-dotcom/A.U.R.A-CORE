# Various test vectors

## mainnet_alt.json

Two blocks of an alternate AURA mainnet chain, used by `mining_mainnet.py` to
test RandomX proof of work on mainnet. Blocks are 150 seconds apart at the
genesis difficulty (nBits `0x1e3fffff`, about 262,000 RandomX hashes each).

## testnet_alt.json

An alternate AURA testnet chain of 200 blocks, used by `feature_aura_lwma.py`
to test difficulty adjustment (regtest doesn't retarget). Testnet has the same
rules as mainnet but its genesis starts at the powLimit floor (nBits
`0x2000ffff`, about 256 hashes), so the chain is cheap to mine.

Blocks are 30 seconds apart, five times faster than AURA's 2.5-minute target.
AURA adjusts difficulty on every block (LWMA-1 over the last 90 blocks), so
blocks 1 to 90 keep the genesis difficulty and later blocks get harder.

For both files, each block is deterministic except for its timestamp and
nonce, which are stored in the file: version `0x20000000`, nBits from
`test_framework/aura_pow.py`, and a coinbase with nLockTime 0 and a final
sequence paying 36 AURA to `76a914eadbac7f36c37e39361168b7aaee3cb24a25312d88ac`
(pkh from the first BIP32 test vector master key) and 4 AURA to the
development fund script. The nonces were found with a small multi-threaded
RandomX grinder (fast mode, key `SHA256d("AURA/RandomX/Epoch/<nTime / 604800>")`,
nonce at byte 39 of the RandomX input).

testnet_alt.json was re-mined on 2026-12-07 when the testnet dev-fund test keys
were set (dev fund script `52209cd8…2dde`).

Regenerate these files whenever the genesis blocks, proof of work, LWMA
settings or dev fund script change. (Bitcoin Core's original mainnet_alt.json
held an alternate *Bitcoin* mainnet chain.)
