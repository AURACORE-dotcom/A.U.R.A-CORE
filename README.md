AURA Core
=========

AURA is a cryptocurrency built on Bitcoin Core, with three main changes:

- **Quantum-safe from day one.** Addresses use ML-DSA-65 (NIST FIPS 204)
  post-quantum signatures in witness version 2. Classic ECDSA outputs are
  refused by consensus. Node-to-node connections are encrypted with BIP324
  combined with ML-KEM-768 when both peers support it (AURA Core always tries
  it first; old unencrypted connections are still accepted for compatibility).
- **CPU mining.** Proof of work is RandomX (`rx/0`), with difficulty adjusting
  every block (LWMA, 90 blocks). Mine with the built-in miner, or with xmrig through the included solo
  stratum bridge (one rig per bridge for now).
- **Capped supply.** 70,000,000 AURA maximum, 2.5-minute blocks, a 40 AURA
  reward halving every 875,000 blocks (about 4.2 years). No premine, no sale.
  10% of the block reward in the first era (3.5M AURA) goes to a dev fund,
  enforced by consensus and paid to a public 2-of-3 post-quantum multisig.

**Status: mainnet is live** (since 14 December 2026, 13:30 UTC). Mainnet AURA
is real money: back up your wallet. AURA Core is young software with in-house
fuzzing and attack tests but **no independent audit yet**; a serious bug could
require an upgrade.

Community
---------

- Website: https://auracore-dotcom.github.io/
- Chat: https://discord.gg/GDrMeekBqz
- Block explorer: http://168.144.112.149/
- Bugs: GitHub issues. Security problems: see [SECURITY.md](SECURITY.md).

Run a mainnet node
------------------

Download `aura-mainnet-kit.zip` (Linux x86_64) or `aura-mainnet-mac-kit.zip`
(Apple Silicon Mac) from the [Releases](../../releases/latest) page, check its
SHA-256 against the release notes, and follow its README or
[contrib/mainnet](contrib/mainnet). On a Linux server (Ubuntu 22.04+ / Debian 12+):

```
unzip aura-mainnet-kit.zip
sudo bash aura-mainnet-kit/install.sh --mine
```

| | |
| --- | --- |
| P2P port | 7333 (RPC 7332, local only) |
| Payable addresses | `aura1z…` only (ML-DSA-65, witness v2) |
| Block time | 2.5 minutes, LWMA difficulty every block |
| Reward | 40 AURA (36 miner + 4 dev fund until block 875,000), halving every 875,000 blocks |
| Coinbase maturity | 400 blocks (about 17 hours) |
| Maximum supply | 70,000,000 AURA |

The public testnet (testnet-v0.1) has been switched off; its coins never had value.

Build from source
-----------------

See `doc/build-*.md`. On Ubuntu:

```
sudo apt install build-essential cmake pkg-config libevent-dev libboost-dev libsqlite3-dev
cmake -B build -DBUILD_GUI=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
cmake --build build -j$(nproc)
build/bin/aurad
```

Programs: `aurad` (node), `aura-cli`, `aura-wallet`, `aura-util`, `aura-tx`.

Documentation
-------------

- [Proof of work (RandomX)](doc/aura-proof-of-work.md)
- [Mining](doc/aura-mining.md)
- [Post-quantum signatures](doc/aura-post-quantum.md)
- [Encrypted connections](doc/aura-encrypted-p2p.md)
- [Dev fund keyholders](doc/aura-devfund-keyholders.md)

Security
--------

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.

License
-------

AURA Core is released under the MIT license, like Bitcoin Core, on which it is
based. See [COPYING](COPYING).
