AURA Core
=========

AURA is a cryptocurrency built on Bitcoin Core, with three main changes:

- **Quantum-safe from day one.** Addresses use ML-DSA-65 (NIST FIPS 204)
  post-quantum signatures in witness version 2. Classic ECDSA outputs are
  refused by consensus. Node-to-node connections are encrypted with BIP324
  combined with ML-KEM-768.
- **CPU mining.** Proof of work is RandomX (`rx/0`), with difficulty adjusting
  every block (LWMA, 90 blocks). Mine with the built-in miner or with xmrig.
- **Capped supply.** 70,000,000 AURA maximum, 2.5-minute blocks, a 40 AURA
  reward halving every 875,000 blocks (about 4.2 years). No premine, no sale.
  10% of the block reward in the first era (3.5M AURA) goes to a dev fund,
  enforced by consensus and paid to a public 2-of-3 post-quantum multisig.

**Status: public testnet. Testnet coins have no value**, and the testnet will
be reset before mainnet.

Community
---------

- Chat: https://discord.gg/GDrMeekBqz
- Block explorer and faucet: http://168.144.112.149/
- Bugs: GitHub issues. Security problems: see [SECURITY.md](SECURITY.md).

Run a testnet node
------------------

Download `aura-testnet-kit.zip` from the [Releases](../../releases) page and
follow its README, or see [contrib/testnet](contrib/testnet). On a Linux
server (Ubuntu 22.04+ / Debian 12+, x86_64):

```
unzip aura-testnet-kit.zip
sudo bash aura-testnet-kit/install.sh --mine
```

Build from source
-----------------

See `doc/build-*.md`. On Ubuntu:

```
sudo apt install build-essential cmake pkg-config libevent-dev libboost-dev libsqlite3-dev
cmake -B build -DBUILD_GUI=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
cmake --build build -j$(nproc)
build/bin/aurad -testnet4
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
