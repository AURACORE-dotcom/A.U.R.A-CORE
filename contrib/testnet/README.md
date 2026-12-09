# AURA testnet kit

Everything needed to run a node on the AURA public test network.
**Testnet coins have no value.** The testnet may be reset before mainnet.

| File | What it is |
| --- | --- |
| `install.sh` | One-command installer for a Linux server (Ubuntu 22.04+ or Debian 12+, Intel/AMD) |
| `deploy-seeds.sh` | For the project: sets up the 2-3 seed servers from a Mac in one command |
| `seeds.txt` | Addresses of the project's seed servers. New nodes connect to these first |
| `bin/` | AURA Core programs for Linux x86_64: `aurad` (the node), `aura-cli`, `aura-util`, `aura-wallet`, `aura-tx` |
| `explorer/` | The block explorer website and testnet faucet (Python 3, no extra packages) |
| `SHA256SUMS` | Checksums of every file in the kit |

## Run a node

On a fresh server, as root:

```
tar -xzf aura-testnet-kit.tar.gz
sudo bash aura-testnet-kit/install.sh            # just a node
sudo bash aura-testnet-kit/install.sh --mine     # a node that also mines
```

The node starts now and after every reboot. It keeps the blockchain and its
wallet in `/home/aura/.aura`.

Useful commands:

```
sudo -u aura aura-cli -datadir=/home/aura/.aura getblockchaininfo
sudo -u aura aura-cli -datadir=/home/aura/.aura -rpcwallet=node getnewaddress
sudo -u aura aura-cli -datadir=/home/aura/.aura -rpcwallet=node getbalances
sudo journalctl -u aurad -f
sudo bash aura-testnet-kit/install.sh --uninstall
```

## Mine with xmrig

AURA uses RandomX (`rx/0`). Run the solo bridge from the AURA Core source
(`contrib/mining/aura-stratum.py`) next to your node and point xmrig at it.
See `doc/aura-mining.md` in the source.

## Network facts

| | |
| --- | --- |
| P2P port | 17333 |
| RPC port | 17332 (local only) |
| Addresses | `taura1z…` (quantum-safe, ML-DSA-65). Classic addresses are refused |
| Block time | 2.5 minutes, difficulty adjusts every block |
| Reward | 40 tAURA: 36 to the miner, 4 to the testnet dev fund |
| Coinbase maturity | 400 blocks (about 17 hours) |
| Genesis | `ce00705eb724dabfda2fe235b2c1412a2fd5c2a9bd97ccc69f14124df72426a3` |
| Testnet dev fund | `taura1znnvfdrv09zh4lzpm5hfy4663lney4h0xqaa6ynv3fnp38x6r9h0quna30t` (2-of-3, test keys) |
