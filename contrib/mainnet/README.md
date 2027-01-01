# AURA mainnet kit

Everything needed to run a node on the AURA main network.
**Mainnet AURA is real money.** Back up your wallet and keep the backup safe.

| File | What it is |
| --- | --- |
| `install.sh` | One-command installer for a Linux server (Ubuntu 22.04+ or Debian 12+, Intel/AMD) |
| `deploy-seeds.sh` | For the project: sets up the seed servers from a Mac in one command |
| `seeds.txt` | Addresses of the project's seed servers. New nodes connect to these first |
| `bin/` | AURA Core programs for Linux x86_64: `aurad` (the node), `aura-cli`, `aura-util`, `aura-wallet`, `aura-tx` |
| `explorer/` | The block explorer website (Python 3, no extra packages) |
| `SHA256SUMS` | Checksums of every file in the kit |

## Run a node

On a fresh server, as root:

```
unzip aura-mainnet-kit.zip
sudo bash aura-mainnet-kit/install.sh            # just a node
sudo bash aura-mainnet-kit/install.sh --mine     # a node that also mines
```

The node starts now and after every reboot. It keeps the blockchain and its
wallet in `/home/aura/.aura`. If the server already runs the AURA testnet kit,
add `--replace-testnet`: the testnet node stops and its data moves to
`/home/aura/.aura-testnet`.

Useful commands:

```
sudo -u aura aura-cli -datadir=/home/aura/.aura getblockchaininfo
sudo -u aura aura-cli -datadir=/home/aura/.aura -rpcwallet=node getnewaddress
sudo -u aura aura-cli -datadir=/home/aura/.aura -rpcwallet=node getbalances
sudo -u aura aura-cli -datadir=/home/aura/.aura -rpcwallet=node backupwallet /home/aura/node-wallet-backup.dat
sudo journalctl -u aurad -f
sudo bash aura-mainnet-kit/install.sh --uninstall
```

## On a Mac

The Mac kit (aura-mainnet-mac-kit.zip, Apple Silicon M1 or newer, macOS 14+) has the programs
and one script (it has its own README). The programs are not signed with an Apple Developer ID; the script removes
macOS's download quarantine from them, and if macOS still warns, right-click the program in
Finder and choose Open once.

```
cd ~/Downloads/aura-mainnet-mac-kit
bash aura-mac.sh start     # node + mining with 2 CPU threads
bash aura-mac.sh status
bash aura-mac.sh backup    # encrypted copy in ~/AURA-backups; copy it to two USB sticks
bash aura-mac.sh stop
```

## On Windows

Install the AURA Wallet app from the latest release, then double-click `Mine AURA.cmd` in
[`windows/`](windows/). It opens the wallet, waits until it is in sync and mines into it with
the miner built into the app. Press Q to stop. See [`windows/README.txt`](windows/README.txt).

## Mine with xmrig

AURA uses RandomX (`rx/0`). Run the solo bridge from the AURA Core source
(`contrib/mining/aura-stratum.py`) next to your node and point xmrig at it.
See `doc/aura-mining.md` in the source.

## Network facts

| | |
| --- | --- |
| P2P port | 7333 |
| RPC port | 7332 (local only) |
| Addresses | `aura1z…` (quantum-safe, ML-DSA-65). Classic addresses are refused |
| Block time | 2.5 minutes, difficulty adjusts every block |
| Reward | 40 AURA: 36 to the miner, 4 to the dev fund, until block 875,000 |
| Coinbase maturity | 400 blocks (about 17 hours) |
| Genesis | `ab811cb783e4826ad404a188026ddfe59ca5ab70f86b49727e1ae7183d9aeb95` |
| Dev fund | `aura1zwgyhn0wngsahglggenwe330lh2z63kdneyq8w8kqugplvjvd8nms5m2uhv` (2-of-3 ML-DSA-65 multisig) |
