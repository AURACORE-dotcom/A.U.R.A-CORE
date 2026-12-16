# AURA mainnet kit for Mac

Runs an AURA mainnet node on an Apple Silicon Mac (M1 or newer, macOS 14+) and mines with it.
**Mainnet AURA is real money.** Back up your wallet and keep the backup safe.

| File | What it is |
| --- | --- |
| `aura-mac.sh` | Starts, stops and backs up the node and miner |
| `bin/` | AURA Core programs for Apple Silicon: `aurad` (the node), `aura-cli`, `aura-wallet`, `aura-tx` |
| `SHA256SUMS` | Checksums of every file in the kit |

The programs are not signed with an Apple Developer ID. The script removes macOS's download
quarantine from them; if macOS still warns, right-click the program in Finder and choose Open once.

## Start

```
cd ~/Downloads/aura-mainnet-mac-kit
bash aura-mac.sh start     # node + mining with 2 CPU threads (MINE_THREADS=4 bash aura-mac.sh start for more)
bash aura-mac.sh status
bash aura-mac.sh backup    # encrypted copy in ~/AURA-backups
bash aura-mac.sh stop
```

The first start makes your wallet and asks for a **passphrase**. Write it on paper. Without it the
coins can never be spent, and nobody can recover it. Mining works while the wallet is locked.

The node keeps its data in `~/AURA`. While it runs, the Mac is kept awake: keep it plugged in.

## Backup

Run `bash aura-mac.sh backup` right after the first start. Copy the file from `~/AURA-backups`
to two USB sticks kept in two different places, and keep the passphrase on paper, apart from them.
Never put the backup in iCloud, Google Drive, email, chat apps or photos (the Desktop and
Documents folders may sync to iCloud).

## Network facts

| | |
| --- | --- |
| P2P port | 7333 |
| Payable addresses | `aura1z…` only (quantum-safe, ML-DSA-65) |
| Block time | 2.5 minutes, difficulty adjusts every block |
| Reward | 40 AURA: 36 to the miner, 4 to the dev fund, until block 875,000 |
| Coinbase maturity | 400 blocks (about 17 hours) |

AURA Core has had in-house testing but no independent audit yet. Security problems: report privately,
see SECURITY.md in the source.
