#!/bin/bash
# Run an AURA mainnet node on a Mac (Apple Silicon or Intel), and mine with it.
#
#   bash aura-mac.sh start      # start the node and mining
#   bash aura-mac.sh status     # how it's doing
#   bash aura-mac.sh backup     # copy the wallet to ~/AURA-backups (then to two USB sticks)
#   bash aura-mac.sh stop       # stop everything (safe; start again any time)
#
# While it runs, the Mac is kept from sleeping (keep it plugged in).
#
# Settings you can change by putting them before the command, e.g.
#   MINE_THREADS=4 bash aura-mac.sh start     # more CPU threads (default 2; 0 = don't mine)
#   LISTEN=0       bash aura-mac.sh start     # don't accept incoming connections
#   FRESH_ADDRESS=0 bash aura-mac.sh start    # mine every block to the same address
#
# By default each block you mine pays a new address from this wallet, so your
# rewards are not all visible under one address. All of them belong to the one
# wallet, and one backup ("backup" below) covers every address, past and future.
#
# The first "start" creates the wallet and asks for a passphrase that protects it.
# Mined AURA is real money: run "backup" after starting and keep the copy safe.
# Never put a dev-fund key on this node.

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

BIN="${BIN:-$HERE/bin}"
DATADIR="${DATADIR:-$HOME/AURA}"
MINE_THREADS="${MINE_THREADS:-2}"
LISTEN="${LISTEN:-1}"
FRESH_ADDRESS="${FRESH_ADDRESS:-1}"
CLI=("$BIN/aura-cli" "-datadir=$DATADIR")

[ -x "$BIN/aurad" ] || { echo "Can't find AURA Core in $BIN (set BIN=/path/to/bin)"; exit 1; }
# Downloaded programs are quarantined by macOS; this kit's own files are safe to run.
xattr -dr com.apple.quarantine "$BIN" 2>/dev/null || true
mkdir -p "$DATADIR"

conf() {
  [ -f "$DATADIR/aura.conf" ] && return
  cat > "$DATADIR/aura.conf" <<CONF
# AURA mainnet node on this Mac. Made by aura-mac.sh.
server=1
listen=$LISTEN
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
dbcache=300
fallbackfee=0.0001
wallet=node
# Many addresses ready in advance, so a fresh address per block works while the wallet is locked.
keypool=10000
CONF
}

running() { "${CLI[@]}" getblockcount >/dev/null 2>&1; }

start() {
  conf
  if ! running; then
    echo "Starting the AURA node..."
    "$BIN/aurad" -datadir="$DATADIR" -daemon >/dev/null
    for _ in $(seq 1 60); do running && break; sleep 1; done
    running || { echo "The node didn't start. See $DATADIR/debug.log"; exit 1; }
  fi
  if ! "${CLI[@]}" listwallets | grep -q '"node"'; then
    "${CLI[@]}" loadwallet node >/dev/null 2>&1 || new_wallet
  fi
  ADDR_FILE="$DATADIR/mining-address.txt"
  [ -s "$ADDR_FILE" ] || "${CLI[@]}" -rpcwallet=node getnewaddress mining > "$ADDR_FILE"
  ADDR=$(cat "$ADDR_FILE")
  if [ "$MINE_THREADS" -gt 0 ]; then
    "${CLI[@]}" setmining true "$ADDR" "$MINE_THREADS" >/dev/null
    echo "Mining with $MINE_THREADS CPU threads to $ADDR"
  fi
  if [ "$MINE_THREADS" -gt 0 ] && [ "$FRESH_ADDRESS" = 1 ] && ! pgrep -f "aura-mac.sh rotate" >/dev/null; then
    nohup bash "$HERE/aura-mac.sh" rotate >> "$DATADIR/rotate.log" 2>&1 &
    echo "Each block found will pay a new address (log: $DATADIR/rotate.log)"
  fi
  PID=$(cat "$DATADIR/aurad.pid" 2>/dev/null || pgrep -f "aurad -datadir=$DATADIR" | head -1)
  if ! pgrep -f "caffeinate -s -i -w $PID" >/dev/null; then
    nohup caffeinate -s -i -w "$PID" >/dev/null 2>&1 &
  fi
  status
}

# First start only: make the wallet, protected by a passphrase from the start.
new_wallet() {
  echo
  echo "Making your AURA wallet. Choose a long passphrase (for example 6 random words)"
  echo "and write it on paper now. Without it the coins can never be spent, and nobody"
  echo "can recover it. (Mining still works while the wallet is locked.)"
  read -r -s -p "Passphrase: " p1; echo
  read -r -s -p "Same passphrase again: " p2; echo
  [ -n "$p1" ] && [ "$p1" = "$p2" ] || { echo "They didn't match. Run start again."; exit 1; }
  printf 'wallet_name=node\npassphrase=%s\n' "$p1" | "${CLI[@]}" -named -stdin createwallet >/dev/null
  # Prepare 10,000 addresses now, so a fresh address per block works while locked.
  printf '%s\n120\n' "$p1" | "${CLI[@]}" -rpcwallet=node -stdin walletpassphrase >/dev/null
  unset p1 p2
  "${CLI[@]}" -rpcwallet=node keypoolrefill 10000 >/dev/null
  "${CLI[@]}" -rpcwallet=node walletlock >/dev/null
  echo "Wallet made and locked. Next: bash aura-mac.sh backup"
}

backup() {
  running || { echo "Start the node first."; exit 1; }
  # Not the Desktop or Documents: those may sync to iCloud.
  mkdir -p "$HOME/AURA-backups"
  OUT="$HOME/AURA-backups/aura-wallet-$(date +%Y%m%d-%H%M).dat"
  "${CLI[@]}" -rpcwallet=node backupwallet "$OUT"
  echo "Wallet copied to $OUT"
  echo "Copy it to two USB sticks kept in two different places. One backup covers every address,"
  echo "including future ones. Never put it in iCloud, Google Drive, email or WhatsApp."
}

# Watch the tip; when this node mined it, point the miner at a fresh address.
rotate() {
  last=""
  while running; do
    tip=$("${CLI[@]}" getbestblockhash 2>/dev/null || true)
    if [ -n "$tip" ] && [ "$tip" != "$last" ]; then
      last=$tip
      info=$("${CLI[@]}" getmininginfo 2>/dev/null || true)
      cur=$(printf '%s' "$info" | /usr/bin/python3 -c 'import json,sys; m=json.load(sys.stdin).get("localminer",{}); print(m.get("address","") if m.get("running") else "")' 2>/dev/null || true)
      paid=$("${CLI[@]}" getblock "$tip" 2 2>/dev/null | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["tx"][0]["vout"][0]["scriptPubKey"].get("address",""))' 2>/dev/null || true)
      if [ -n "$cur" ] && [ "$cur" = "$paid" ]; then
        threads=$(printf '%s' "$info" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["localminer"]["threads"])')
        new=$("${CLI[@]}" -rpcwallet=node getnewaddress mining)
        "${CLI[@]}" setmining true "$new" "$threads" >/dev/null && echo "$(date -u +%FT%TZ) mined $tip; next block pays $new"
      fi
    fi
    sleep 15
  done
}

stop() {
  if running; then "${CLI[@]}" stop >/dev/null; echo "Stopping the node (it can take a minute)..."; else echo "Not running."; fi
}

status() {
  if ! running; then echo "The AURA node is not running."; return; fi
  pgrep -f "aura-mac.sh rotate" >/dev/null && echo "Addresses:    a new one for every block found"
  echo "Blocks:       $("${CLI[@]}" getblockcount)"
  echo "Connections:  $("${CLI[@]}" getconnectioncount)"
  "${CLI[@]}" getmininginfo | /usr/bin/python3 -c 'import json,sys; m=json.load(sys.stdin).get("localminer",{}); print("Mining:      ", "on, %.0f hashes/s, %s blocks found" % (m.get("hashrate",0), m.get("blocks_found","?")) if m.get("running") else "off")'
  "${CLI[@]}" -rpcwallet=node getbalances | /usr/bin/python3 -c 'import json,sys; b=json.load(sys.stdin)["mine"]; print("Wallet:       %s AURA spendable, %s still maturing" % (b["trusted"], b["immature"]))'
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  backup) backup ;;
  rotate) rotate ;;
  *) sed -n '2,23p' "$0"; exit 1 ;;
esac
