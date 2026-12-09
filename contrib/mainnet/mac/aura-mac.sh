#!/bin/bash
# Run an AURA mainnet node on a Mac (Apple Silicon or Intel), and mine with it.
#
#   bash aura-mac.sh start      # start the node and mining
#   bash aura-mac.sh status     # how it's doing
#   bash aura-mac.sh backup     # copy the wallet to ~/Desktop (then move it somewhere safe)
#   bash aura-mac.sh stop       # stop everything (safe; start again any time)
#
# While it runs, the Mac is kept from sleeping (keep it plugged in).
#
# Settings you can change by putting them before the command, e.g.
#   MINE_THREADS=4 bash aura-mac.sh start     # more CPU threads (default 2; 0 = don't mine)
#   LISTEN=0       bash aura-mac.sh start     # don't accept incoming connections
#
# Mined AURA is real money: run "backup" after starting and keep the copy safe.
# Never put a dev-fund key on this node.

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

BIN="${BIN:-$HERE/bin}"
DATADIR="${DATADIR:-$HOME/AURA}"
MINE_THREADS="${MINE_THREADS:-2}"
LISTEN="${LISTEN:-1}"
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
    "${CLI[@]}" loadwallet node >/dev/null 2>&1 || "${CLI[@]}" createwallet node >/dev/null
  fi
  ADDR_FILE="$DATADIR/mining-address.txt"
  [ -s "$ADDR_FILE" ] || "${CLI[@]}" -rpcwallet=node getnewaddress mining > "$ADDR_FILE"
  ADDR=$(cat "$ADDR_FILE")
  if [ "$MINE_THREADS" -gt 0 ]; then
    "${CLI[@]}" setmining true "$ADDR" "$MINE_THREADS" >/dev/null
    echo "Mining with $MINE_THREADS CPU threads to $ADDR"
  fi
  PID=$(cat "$DATADIR/aurad.pid" 2>/dev/null || pgrep -f "aurad -datadir=$DATADIR" | head -1)
  if ! pgrep -f "caffeinate -s -i -w $PID" >/dev/null; then
    nohup caffeinate -s -i -w "$PID" >/dev/null 2>&1 &
  fi
  status
}

backup() {
  running || { echo "Start the node first."; exit 1; }
  OUT="$HOME/Desktop/aura-wallet-backup-$(date +%Y%m%d).dat"
  "${CLI[@]}" -rpcwallet=node backupwallet "$OUT"
  echo "Wallet copied to $OUT. Move it to a USB stick and keep it safe; anyone with it can spend your AURA."
}

stop() {
  if running; then "${CLI[@]}" stop >/dev/null; echo "Stopping the node (it can take a minute)..."; else echo "Not running."; fi
}

status() {
  if ! running; then echo "The AURA node is not running."; return; fi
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
  *) sed -n '2,17p' "$0"; exit 1 ;;
esac
