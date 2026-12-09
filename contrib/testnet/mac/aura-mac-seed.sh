#!/bin/bash
# Run the first AURA testnet node (the "seed") on a Mac, and mine with it.
#
#   bash aura-mac-seed.sh start      # start the node, mining, and the explorer + faucet
#   bash aura-mac-seed.sh status     # how it's doing
#   bash aura-mac-seed.sh stop       # stop everything (safe; start again any time)
#
# While it runs, the Mac is kept from sleeping (it must stay plugged in, and on a
# MacBook the lid must stay open unless an external display is attached).
#
# Settings you can change by putting them before the command, e.g.
#   MINE_THREADS=4 bash aura-mac-seed.sh start
#   EXPLORER=0     bash aura-mac-seed.sh start    # no explorer/faucet
#   SEEDS=203.0.113.10 bash aura-mac-seed.sh start        # also connect to these nodes
#   MINE_ADDRESS=taura1z... bash aura-mac-seed.sh start   # send mining rewards elsewhere,
#                                       for example to the faucet wallet on the seed server
#
# Testnet coins have no value. Never put a mainnet dev-fund key on this Mac's node.

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

BIN="${BIN:-$HOME/aura-core-testnet/build/bin}"
DATADIR="${DATADIR:-$HOME/AURA-testnet}"
MINE_THREADS="${MINE_THREADS:-2}"
EXPLORER="${EXPLORER:-1}"
EXPLORER_PORT="${EXPLORER_PORT:-8080}"
EXPLORER_DIR="${EXPLORER_DIR:-$HERE/../explorer}"
SEEDS="${SEEDS:-}"
MINE_ADDRESS="${MINE_ADDRESS:-}"
CLI=("$BIN/aura-cli" "-datadir=$DATADIR")

[ -x "$BIN/aurad" ] || { echo "Can't find AURA Core in $BIN (set BIN=/path/to/build/bin)"; exit 1; }
mkdir -p "$DATADIR"

conf() {
  [ -f "$DATADIR/aura.conf" ] && return
  cat > "$DATADIR/aura.conf" <<EOF
# AURA testnet seed node on this Mac. Made by aura-mac-seed.sh.
testnet4=1
server=1
txindex=1
[testnet4]
listen=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
maxconnections=60
dbcache=300
fallbackfee=0.0001
wallet=node
EOF
}

add_seeds() {
  for s in ${SEEDS//,/ }; do
    [[ "$s" == *:* ]] || s="$s:17333"
    grep -q "^addnode=$s\$" "$DATADIR/aura.conf" || echo "addnode=$s" >> "$DATADIR/aura.conf"
    "${CLI[@]}" addnode "$s" add >/dev/null 2>&1 || true
  done
}

running() { "${CLI[@]}" getblockcount >/dev/null 2>&1; }

start() {
  conf
  if ! running; then
    echo "Starting the AURA node..."
    "$BIN/aurad" -datadir="$DATADIR" -daemon >/dev/null
    for _ in $(seq 1 60); do running && break; sleep 1; done
    running || { echo "The node didn't start. See $DATADIR/testnet/debug.log"; exit 1; }
  fi
  if ! "${CLI[@]}" listwallets | grep -q '"node"'; then
    "${CLI[@]}" loadwallet node >/dev/null 2>&1 || "${CLI[@]}" createwallet node >/dev/null
  fi
  ADDR_FILE="$DATADIR/mining-address.txt"
  [ -s "$ADDR_FILE" ] || "${CLI[@]}" -rpcwallet=node getnewaddress mining > "$ADDR_FILE"
  ADDR=$(cat "$ADDR_FILE")
  [ -n "$MINE_ADDRESS" ] && ADDR="$MINE_ADDRESS"
  add_seeds
  "${CLI[@]}" setmining true "$ADDR" "$MINE_THREADS" >/dev/null
  echo "Mining with $MINE_THREADS CPU threads to $ADDR"

  # Keep the Mac awake for as long as the node runs.
  PID=$(cat "$DATADIR/testnet/aurad.pid" 2>/dev/null || pgrep -f "aurad -datadir=$DATADIR" | head -1)
  if ! pgrep -f "caffeinate -s -i -w $PID" >/dev/null; then
    nohup caffeinate -s -i -w "$PID" >/dev/null 2>&1 &
  fi

  if [ "$EXPLORER" = 1 ] && ! pgrep -f "aura-explorer.py.*--port $EXPLORER_PORT" >/dev/null; then
    nohup /usr/bin/python3 -I "$EXPLORER_DIR/aura-explorer.py" --datadir "$DATADIR" --port "$EXPLORER_PORT" \
      --faucet-wallet node --faucet-amount 10 --faucet-state "$DATADIR/faucet-state.json" \
      >> "$DATADIR/explorer.log" 2>&1 &
    sleep 1
    echo "Explorer + faucet: http://localhost:$EXPLORER_PORT/"
  fi
  status
}

stop() {
  pkill -f "aura-explorer.py.*--port $EXPLORER_PORT" 2>/dev/null || true
  if running; then "${CLI[@]}" stop >/dev/null; echo "Stopping the node (it can take a minute)..."; fi
}

status() {
  if ! running; then echo "The AURA node is not running."; return; fi
  echo "Blocks:       $("${CLI[@]}" getblockcount)"
  echo "Connections:  $("${CLI[@]}" getconnectioncount)"
  "${CLI[@]}" getmininginfo | /usr/bin/python3 -c 'import json,sys; m=json.load(sys.stdin).get("localminer",{}); print("Mining:      ", "on, %.0f hashes/s, %s blocks found" % (m.get("hashrate",0), m.get("blocks_found", m.get("blocks","?"))) if m.get("running") else "off")'
  "${CLI[@]}" -rpcwallet=node getbalances | /usr/bin/python3 -c 'import json,sys; b=json.load(sys.stdin)["mine"]; print("Wallet:       %s tAURA spendable, %s still maturing" % (b["trusted"], b["immature"]))'
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
