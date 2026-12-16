#!/usr/bin/env bash
# AURA mainnet node installer.
#
# Installs an AURA mainnet node on an Ubuntu (22.04 or newer) or Debian (12 or newer) server and
# keeps it running in the background, restarting it after crashes and reboots.
#
#   sudo bash install.sh                    # a normal node that helps the network
#   sudo bash install.sh --mine             # ...and mines AURA with the CPU
#   sudo bash install.sh --seed --mine --explorer   # a project seed server
#
# Options:
#   --mine              mine with the built-in miner (rewards go to this node's wallet)
#   --mine-threads N    CPU threads for mining (default: 1)
#   --explorer          run the block explorer website on port 80
#   --seed              a project seed server: more connections, always reachable
#   --seeds "a,b,c"     other nodes to connect to (default: the list in seeds.txt)
#   --kit DIR|URL       where the AURA binaries and explorer are (default: next to this script)
#   --replace-testnet   this server runs the AURA testnet kit: stop it and switch to mainnet
#                       (the testnet data is kept in /home/aura/.aura-testnet)
#   --uninstall         stop and remove the node (keeps the blockchain and wallet in /home/aura)
#
# The node wallet holds real AURA once it mines. Back it up (see the end of the install).
# Never put the dev-fund keys on a server.

set -euo pipefail

MINE=0; THREADS=1; EXPLORER=0; SEED=0; SEEDS=""; KIT=""; UNINSTALL=0; REPLACE_TESTNET=0
while [ $# -gt 0 ]; do
  case "$1" in
    --mine) MINE=1 ;;
    --mine-threads) THREADS="$2"; shift ;;
    --explorer) EXPLORER=1 ;;
    --seed) SEED=1 ;;
    --seeds) SEEDS="$2"; shift ;;
    --kit) KIT="$2"; shift ;;
    --replace-testnet) REPLACE_TESTNET=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)"; exit 1 ;;
  esac
  shift
done

say()  { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
die()  { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Please run as root: sudo bash install.sh $*"
[[ "$THREADS" =~ ^[0-9]+$ ]] || die "--mine-threads must be a number"

AURA_USER=aura
AURA_HOME=/home/$AURA_USER
DATADIR=$AURA_HOME/.aura
CLI="runuser -u $AURA_USER -- /usr/local/bin/aura-cli -datadir=$DATADIR"

if [ "$UNINSTALL" = 1 ]; then
  say "Stopping and removing the AURA node"
  systemctl disable --now aura-explorer.service 2>/dev/null || true
  systemctl disable --now aurad.service 2>/dev/null || true
  rm -f /etc/systemd/system/aurad.service /etc/systemd/system/aura-explorer.service
  rm -f /usr/local/bin/aurad /usr/local/bin/aura-cli /usr/local/bin/aura-tx /usr/local/bin/aura-util /usr/local/bin/aura-wallet
  rm -rf /opt/aura-explorer
  systemctl daemon-reload
  echo "Removed. Your blockchain copy and wallet are still in $DATADIR (delete that folder to remove them too)."
  exit 0
fi

# ---------------------------------------------------------------- the kit
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -n "$KIT" ] || KIT="$HERE"
if [[ "$KIT" =~ ^https:// ]]; then
  say "Downloading the AURA mainnet kit"
  TMP=$(mktemp -d)
  curl -fsSL "$KIT" -o "$TMP/kit.tar.gz" || die "Could not download $KIT"
  tar -xzf "$TMP/kit.tar.gz" -C "$TMP"
  KIT="$(dirname "$(find "$TMP" -name install.sh -print -quit)")"
fi
[ -d "$KIT/bin" ] || die "Can't find the AURA programs (a 'bin' folder) in $KIT"

ARCH=$(uname -m)
[ "$ARCH" = "x86_64" ] || die "This kit has programs for x86_64 (Intel/AMD) servers only; this server is $ARCH. Pick an Intel/AMD server, or build AURA Core from source."

if [ -z "$SEEDS" ] && [ -f "$KIT/seeds.txt" ]; then
  SEEDS=$({ grep -v '^\s*#' "$KIT/seeds.txt" || true; } | tr -s ' \n' ',' | sed 's/^,//; s/,$//')
fi

# ---------------------------------------------------------------- testnet on this server?
if [ -f "$DATADIR/aura.conf" ] && grep -q '^testnet4=1' "$DATADIR/aura.conf"; then
  [ "$REPLACE_TESTNET" = 1 ] || die "This server runs the AURA testnet. To switch it to mainnet, run again with --replace-testnet (testnet data is kept)."
  say "Stopping the testnet node and keeping its data in $AURA_HOME/.aura-testnet"
  systemctl disable --now aura-explorer.service 2>/dev/null || true
  systemctl disable --now aurad.service 2>/dev/null || true
  [ -e "$AURA_HOME/.aura-testnet" ] && die "$AURA_HOME/.aura-testnet already exists; move it away first."
  mv "$DATADIR" "$AURA_HOME/.aura-testnet"
fi

# ---------------------------------------------------------------- system
say "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q || echo "(Could not refresh the package list; trying with the current one.)"
apt-get install -y -q libsqlite3-0 python3 curl ca-certificates ufw

# Small servers: add swap so a memory spike can't kill the node.
MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
if [ "$MEM_MB" -lt 3500 ] && ! swapon --show | grep -q .; then
  say "Adding 2 GB of swap (this server has ${MEM_MB} MB of memory)"
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

say "Installing AURA Core"
install -m 0755 "$KIT"/bin/aurad "$KIT"/bin/aura-cli /usr/local/bin/
for p in aura-tx aura-util aura-wallet; do [ -f "$KIT/bin/$p" ] && install -m 0755 "$KIT/bin/$p" /usr/local/bin/; done
/usr/local/bin/aurad -version | head -1 || die "aurad does not run on this server (missing libraries?)"

id "$AURA_USER" >/dev/null 2>&1 || useradd --system --create-home --home-dir "$AURA_HOME" --shell /usr/sbin/nologin "$AURA_USER"
install -d -o "$AURA_USER" -g "$AURA_USER" -m 0750 "$DATADIR"

# ---------------------------------------------------------------- config
CONF=$DATADIR/aura.conf
if [ ! -f "$CONF" ]; then
  say "Writing $CONF"
  {
    echo "# AURA mainnet node. Made by install.sh; edit and run: systemctl restart aurad"
    echo "server=1"
    echo "txindex=1"
    echo "listen=1"
    echo "rpcbind=127.0.0.1"
    echo "rpcallowip=127.0.0.1"
    if [ "$SEED" = 1 ]; then echo "maxconnections=200"; else echo "maxconnections=40"; fi
    echo "dbcache=200"
    echo "fallbackfee=0.0001"
    echo "maxmempool=100"
    IFS=',' read -ra LIST <<< "$SEEDS"
    for s in "${LIST[@]}"; do
      s=$(echo "$s" | tr -d '[:space:]'); [ -n "$s" ] || continue
      [[ "$s" == *:* ]] || s="$s:7333"
      echo "addnode=$s"
    done
  } > "$CONF"
  chown "$AURA_USER:$AURA_USER" "$CONF"; chmod 0640 "$CONF"
else
  echo "Keeping the existing $CONF"
fi

cat > /etc/systemd/system/aurad.service <<EOF
[Unit]
Description=AURA mainnet node
After=network-online.target
Wants=network-online.target

[Service]
User=$AURA_USER
Group=$AURA_USER
ExecStart=/usr/local/bin/aurad -datadir=$DATADIR -printtoconsole=0
ExecStop=/usr/local/bin/aura-cli -datadir=$DATADIR stop
Restart=on-failure
RestartSec=15
TimeoutStopSec=300
Nice=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=false

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable aurad.service >/dev/null
systemctl restart aurad.service

say "Waiting for the node to start"
for i in $(seq 1 60); do
  if $CLI getblockcount >/dev/null 2>&1; then break; fi
  sleep 2
  [ "$i" = 60 ] && die "The node did not start. See: journalctl -u aurad -n 50 and $DATADIR/debug.log"
done
echo "Node is running. Blocks so far: $($CLI getblockcount)"

# ---------------------------------------------------------------- wallet + mining
if [ "$MINE" = 1 ]; then
  WALLET=node
  if ! $CLI listwallets | grep -q "\"$WALLET\""; then
    if ! $CLI loadwallet "$WALLET" >/dev/null 2>&1; then
      # New wallet: protect it with a passphrase from the start (mining works while it is locked).
      # Existing wallets can't be encrypted later on this version, so this is the moment.
      if [ -t 0 ] && [ -z "${AURA_NO_PASSPHRASE:-}" ]; then
        echo
        echo "Choose a wallet passphrase (for example 6 random words) and write it on paper now."
        echo "Without it the mined coins can never be spent, and nobody can recover it."
        read -r -s -p "Passphrase: " P1; echo
        read -r -s -p "Same passphrase again: " P2; echo
        [ -n "$P1" ] && [ "$P1" = "$P2" ] || die "The passphrases didn't match. Run the installer again."
        printf 'wallet_name=%s\npassphrase=%s\n' "$WALLET" "$P1" | $CLI -named -stdin createwallet >/dev/null
        printf '%s\n60\n' "$P1" | $CLI -rpcwallet="$WALLET" -stdin walletpassphrase >/dev/null
        unset P1 P2
        $CLI -rpcwallet="$WALLET" keypoolrefill 1000 >/dev/null
        $CLI -rpcwallet="$WALLET" walletlock >/dev/null
        echo "Wallet '$WALLET' made and locked with your passphrase."
      else
        $CLI createwallet "$WALLET" >/dev/null
        echo "WARNING: wallet '$WALLET' has NO passphrase (installer not run from a terminal, or AURA_NO_PASSPHRASE set)."
        echo "Anyone who gets into this server can spend its coins. Move rewards to a wallet you control."
      fi
    fi
  fi
  # Load it again after restarts.
  grep -q "^wallet=$WALLET" "$CONF" || echo "wallet=$WALLET" >> "$CONF"
  ADDR_FILE=$DATADIR/mining-address.txt
  if [ ! -s "$ADDR_FILE" ]; then
    $CLI -rpcwallet="$WALLET" getnewaddress "mining" > "$ADDR_FILE"
    chown "$AURA_USER:$AURA_USER" "$ADDR_FILE"
  fi
  ADDR=$(cat "$ADDR_FILE")
  echo "Wallet '$WALLET' address: $ADDR"
fi

if [ "$MINE" = 1 ]; then
  say "Switching on the built-in miner ($THREADS thread(s))"
  sed -i '/^mineaddress=/d; /^minethreads=/d' "$CONF"
  printf 'mineaddress=%s\nminethreads=%s\n' "$ADDR" "$THREADS" >> "$CONF"
  $CLI setmining true "$ADDR" "$THREADS" >/dev/null || true
fi

# ---------------------------------------------------------------- explorer
if [ "$EXPLORER" = 1 ]; then
  say "Installing the block explorer on port 80"
  [ -d "$KIT/explorer" ] || die "Can't find the explorer folder in the kit"
  install -d /opt/aura-explorer
  install -m 0644 "$KIT/explorer/aura-explorer.py" "$KIT/explorer/index.html" "$KIT/explorer/logo.svg" /opt/aura-explorer/
  cat > /etc/systemd/system/aura-explorer.service <<EOF
[Unit]
Description=AURA block explorer
After=aurad.service
Requires=aurad.service

[Service]
User=$AURA_USER
Group=$AURA_USER
ExecStart=/usr/bin/python3 -I /opt/aura-explorer/aura-explorer.py --network mainnet --datadir $DATADIR --port 80
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
# Keep the explorer from taking the node down with it on a small server.
MemoryMax=256M
TasksMax=128
Restart=always
RestartSec=10
ProtectSystem=strict
ReadWritePaths=$DATADIR

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable aura-explorer.service >/dev/null
  systemctl restart aura-explorer.service
fi

# ---------------------------------------------------------------- firewall
say "Opening the firewall for AURA (port 7333)"
# Keep SSH open on the port it really uses, so enabling the firewall can't lock you out.
SSH_PORTS=$( { sshd -T 2>/dev/null | awk '$1=="port"{print $2}'; } | sort -u)
[ -n "$SSH_PORTS" ] || SSH_PORTS=22
for port in $SSH_PORTS; do ufw allow "$port"/tcp >/dev/null; done
ufw allow 7333/tcp >/dev/null
[ "$EXPLORER" = 1 ] && ufw allow 80/tcp >/dev/null
ufw --force enable >/dev/null
# Some cloud images (Oracle Cloud's Ubuntu) ship their own iptables rules that
# reject everything but SSH; let AURA through those too and keep it after reboots.
if iptables -S INPUT 2>/dev/null | grep -q -- "-j REJECT"; then
  for port in 7333 $( [ "$EXPLORER" = 1 ] && echo 80 ); do
    iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport "$port" -j ACCEPT
  done
  command -v netfilter-persistent >/dev/null && netfilter-persistent save >/dev/null 2>&1 || true
fi

IP=$(curl -fs4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
say "Done. This AURA mainnet node is running."
echo "  Server address:   $IP (AURA port 7333)"
[ "$EXPLORER" = 1 ] && echo "  Block explorer:   http://$IP/"
[ "$MINE" = 1 ] && echo "  Mining to:        $ADDR"
echo
echo "  Useful commands:"
echo "    sudo -u aura aura-cli -datadir=$DATADIR getblockchaininfo   # how far along it is"
echo "    sudo -u aura aura-cli -datadir=$DATADIR getpeerinfo | grep -c addr   # how many peers"
echo "    sudo systemctl restart aurad      # restart the node"
echo "    sudo journalctl -u aurad -f       # watch the log"
if [ "$MINE" = 1 ]; then
  echo
  echo "  IMPORTANT: mined AURA is real money. Back up the wallet now and keep the copy off this server:"
  echo "    sudo -u aura aura-cli -datadir=$DATADIR -rpcwallet=node backupwallet $AURA_HOME/node-wallet-backup.dat"
  echo "  Then copy it to your own computer (for example: scp root@$IP:$AURA_HOME/node-wallet-backup.dat .)"
  echo "  and delete it from the server. Mined coins can be spent after 400 blocks (about 17 hours)."
fi
