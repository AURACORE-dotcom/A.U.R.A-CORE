#!/usr/bin/env bash
# Set up the AURA mainnet seed servers from your Mac, in one command.
#
#   cd ~/Downloads/aura-mainnet-kit
#   bash deploy-seeds.sh 203.0.113.10 203.0.113.11 203.0.113.12
#
# Give the public IP addresses of your 2 or 3 new servers (Ubuntu 24.04).
# The first server also gets the block explorer website.
# Every server mines a little with one CPU thread, so the network keeps making
# blocks even before anyone else joins. Servers that run the testnet kit are
# switched to mainnet (their testnet data is kept).
#
# You need to be able to log in to each server with SSH (the server company
# sets this up when you add your SSH key; see the guide). The login name is
# root by default; for Oracle Cloud and other Ubuntu images that use "ubuntu":
#   SSH_USER=ubuntu bash deploy-seeds.sh 203.0.113.10
# You may be asked "Are you sure you want to continue connecting?" once per
# server: type yes and press Enter.

set -euo pipefail
cd "$(dirname "$0")"
SSH_USER="${SSH_USER:-root}"
SUDO=""; [ "$SSH_USER" = root ] || SUDO="sudo"

[ $# -ge 1 ] || { sed -n '2,15p' "$0"; exit 1; }
for ip in "$@"; do
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "'$ip' doesn't look like an IPv4 address (like 203.0.113.10)."; exit 1; }
done

# Record the seed servers in the kit, so every copy of the kit you share
# afterwards connects people to them.
{
  echo "# AURA mainnet seed servers (one per line, port 7333)"
  for ip in "$@"; do echo "$ip"; done
} > seeds.txt
echo "Saved the seed list in seeds.txt: $*"

KITNAME=aura-mainnet-kit
TARBALL="${TMPDIR:-/tmp}/aura-kit-$$.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$TARBALL" --exclude='*.tar.gz' -C .. "$(basename "$PWD")"

first=1
for ip in "$@"; do
  others=$(printf '%s\n' "$@" | { grep -vx "$ip" || true; } | paste -sd, -)
  extra=""
  [ "$first" = 1 ] && extra="--explorer"
  echo
  echo "=============================================================="
  echo " Setting up $ip $( [ "$first" = 1 ] && echo '(with explorer)')"
  echo "=============================================================="
  scp -o StrictHostKeyChecking=accept-new -q "$TARBALL" "$SSH_USER@$ip:$KITNAME.tar.gz"
  ssh -o StrictHostKeyChecking=accept-new "$SSH_USER@$ip" \
    "rm -rf ~/$KITNAME && mkdir -p ~/$KITNAME && tar -xzf ~/$KITNAME.tar.gz -C ~/$KITNAME --strip-components=1 && $SUDO bash ~/$KITNAME/install.sh --seed --mine --mine-threads 1 --seeds '$others' --replace-testnet $extra"
  first=0
done
rm -f "$TARBALL"

echo
echo "All done. Explorer: http://$1/"
echo "Check a server any time with:  ssh $SSH_USER@$1 'sudo -u aura aura-cli -datadir=/home/aura/.aura getblockchaininfo'"
