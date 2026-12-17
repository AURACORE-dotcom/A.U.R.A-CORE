#!/usr/bin/env bash
# AURA release smoke test: run against the BUILT PACKAGE's binaries (not a dev build)
# before anything is published. Uses a fresh, throw-away mainnet data directory with
# networking off, so it touches no real wallet and needs no peers.
#
# Usage: contrib/wallet/smoke-test.sh <dir-with-aurad-and-aura-cli>
# Exit code 0 = all checks passed. Prints one line per check.
set -uo pipefail

bin=${1:?directory containing aurad and aura-cli}
dd=$(mktemp -d)
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

# A classical (legacy base58) mainnet address, as shown by the v1.0 GUI bug.
CLASSICAL=AGXQH3dfpnrufTGQV853Czba6kwoxFnSg1
PASSPHRASE="smoke-test-$(date +%s)"
cli() { "$bin/aura-cli" -datadir="$dd" -rpcwait -rpcwaittimeout=60 "$@"; }

ver=$("$bin/aurad" -version)
check "aurad -version names AURA Core" '[[ $ver == *"AURA Core"* ]]'
check "aurad -version has no Bitcoin links" '[[ $ver != *bitcoincore.org* && $ver != *github.com/bitcoin/bitcoin* ]]'
help=$("$bin/aurad" -help; "$bin/aura-cli" -help)
check "help text says aurad/aura-cli, not bitcoind/bitcoin-cli" '! grep -qE "bitcoind|bitcoin-cli|connects to the Bitcoin network" <<<"$help"'
check "copyright names AURA Core developers first" '[[ $(sed -n 2p <<<"$ver") == *"The AURA Core developers"* ]]'
check "help text has no satoshi or bitcoin.conf" '! grep -qiE "satoshi|bitcoin\.conf|\.bitcoin/" <<<"$help"'

"$bin/aurad" -datadir="$dd" -connect=0 -listen=0 -dnsseed=0 -fixedseeds=0 -daemon >/dev/null
trap 'cli stop >/dev/null 2>&1; sleep 2; rm -rf "$dd"' EXIT

check "node starts on mainnet (fresh datadir)" '[[ $(cli getblockchaininfo | grep -c "\"chain\": \"main\"") == 1 ]]'
check "encrypted only is on by default (unencrypted peers refused)" 'grep -q "Encrypted only (-v2only=1)" "$dd/debug.log"'
check "fee rate unit is AURA/kvB" 'cli -getinfo | grep -q "(AURA/kvB)"'
cli -named createwallet wallet_name=smoke passphrase="$PASSPHRASE" >/dev/null
descs=$(cli -rpcwallet=smoke listdescriptors | grep -o '"desc": "[a-z]*(' | sort -u)
check "new wallet has only quantum-safe pq() descriptors" '[[ $descs == "\"desc\": \"pq(" ]]'
addr=$(cli -rpcwallet=smoke getnewaddress)
check "Receive address is quantum-safe (aura1z...)" '[[ $addr == aura1z* ]]'
check "validateaddress: quantum_safe=true for it" 'cli validateaddress "$addr" | grep -q "\"quantum_safe\": true"'
for t in legacy p2sh-segwit bech32 bech32m; do
    check "getnewaddress $t is refused" '! cli -rpcwallet=smoke getnewaddress "" $t >/dev/null 2>&1'
done
check "validateaddress flags the classical A... address" 'cli validateaddress $CLASSICAL | grep -q "\"quantum_safe\": false"'
cli -rpcwallet=smoke walletpassphrase "$PASSPHRASE" 60
out=$(cli -rpcwallet=smoke sendtoaddress $CLASSICAL 1 2>&1)
check "Send to the classical address is refused" '[[ $out == *"only accepts quantum-safe addresses"* ]]'
check "createmultisig (classical keys) is refused" '! cli createmultisig 1 "[\"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5\"]" >/dev/null 2>&1'
rpchelp=$(for c in $(cli help | grep -vE "^(==|$)" | cut -d" " -f1); do cli help "$c"; done)
check "RPC help has no Bitcoin, BTC, satoshi or bc1 examples" '! grep -qE "Bitcoin|BTC|[Ss]atoshi|bitcoin-cli|bitcoind|\bbc1q|\b1D1Z" <<<"$rpchelp"'
ex=$(grep -oE "aura1z[a-z0-9]{50,}" <<<"$rpchelp" | sort -u | head -1)
check "RPC help example address is a valid quantum-safe address" '[[ -n $ex ]] && cli validateaddress "$ex" | grep -q "\"quantum_safe\": true"'

echo
if [ "$fails" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; fi
exit "$fails"
