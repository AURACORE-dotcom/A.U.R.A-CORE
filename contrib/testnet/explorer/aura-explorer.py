#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license.
"""AURA block explorer (mainnet or testnet), with an optional testnet faucet.

A small web server that shows the chain from a local aurad node. It needs only
Python 3 (no packages). It asks the node a fixed list of read-only questions,
so visitors can never control the node. The optional faucet sends a small
amount of testnet AURA from one wallet, at most once a day per visitor and per
address.

    python3 aura-explorer.py --datadir /home/aura/.aura --port 80 \
        [--faucet-wallet faucet --faucet-amount 10]

The node must run with txindex=1 so any transaction can be looked up.
"""

import argparse
import base64
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
LOGO = None
WALLET_PAGE = None
# The wallet page may only talk to this server; its one inline script is pinned by
# hash in the page's own <meta> CSP as well.
WALLET_CSP = None


def wallet_csp(page):
    """CSP for the wallet page: only its own inline scripts (pinned by SHA-256) may run,
    and it may only talk to this server."""
    import hashlib
    hashes = []
    for m in re.finditer(rb"<script>(.*?)</script>", page, re.S):
        hashes.append("'sha256-" + base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode() + "'")
    return ("default-src 'none'; script-src " + " ".join(hashes) + "; style-src 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# Quantum-safe testnet addresses only (witness v2, bech32m "taura1z...").
FAUCET_ADDRESS = re.compile(r"^taura1z[02-9ac-hj-np-z]{20,120}$")
# Network settings: RPC port, cookie subfolder, address prefix.
NETWORKS = {
    "testnet": {"rpcport": 17332, "subdir": "testnet", "hrp": "taura1"},
    "mainnet": {"rpcport": 7332, "subdir": "", "hrp": "aura1"},
    "regtest": {"rpcport": 18443, "subdir": "regtest", "hrp": "bcrt1"},  # for tests only
}
# Web wallet API: quantum-safe addresses only, bounded sizes.
WALLET_ADDRESS = re.compile(r"^(aura|taura|bcrt)1z[02-9ac-hj-np-z]{58}$")
WALLET_MAX_ADDRESSES = 60
WALLET_MAX_TX_HEX = 2 * 400_000
COINBASE_MATURITY = {"mainnet": 400, "testnet": 400, "regtest": 100}


class RPCError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class Node:
    """JSON-RPC client that reads the node's cookie file on every call (it changes on restart)."""

    def __init__(self, url, cookie_path, rpcauth=None):
        self.url = url.rstrip("/")
        self.cookie_path = cookie_path
        self.rpcauth = rpcauth

    def _auth(self):
        if self.rpcauth:
            creds = self.rpcauth
        else:
            with open(self.cookie_path) as f:
                creds = f.read().strip()
        return "Basic " + base64.b64encode(creds.encode()).decode()

    def call(self, method, *params, wallet=None, timeout=30):
        url = self.url + (f"/wallet/{wallet}" if wallet else "")
        body = json.dumps({"jsonrpc": "1.0", "id": "explorer", "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": self._auth()})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                reply = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                reply = json.load(e)
            except Exception:
                raise RPCError(f"node HTTP {e.code}")
        except (urllib.error.URLError, OSError) as e:
            raise RPCError(f"node not reachable: {e}")
        if reply.get("error"):
            raise RPCError(reply["error"].get("message", "error"), reply["error"].get("code"))
        return reply["result"]


class Explorer:
    def __init__(self, node, args):
        self.node = node
        self.args = args
        self.cache = {}
        self.lock = threading.Lock()
        self.faucet_lock = threading.Lock()
        self.faucet_log = {}  # key (ip or address) -> last payout time
        self.faucet_file = args.faucet_state
        self.scan_lock = threading.Lock()
        self.broadcast_lock = threading.Lock()
        self.broadcast_log = {}  # ip -> recent broadcast times

        if self.faucet_file and os.path.exists(self.faucet_file):
            try:
                with open(self.faucet_file) as f:
                    self.faucet_log = json.load(f)
            except Exception:
                self.faucet_log = {}

    def cached(self, key, seconds, fn):
        now = time.time()
        with self.lock:
            hit = self.cache.get(key)
            if hit and now - hit[0] < seconds:
                return hit[1]
        value = fn()
        with self.lock:
            self.cache[key] = (now, value)
            if len(self.cache) > 2000:
                self.cache.clear()
        return value

    # ---- read-only views -------------------------------------------------

    def summary(self):
        def build():
            n = self.node
            chain = n.call("getblockchaininfo")
            mining = n.call("getmininginfo")
            net = n.call("getnetworkinfo")
            mempool = n.call("getmempoolinfo")
            height = chain["blocks"]
            blocks = []
            h = height
            while h >= 0 and len(blocks) < 15:
                b = n.call("getblock", n.call("getblockhash", h), 1)
                blocks.append(block_row(b))
                h -= 1
            # Average time between the last blocks (up to 30).
            avg = None
            if height >= 3:
                lo = max(1, height - 30)  # not genesis: its time is days before block 1
                t_hi = n.call("getblockheader", n.call("getblockhash", height))["time"]
                t_lo = n.call("getblockheader", n.call("getblockhash", lo))["time"]
                avg = (t_hi - t_lo) / (height - lo)
            # Hashes needed per block on average at the current difficulty, and the
            # network hashrate over the last 30 blocks (genesis excluded).
            target = int(chain["target"], 16) if chain.get("target") else None
            per_block = (2 ** 256) / (target + 1) if target else None
            hashrate = None
            if height >= 3:
                try:
                    hashrate = n.call("getnetworkhashps", min(30, height - 1))
                except RPCError:
                    hashrate = mining.get("networkhashps")
            return {
                "chain": chain["chain"],
                "hashes_per_block": per_block,
                "height": height,
                "best": chain["bestblockhash"],
                "difficulty": chain["difficulty"],
                "time": chain.get("time"),
                "size_on_disk": chain.get("size_on_disk"),
                "hashrate": hashrate,
                "connections": net.get("connections"),
                "version": net.get("subversion"),
                "mempool_txs": mempool.get("size"),
                "mempool_bytes": mempool.get("bytes"),
                "avg_block_seconds": avg,
                "issued": issued_at(height),
                "blocks": blocks,
                "faucet": self.faucet_info(),
            }
        return self.cached("summary", 10, build)

    def block(self, ident):
        def build():
            n = self.node
            ident_s = str(ident)
            if ident_s.isdigit():
                bhash = n.call("getblockhash", int(ident_s))
            elif HEX64.match(ident_s):
                bhash = ident_s.lower()
            else:
                raise RPCError("not a block height or hash")
            b = n.call("getblock", bhash, 2)
            txs = [tx_row(t) for t in b["tx"][:500]]
            return {
                "hash": b["hash"], "height": b["height"], "time": b["time"],
                "confirmations": b["confirmations"], "size": b["size"], "weight": b["weight"],
                "bits": b["bits"], "difficulty": b["difficulty"], "nonce": b["nonce"],
                "merkleroot": b["merkleroot"], "prev": b.get("previousblockhash"),
                "next": b.get("nextblockhash"), "ntx": b["nTx"], "txs": txs,
                "txs_shown": len(txs),
            }
        return self.cached(f"block:{ident}", 15, build)

    def tx(self, txid):
        if not HEX64.match(txid):
            raise RPCError("not a transaction id")

        def build():
            t = self.node.call("getrawtransaction", txid.lower(), 2)
            row = tx_row(t)
            row.update({
                "blockhash": t.get("blockhash"), "confirmations": t.get("confirmations", 0),
                "time": t.get("blocktime"), "vsize": t.get("vsize"), "weight": t.get("weight"),
                "fee": t.get("fee"),
                "inputs": [inp_row(i) for i in t["vin"][:200]],
                "outputs": [out_row(o) for o in t["vout"][:200]],
            })
            if row["blockhash"]:
                try:
                    row["height"] = self.node.call("getblockheader", row["blockhash"])["height"]
                except RPCError:
                    pass
            return row
        return self.cached(f"tx:{txid}", 15, build)

    def search(self, q):
        q = q.strip()
        if q.isdigit():
            return {"type": "block", "id": q}
        if HEX64.match(q):
            try:
                self.node.call("getblockheader", q.lower())
                return {"type": "block", "id": q.lower()}
            except RPCError:
                pass
            try:
                self.node.call("getrawtransaction", q.lower(), 0)
                return {"type": "tx", "id": q.lower()}
            except RPCError:
                pass
        if q.lower().startswith(NETWORKS[self.args.network]["hrp"]):
            return {"type": "address", "id": q, "note": "Address history needs an address index, which this explorer does not keep yet. Look up a transaction or block instead."}
        return {"type": "none"}

    # ---- web wallet API (read the chain, relay signed transactions) -------
    # The wallet runs in the visitor's browser and keeps its keys there. This API
    # only looks up coins for public addresses and relays transactions the browser
    # already signed, so the server never sees a key or a recovery phrase.

    def wallet_check_addresses(self, raw):
        hrp = NETWORKS[self.args.network]["hrp"] + "z"
        addrs = [a.strip().lower() for a in raw.split(",") if a.strip()]
        if not addrs or len(addrs) > WALLET_MAX_ADDRESSES:
            raise RPCError(f"Ask for 1 to {WALLET_MAX_ADDRESSES} addresses at a time.", 1)
        for a in addrs:
            if not WALLET_ADDRESS.match(a) or not a.startswith(hrp):
                raise RPCError("Only quantum-safe addresses of this network can be looked up.", 1)
        return sorted(set(addrs))

    def wallet_utxos(self, raw):
        addrs = self.wallet_check_addresses(raw)

        def build():
            # scantxoutset runs one scan at a time on the node; queue callers here.
            with self.scan_lock:
                res = self.node.call("scantxoutset", "start", [f"addr({a})" for a in addrs], timeout=120)
            tip = res["height"]
            maturity = COINBASE_MATURITY[self.args.network]
            coins = []
            for u in res.get("unspents", []):
                conf = tip - u["height"] + 1
                coins.append({
                    "txid": u["txid"], "vout": u["vout"], "sats": round(u["amount"] * 100_000_000),
                    "scriptPubKey": u["scriptPubKey"], "height": u["height"], "confirmations": conf,
                    "coinbase": bool(u.get("coinbase")),
                    "spendable": (not u.get("coinbase")) or conf >= maturity,
                })
            return {"height": tip, "coins": coins}
        return self.cached("wutxo:" + ",".join(addrs), 10, build)

    def wallet_fee(self):
        def build():
            floor = 10.0  # sat/vB, the same as the node kits' fallback fee (0.0001 AURA/kvB)
            rate = None
            try:
                est = self.node.call("estimatesmartfee", 6)
                if est.get("feerate"):
                    rate = est["feerate"] * 100_000_000 / 1000
            except RPCError:
                pass
            mempool_min = self.node.call("getmempoolinfo").get("mempoolminfee", 0) * 100_000_000 / 1000
            return {"sat_per_vb": round(max(rate or floor, mempool_min, 1.0), 3), "estimated": rate is not None}
        return self.cached("wfee", 30, build)

    def wallet_tx(self, txid):
        if not HEX64.match(txid):
            raise RPCError("not a transaction id", 1)
        try:
            t = self.node.call("getrawtransaction", txid.lower(), 1)
            return {"txid": txid.lower(), "confirmations": t.get("confirmations", 0), "in_mempool": not t.get("blockhash")}
        except RPCError:
            return {"txid": txid.lower(), "confirmations": 0, "in_mempool": False, "unknown": True}

    def wallet_broadcast(self, tx_hex, ip):
        if not isinstance(tx_hex, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){60,}", tx_hex) or len(tx_hex) > WALLET_MAX_TX_HEX:
            raise RPCError("That is not a signed transaction.", 1)
        with self.broadcast_lock:
            now = time.time()
            recent = [t for t in self.broadcast_log.get(ip, []) if now - t < 60]
            if len(recent) >= 10:
                raise RPCError("Too many transactions from you in the last minute. Wait a moment.", 1)
            recent.append(now)
            self.broadcast_log[ip] = recent
            if len(self.broadcast_log) > 10000:
                self.broadcast_log = {k: v for k, v in self.broadcast_log.items() if now - v[-1] < 60}
        # Default maxfeerate (0.1 AURA/kvB) stops a buggy client from burning coins as fees.
        txid = self.node.call("sendrawtransaction", tx_hex)
        with self.lock:
            for k in [k for k in self.cache if k.startswith("wutxo:")]:
                self.cache.pop(k, None)
        return {"txid": txid}

    # ---- faucet ----------------------------------------------------------

    def faucet_info(self):
        if not self.args.faucet_wallet:
            return {"enabled": False}
        try:
            bal = self.node.call("getbalances", wallet=self.args.faucet_wallet)["mine"]
            return {"enabled": True, "amount": self.args.faucet_amount,
                    "balance": bal["trusted"], "immature": bal["immature"],
                    "hours": self.args.faucet_hours}
        except RPCError:
            return {"enabled": False}

    def faucet(self, address, ip):
        if not self.args.faucet_wallet or self.args.network != "testnet":
            raise RPCError("The faucet is switched off on this explorer.")
        address = address.strip()
        if not FAUCET_ADDRESS.match(address):
            raise RPCError("That is not a quantum-safe testnet address. It should start with taura1z.")
        if not self.node.call("validateaddress", address).get("isvalid"):
            raise RPCError("That address is not valid.")
        wait = self.args.faucet_hours * 3600
        with self.faucet_lock:
            now = time.time()
            for key in (f"ip:{ip}", f"addr:{address}"):
                last = self.faucet_log.get(key, 0)
                if now - last < wait:
                    hours = (wait - (now - last)) / 3600
                    raise RPCError(f"The faucet already paid you recently. Try again in about {hours:.0f} hours.")
            bal = self.node.call("getbalances", wallet=self.args.faucet_wallet)["mine"]["trusted"]
            if bal < self.args.faucet_amount + 1:
                raise RPCError("The faucet is empty right now. Newly mined coins become spendable after 400 blocks (about 17 hours).")
            txid = self.node.call("sendtoaddress", address, self.args.faucet_amount, "", "", False, True,
                                  wallet=self.args.faucet_wallet)
            self.faucet_log[f"ip:{ip}"] = now
            self.faucet_log[f"addr:{address}"] = now
            # Forget entries older than the waiting time.
            self.faucet_log = {k: v for k, v in self.faucet_log.items() if now - v < wait}
            if self.faucet_file:
                tmp = self.faucet_file + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self.faucet_log, f)
                os.replace(tmp, self.faucet_file)
        with self.lock:
            self.cache.pop("summary", None)
        return {"txid": txid, "amount": self.args.faucet_amount}


def issued_at(height):
    """Total AURA created by block `height` (genesis output included), in AURA."""
    total = 0
    subsidy = 40 * 100_000_000
    era = 875_000
    h = 0
    remaining = height + 1
    while remaining > 0 and subsidy > 0:
        n = min(remaining, era - (h % era))
        total += n * subsidy
        remaining -= n
        h += n
        subsidy //= 2
    return total / 100_000_000


def block_row(b):
    return {"height": b["height"], "hash": b["hash"], "time": b["time"], "ntx": b["nTx"],
            "size": b["size"], "difficulty": b["difficulty"]}


def tx_row(t):
    total = sum(o.get("value", 0) for o in t.get("vout", []))
    coinbase = bool(t.get("vin")) and "coinbase" in t["vin"][0]
    return {"txid": t["txid"], "coinbase": coinbase, "total": round(total, 8),
            "nin": len(t.get("vin", [])), "nout": len(t.get("vout", [])), "vsize": t.get("vsize")}


def inp_row(i):
    if "coinbase" in i:
        return {"coinbase": True}
    prev = i.get("prevout") or {}
    spk = prev.get("scriptPubKey", {})
    return {"txid": i.get("txid"), "vout": i.get("vout"), "value": prev.get("value"),
            "address": spk.get("address")}


def out_row(o):
    spk = o.get("scriptPubKey", {})
    kind = spk.get("type")
    return {"n": o["n"], "value": o["value"], "address": spk.get("address"),
            "type": kind, "quantum_safe": kind in ("witness_v2_pq", "witness_unknown") or (spk.get("address", "").startswith(("taura1z", "aura1z")))}


def make_handler(app, page):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AURAExplorer/1.0"
        sys_version = ""

        def log_message(self, fmt, *a):
            if app.args.verbose:
                super().log_message(fmt, *a)

        def client_ip(self):
            if app.args.behind_proxy:
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd:
                    return fwd.split(",")[0].strip()
            return self.client_address[0]

        def send(self, code, body, ctype="application/json", cors=False, csp=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if cors:
                # Public, cookie-less data: any wallet copy (including a saved file) may call it.
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if csp:
                self.send_header("Content-Security-Policy", csp)
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cross-Origin-Opener-Policy", "same-origin")
                self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
                if app.args.hsts:
                    self.send_header("Strict-Transport-Security", "max-age=31536000")
            elif ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            try:
                if path in ("/", "/index.html"):
                    return self.send(200, page, "text/html; charset=utf-8")
                if path in ("/logo.svg", "/favicon.ico", "/favicon.svg") and LOGO:
                    return self.send(200, LOGO, "image/svg+xml")
                if path == "/api/summary":
                    return self.send(200, app.summary())
                if path.startswith("/api/wallet/") or path in ("/wallet", "/wallet/"):
                    return self.wallet_get(path, query)
                m = re.match(r"^/api/block/([0-9a-fA-F]{64}|\d{1,9})$", path)
                if m:
                    return self.send(200, app.block(m.group(1)))
                m = re.match(r"^/api/tx/([0-9a-fA-F]{64})$", path)
                if m:
                    return self.send(200, app.tx(m.group(1)))
                if path == "/api/search":
                    q = urllib.parse.unquote_plus(query.partition("q=")[2])[:200]
                    return self.send(200, app.search(q))
                return self.send(404, {"error": "not found"})
            except RPCError as e:
                return self.send(400 if e.code else 503, {"error": str(e)})
            except Exception as e:  # never show internals
                print(f"explorer error: {e!r}", file=sys.stderr)
                return self.send(500, {"error": "explorer error"})

        def wallet_get(self, path, query):
            if not app.args.wallet_api:
                return self.send(404, {"error": "not found"})
            if path in ("/wallet", "/wallet/"):
                if not WALLET_PAGE:
                    return self.send(404, {"error": "not found"})
                return self.send(200, WALLET_PAGE, "text/html; charset=utf-8", csp=WALLET_CSP)
            params = urllib.parse.parse_qs(query)
            try:
                if path == "/api/wallet/utxos":
                    return self.send(200, app.wallet_utxos(params.get("a", [""])[0][:6000]), cors=True)
                if path == "/api/wallet/fee":
                    return self.send(200, app.wallet_fee(), cors=True)
                if path == "/api/wallet/info":
                    return self.send(200, {"network": app.args.network, "height": app.node.call("getblockcount")}, cors=True)
                m = re.match(r"^/api/wallet/tx/([0-9a-fA-F]{64})$", path)
                if m:
                    return self.send(200, app.wallet_tx(m.group(1)), cors=True)
            except RPCError as e:
                return self.send(400 if e.code else 503, {"error": str(e)}, cors=True)
            return self.send(404, {"error": "not found"}, cors=True)

        def do_OPTIONS(self):
            if app.args.wallet_api and self.path.startswith("/api/wallet/"):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Max-Age", "600")
                self.end_headers()
            else:
                self.send(404, {"error": "not found"})

        def do_POST(self):
            if self.path == "/api/wallet/broadcast" and app.args.wallet_api:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > WALLET_MAX_TX_HEX + 100:
                        return self.send(413, {"error": "too large"}, cors=True)
                    body = json.loads(self.rfile.read(length) or b"{}")
                    return self.send(200, app.wallet_broadcast(body.get("hex"), self.client_ip()), cors=True)
                except RPCError as e:
                    return self.send(400, {"error": str(e)}, cors=True)
                except (ValueError, TypeError, AttributeError):
                    return self.send(400, {"error": "bad request"}, cors=True)
                except Exception as e:
                    print(f"wallet broadcast error: {e!r}", file=sys.stderr)
                    return self.send(500, {"error": "server error"}, cors=True)
            if self.path != "/api/faucet":
                return self.send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 1000:
                    return self.send(413, {"error": "too large"})
                body = json.loads(self.rfile.read(length) or b"{}")
                return self.send(200, app.faucet(str(body.get("address", "")), self.client_ip()))
            except RPCError as e:
                return self.send(400, {"error": str(e)})
            except (ValueError, TypeError):
                return self.send(400, {"error": "bad request"})
            except Exception as e:
                print(f"faucet error: {e!r}", file=sys.stderr)
                return self.send(500, {"error": "faucet error"})

    return Handler



def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--datadir", default=os.path.expanduser("~/.aura"), help="node data directory (for the RPC cookie)")
    p.add_argument("--network", choices=sorted(NETWORKS), default="testnet", help="which AURA network the node runs (default: testnet)")
    p.add_argument("--rpcurl", help="node RPC address (default: 127.0.0.1 on port 7332 for mainnet, 17332 for testnet)")
    p.add_argument("--rpcauth", help="user:password instead of the cookie file")
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--faucet-wallet", help="wallet name to pay the faucet from (off when not given)")
    p.add_argument("--faucet-amount", type=float, default=10.0)
    p.add_argument("--faucet-hours", type=float, default=24.0, help="hours between payouts to one visitor or address")
    p.add_argument("--faucet-state", help="file that remembers recent payouts across restarts")
    p.add_argument("--wallet-api", action="store_true", help="serve the web wallet page (/wallet) and its API (/api/wallet/...)")
    p.add_argument("--hsts", action="store_true", help="send Strict-Transport-Security on the wallet page (only when served over HTTPS)")
    p.add_argument("--behind-proxy", action="store_true", help="trust X-Forwarded-For (only behind your own proxy)")
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args()
    net = NETWORKS[args.network]
    if args.network != "testnet" and args.faucet_wallet:
        p.error("the faucet is for testnet only")
    if not args.rpcurl:
        args.rpcurl = f"http://127.0.0.1:{net['rpcport']}"

    cookie = os.path.join(args.datadir, net["subdir"], ".cookie")
    node = Node(args.rpcurl, cookie, args.rpcauth)
    with open(os.path.join(HERE, "index.html"), "rb") as f:
        page = f.read()
    global LOGO, WALLET_PAGE, WALLET_CSP
    WALLET_PAGE = None
    if args.wallet_api:
        try:
            with open(os.path.join(HERE, "wallet.html"), "rb") as f:
                WALLET_PAGE = f.read()
            WALLET_CSP = wallet_csp(WALLET_PAGE)
        except OSError:
            print("wallet.html not found next to the explorer: /wallet is off, the API is on", file=sys.stderr)
    try:
        with open(os.path.join(HERE, "logo.svg"), "rb") as f:
            LOGO = f.read()
    except OSError:
        LOGO = None
    app = Explorer(node, args)
    server = ThreadingHTTPServer((args.bind, args.port), make_handler(app, page))
    server.daemon_threads = True
    print(f"AURA explorer on http://{args.bind}:{args.port} (faucet {'on' if args.faucet_wallet else 'off'}, "
          f"web wallet {'on' if args.wallet_api else 'off'})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
