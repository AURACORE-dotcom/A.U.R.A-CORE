#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Solo-mine AURA with xmrig (or any Monero-style RandomX miner) through your own node.

    aura-stratum.py --rpcurl http://USER:PASS@127.0.0.1:7332 --address aura1z... [--port 3333]
    xmrig -o 127.0.0.1:3333 -a rx/0 -u x -p x

The bridge asks aurad for block templates, builds each block's coinbase
(paying --address, plus the dev-fund output the template lists), and hands
miners a Monero-style stratum job:

  blob       the block's 80-byte RandomX input: the header with its nonce
             moved to byte 39, where xmrig writes the nonce
  seed_hash  the RandomX key for the block's time (getblocktemplate "randomx")
  target     the block target's top 64 bits, little-endian
  algo       "rx/0" (AURA uses the standard RandomX parameters)

Found blocks go to the node with submitblock. It pays every block to one
address and keeps no shares or balances: it is for mining on your own, not a
pool. Pools can use it as a reference for building AURA jobs and blocks.
Standard library only; Python 3.9+.
"""
import argparse
import base64
import hashlib
import json
import logging
import os
import socket
import socketserver
import struct
import threading
import time
import urllib.request
from urllib.parse import urlparse

RANDOMX_NONCE_OFFSET = 39
JOB_REFRESH_SECONDS = 30


def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def ser_compact_size(n):
    if n < 253:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + struct.pack("<H", n)
    if n < 0x100000000:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_push(data):
    assert len(data) < 76
    return bytes([len(data)]) + data


def bip34_height(height):
    """The block height as the coinbase scriptSig starts it (BIP34, like CScript() << height)."""
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    n = height.to_bytes((height.bit_length() + 8) // 8, "little")  # room for a sign bit
    while len(n) > 1 and n[-1] == 0 and not (n[-2] & 0x80):
        n = n[:-1]
    return ser_push(n)


def merkle_root(hashes):
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def randomx_input(header80):
    """The RandomX input for an 80-byte header: nonce (bytes 76-79) moved to byte 39."""
    return header80[:RANDOMX_NONCE_OFFSET] + header80[76:80] + header80[RANDOMX_NONCE_OFFSET:76]


def header_from_randomx_input(blob):
    return blob[:RANDOMX_NONCE_OFFSET] + blob[RANDOMX_NONCE_OFFSET + 4:80] + blob[RANDOMX_NONCE_OFFSET:RANDOMX_NONCE_OFFSET + 4]


def bits_to_target(bits):
    exp, mant = bits >> 24, bits & 0x007fffff
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


class NodeRPC:
    def __init__(self, url):
        u = urlparse(url)
        self.url = f"{u.scheme}://{u.hostname}:{u.port}{u.path or '/'}"
        self.auth = None
        if u.username is not None:
            self.auth = base64.b64encode(f"{u.username}:{u.password}".encode()).decode()
        self.lock = threading.Lock()
        self.counter = 0

    def call(self, method, *params):
        with self.lock:
            self.counter += 1
            body = json.dumps({"jsonrpc": "1.0", "id": self.counter, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        if self.auth:
            req.add_header("Authorization", "Basic " + self.auth)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                reply = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            reply = json.loads(e.read())
        if reply.get("error"):
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]


class Job:
    """One block template turned into a miner job (unique coinbase via its extranonce)."""

    def __init__(self, job_id, tpl, payout_script, extranonce):
        if "randomx" not in tpl:
            raise RuntimeError("This chain does not use RandomX proof of work (no 'randomx' in getblocktemplate)")
        self.job_id = job_id
        self.height = tpl["height"]
        self.prev = tpl["previousblockhash"]
        self.seed_hash = tpl["randomx"]["key"]
        self.bits = int(tpl["bits"], 16)
        self.target = bits_to_target(self.bits)

        outputs = [(tpl["coinbasevalue"], payout_script)]
        if "devfund" in tpl:
            outputs.append((tpl["devfund"]["amount"], bytes.fromhex(tpl["devfund"]["script"])))
        commitment = tpl.get("default_witness_commitment")
        if commitment:
            outputs.append((0, bytes.fromhex(commitment)))
        script_sig = bip34_height(self.height) + ser_push(extranonce)
        tx_in = b"\x00" * 32 + b"\xff\xff\xff\xff" + ser_compact_size(len(script_sig)) + script_sig + b"\xff\xff\xff\xff"
        tx_out = b"".join(struct.pack("<q", v) + ser_compact_size(len(s)) + s for v, s in outputs)
        version, locktime = struct.pack("<i", 2), struct.pack("<I", 0)
        body = b"\x01" + tx_in + ser_compact_size(len(outputs)) + tx_out
        coinbase_txid = dsha256(version + body + locktime)
        if commitment:  # segwit: marker, flag, and the 32-byte witness reserved value
            coinbase = version + b"\x00\x01" + body + b"\x01\x20" + b"\x00" * 32 + locktime
        else:
            coinbase = version + body + locktime

        txs = tpl["transactions"]
        root = merkle_root([coinbase_txid] + [bytes.fromhex(t["txid"])[::-1] for t in txs])
        self.header76 = (struct.pack("<i", tpl["version"]) + bytes.fromhex(self.prev)[::-1] + root
                         + struct.pack("<II", tpl["curtime"], self.bits))
        self.block_tail = ser_compact_size(1 + len(txs)) + coinbase + b"".join(bytes.fromhex(t["data"]) for t in txs)

    def stratum(self):
        top64 = min(self.target >> 192, 0xFFFFFFFFFFFFFFFF)
        return {
            "blob": randomx_input(self.header76 + b"\x00" * 4).hex(),
            "job_id": self.job_id,
            "target": struct.pack("<Q", max(top64, 1)).hex(),
            "algo": "rx/0",
            "height": self.height,
            "seed_hash": self.seed_hash,
        }

    def block_hex(self, nonce):
        return (self.header76 + struct.pack("<I", nonce) + self.block_tail).hex()


class Bridge:
    def __init__(self, rpc, payout_script):
        self.rpc = rpc
        self.payout_script = payout_script
        self.lock = threading.Lock()
        self.jobs = {}
        self.current = None
        self.counter = 0
        self.sessions = set()
        self.salt = os.urandom(4)
        self.blocks_found = 0

    def new_job(self):
        tpl = self.rpc.call("getblocktemplate", {"rules": ["segwit"]})
        with self.lock:
            self.counter += 1
            job = Job(f"{self.counter:x}", tpl, self.payout_script, self.salt + struct.pack("<I", self.counter))
            self.jobs[job.job_id] = job
            for old in [k for k in self.jobs if int(k, 16) < self.counter - 16]:
                del self.jobs[old]
            self.current = job
            sessions = list(self.sessions)
        logging.info("New job %s at height %d", job.job_id, job.height)
        for s in sessions:
            s.send_job(job)
        return job

    def watch(self, stop):
        last_tip, last_time = None, 0.0
        while not stop.is_set():
            try:
                tip = self.rpc.call("getbestblockhash")
                if tip != last_tip or time.time() - last_time > JOB_REFRESH_SECONDS:
                    self.new_job()
                    last_tip, last_time = tip, time.time()
            except Exception as e:  # keep serving; the node may be restarting
                logging.warning("Could not get a block template: %s", e)
            stop.wait(1)

    def submit(self, job_id, nonce_hex):
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            return "Unknown or stale job"
        nonce_bytes = bytes.fromhex(nonce_hex)
        if len(nonce_bytes) != 4:
            return "Bad nonce"
        nonce = struct.unpack("<I", nonce_bytes)[0]
        result = self.rpc.call("submitblock", job.block_hex(nonce))
        if result is None:
            self.blocks_found += 1
            logging.info("Block found at height %d (job %s, nonce %08x)", job.height, job_id, nonce)
            threading.Thread(target=self.new_job, daemon=True).start()
            return None
        if result in ("duplicate", "inconclusive"):
            return None
        return "Low difficulty share" if result == "high-hash" else f"Block rejected: {result}"


class StratumHandler(socketserver.StreamRequestHandler):
    def setup(self):
        super().setup()
        self.send_lock = threading.Lock()
        self.session_id = os.urandom(8).hex()

    def send(self, obj):
        with self.send_lock:
            self.wfile.write((json.dumps(obj) + "\n").encode())
            self.wfile.flush()

    def send_job(self, job):
        try:
            self.send({"jsonrpc": "2.0", "method": "job", "params": job.stratum()})
        except OSError:
            pass

    def handle(self):
        bridge = self.server.bridge
        try:
            for line in self.rfile:
                try:
                    msg = json.loads(line)
                except ValueError:
                    break
                method, params, msg_id = msg.get("method"), msg.get("params") or {}, msg.get("id")
                reply = {"id": msg_id, "jsonrpc": "2.0", "error": None}
                if method == "login":
                    job = bridge.current or bridge.new_job()
                    with bridge.lock:
                        bridge.sessions.add(self)
                    reply["result"] = {"id": self.session_id, "job": job.stratum(), "extensions": ["algo", "keepalive"], "status": "OK"}
                elif method == "getjob":
                    reply["result"] = (bridge.current or bridge.new_job()).stratum()
                elif method == "submit":
                    try:
                        err = bridge.submit(str(params.get("job_id")), str(params.get("nonce")))
                    except Exception as e:
                        err = str(e)
                    if err:
                        reply["error"] = {"code": -1, "message": err}
                    else:
                        reply["result"] = {"status": "OK"}
                elif method == "keepalived":
                    reply["result"] = {"status": "KEEPALIVED"}
                else:
                    reply["error"] = {"code": -1, "message": "Unknown method"}
                self.send(reply)
        finally:
            with bridge.lock:
                bridge.sessions.discard(self)


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rpcurl", required=True, help="aurad RPC URL with credentials, http://USER:PASS@HOST:PORT")
    parser.add_argument("--address", required=True, help="address paid by every block found (quantum-safe on AURA chains)")
    parser.add_argument("--bind", default="127.0.0.1", help="address to listen on (default: %(default)s)")
    parser.add_argument("--port", type=int, default=3333, help="stratum port (default: %(default)s)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    rpc = NodeRPC(args.rpcurl)
    info = rpc.call("validateaddress", args.address)
    if not info.get("isvalid"):
        raise SystemExit(f"Invalid address for this node's chain: {args.address}")
    if rpc.call("getblockchaininfo")["chain"] != "regtest" and info.get("witness_version") != 2:
        raise SystemExit("AURA only accepts quantum-safe (witness v2) addresses for block rewards")
    bridge = Bridge(rpc, bytes.fromhex(info["scriptPubKey"]))
    bridge.new_job()

    stop = threading.Event()
    threading.Thread(target=bridge.watch, args=(stop,), daemon=True).start()
    with Server((args.bind, args.port), StratumHandler) as server:
        server.bridge = bridge
        logging.info("Stratum listening on %s:%d, paying %s", args.bind, server.server_address[1], args.address)
        print(f"listening {server.server_address[1]}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()


if __name__ == "__main__":
    main()
