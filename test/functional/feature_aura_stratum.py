#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""contrib/mining/aura-stratum.py: xmrig-style stratum jobs and blocks.

A fake xmrig client logs in to the bridge, checks the job (RandomX key, nonce
at byte 39 of the blob, target), and submits nonces until one makes a block.
The block must pay the bridge's address and the dev fund, and include a
witness transaction from the mempool. Runs on regtest with RandomX
(-test=randomx), quantum-safe outputs only and the dev fund.
"""
import json
import os
import socket
import struct
import subprocess
import sys

from test_framework.aura_pq import PQKey, sha256
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_2, OP_TRUE
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DEVFUND_KEYS = [PQKey(bytes([i]) * 32).pubkey.hex() for i in (1, 2, 3)]
CHAIN_ARGS = ["-test=randomx", "-test=pqonly", "-test=devfund"] + [f"-devfundpubkey={k}" for k in DEVFUND_KEYS]
OP_TRUE_SCRIPT = bytes(CScript([OP_TRUE]))
OP_TRUE_SPK = bytes(CScript([OP_2, sha256(OP_TRUE_SCRIPT)]))


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=60)
        self.file = self.sock.makefile("r")
        self.next_id = 0
        self.pushed = []

    def call(self, method, params):
        self.next_id += 1
        self.sock.sendall((json.dumps({"id": self.next_id, "jsonrpc": "2.0", "method": method, "params": params}) + "\n").encode())
        while True:
            msg = json.loads(self.file.readline())
            if msg.get("method") == "job":
                self.pushed.append(msg["params"])
                continue
            assert_equal(msg["id"], self.next_id)
            return msg

    def wait_push(self):
        if not self.pushed:
            msg = json.loads(self.file.readline())
            assert_equal(msg["method"], "job")
            self.pushed.append(msg["params"])
        return self.pushed.pop(0)


class AuraStratumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [CHAIN_ARGS]

    def run_test(self):
        node = self.nodes[0]
        addr = encode_segwit_address("bcrt", 2, sha256(OP_TRUE_SCRIPT))
        self.generatetoaddress(node, 101, addr)

        self.log.info("Put a witness v2 transaction in the mempool")
        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(cb["txid"], 16), 0))]
        tx.vout = [CTxOut(int(cb["vout"][0]["value"] * COIN) - 100000, OP_TRUE_SPK)]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [OP_TRUE_SCRIPT]
        txid = node.sendrawtransaction(tx.serialize().hex())

        self.log.info("Start the bridge")
        bridge_path = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "mining", "aura-stratum.py")
        proc = subprocess.Popen([sys.executable, bridge_path, "--rpcurl", node.url, "--address", addr, "--port", "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = proc.stdout.readline()
            assert line.startswith("listening "), (line, proc.stderr.read() if proc.poll() is not None else "")
            self.run_client(node, Client(int(line.split()[1])), addr, txid)
        finally:
            proc.terminate()
            proc.wait()

    def run_client(self, node, client, addr, txid):
        self.log.info("Login gives an xmrig job: rx/0, RandomX key, nonce at byte 39, 64-bit target")
        login = client.call("login", {"login": "x", "pass": "x", "agent": "XMRig/6.22.2", "algo": ["rx/0"]})
        assert_equal(login["error"], None)
        job = login["result"]["job"]
        tpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(job["algo"], "rx/0")
        assert_equal(job["seed_hash"], tpl["randomx"]["key"])
        assert_equal(job["height"], tpl["height"])
        blob = bytes.fromhex(job["blob"])
        assert_equal(len(blob), 80)
        header = blob[:39] + blob[43:80] + blob[39:43]
        assert_equal(header[4:36][::-1].hex(), tpl["previousblockhash"])
        assert_equal(header[72:76][::-1].hex(), tpl["bits"])
        assert_equal(blob[39:43], b"\0\0\0\0")
        target = int(tpl["target"], 16)
        assert_equal(struct.unpack("<Q", bytes.fromhex(job["target"]))[0], target >> 192)
        assert_equal(client.call("keepalived", {"id": login["result"]["id"]})["result"]["status"], "KEEPALIVED")

        self.log.info("Submitted nonces: weak ones are refused, a good one makes a block")
        height = node.getblockcount()
        for nonce in range(200):
            r = client.call("submit", {"id": login["result"]["id"], "job_id": job["job_id"], "nonce": struct.pack("<I", nonce).hex(), "result": "00" * 32})
            if r["error"] is None:
                break
            assert_equal(r["error"]["message"], "Low difficulty share")
        assert_equal(node.getblockcount(), height + 1)
        block = node.getblock(node.getbestblockhash(), 2)
        assert_equal(block["nonce"], nonce)
        assert txid in [t["txid"] for t in block["tx"]]
        outs = block["tx"][0]["vout"]
        assert_equal(outs[0]["scriptPubKey"]["address"], addr)
        assert_equal(outs[1]["scriptPubKey"]["hex"], tpl["devfund"]["script"])
        assert_equal(int(outs[1]["value"] * COIN), tpl["devfund"]["amount"])

        self.log.info("The bridge pushes a job for the next block, and stale jobs are refused")
        while True:
            pushed = client.wait_push()
            if pushed["height"] == height + 2:
                break
        assert_equal(bytes.fromhex(pushed["blob"])[4:36][::-1].hex(), node.getbestblockhash())
        r = client.call("submit", {"id": login["result"]["id"], "job_id": "zzz", "nonce": "00000000", "result": "00" * 32})
        assert_equal(r["error"]["message"], "Unknown or stale job")


if __name__ == '__main__':
    AuraStratumTest(__file__).main()
