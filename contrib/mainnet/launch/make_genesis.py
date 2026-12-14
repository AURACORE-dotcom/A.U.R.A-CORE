#!/usr/bin/env python3
# Copyright (c) 2026 The AURA developers
# Distributed under the MIT software license.
"""Mine the AURA mainnet genesis block for launch day and update the source.

    python3 contrib/mainnet/launch/make_genesis.py --check
        rebuild today's genesis from its parameters (proves this tool matches the C++)
    python3 contrib/mainnet/launch/make_genesis.py --time 1797255600 \
        --headline "AURA 14/Dec/2026 <headline of the day>" --grinder /path/to/rxgrind [--apply]

The grinder is a RandomX nonce search program reading lines
"<key64hex> <blob160hex> <target64hex>" and printing a nonce. With --apply the
new values are written into src/kernel/chainparams.cpp and the tests that pin
the mainnet genesis (validation_tests.cpp, mining_mainnet.py). Afterwards:
re-mine test/functional/data/mainnet_alt.json and regenerate
test/functional/data/util/getchainparams-mainnet.json.
"""
import argparse, hashlib, re, struct, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NBITS = 0x1f00ffff
REWARD = 40 * 100_000_000
CUR = dict(time=1797255600, nonce=7277,
           headline="The Hindu 14/Dec/2026 Microsoft Azure disruption: services restored after storage outage",
           hash="ab811cb783e4826ad404a188026ddfe59ca5ab70f86b49727e1ae7183d9aeb95",
           merkle="99886b9d4ebebc80c9d97ac8664abe1b44111d6cd5092191ef2a78e71936b29a")

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def cs(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)
def push(d):
    if len(d) < 0x4c: return bytes([len(d)]) + d
    if len(d) <= 0xff: return b"\x4c" + bytes([len(d)]) + d
    raise ValueError("headline too long")

def coinbase(headline):
    sig = bytes.fromhex("04ffff001d") + bytes.fromhex("0104") + push(headline.encode())
    spk = bytes.fromhex("6a0441555241")  # OP_RETURN "AURA"
    return (struct.pack("<i", 1) + b"\x01" + b"\x00" * 32 + b"\xff" * 4 + cs(len(sig)) + sig + b"\xff" * 4 +
            b"\x01" + struct.pack("<q", REWARD) + cs(len(spk)) + spk + b"\x00" * 4)

def header(merkle, t, nonce):
    return struct.pack("<i", 1) + b"\x00" * 32 + merkle + struct.pack("<III", t, NBITS, nonce)

def target(nbits):
    return (nbits & 0xffffff) << (8 * ((nbits >> 24) - 3))

def rx_key(t):
    return dsha(b"AURA/RandomX/Epoch/%d" % (t // 604800))

def build(headline, t, nonce):
    merkle = dsha(coinbase(headline))
    h = header(merkle, t, nonce)
    return merkle[::-1].hex(), dsha(h)[::-1].hex()

def grind(grinder, headline, t):
    merkle = dsha(coinbase(headline))
    h = header(merkle, t, 0)
    blob = h[:39] + b"\0" * 4 + h[39:76]  # RandomX input: nonce moved to byte 39
    p = subprocess.run([grinder], input=f"{rx_key(t).hex()} {blob.hex()} {target(NBITS):064x}\n",
                       capture_output=True, text=True, check=True)
    return int(p.stdout.split()[0])

def sub(path, old, new):
    f = ROOT / path
    s = f.read_text()
    assert s.count(old) == 1, (path, old)
    f.write_text(s.replace(old, new))

def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--check", action="store_true")
    a.add_argument("--time", type=int)
    a.add_argument("--headline")
    a.add_argument("--grinder")
    a.add_argument("--nonce", type=int, help="skip grinding, use this nonce")
    a.add_argument("--apply", action="store_true")
    o = a.parse_args()
    if o.check:
        m, h = build(CUR["headline"], CUR["time"], CUR["nonce"])
        assert (m, h) == (CUR["merkle"], CUR["hash"]), (m, h)
        print("OK: rebuilt the current mainnet genesis", h)
        return
    if not (o.time and o.headline):
        a.error("--time and --headline are needed")
    # Coinbase scriptSig is at most 100 bytes: 7 bytes of prefix + 2-byte push + text.
    if len(o.headline.encode()) > 91 or '"' in o.headline or "\\" in o.headline:
        a.error("headline: at most 91 bytes, no quotes or backslashes")
    nonce = o.nonce if o.nonce is not None else grind(o.grinder, o.headline, o.time)
    m, h = build(o.headline, o.time, nonce)
    print(f"time {o.time} nonce {nonce}\nhash {h}\nmerkle {m}\nheadline {o.headline}")
    if not o.apply:
        return
    cp = "src/kernel/chainparams.cpp"
    sub(cp, f'"{CUR["headline"]}"', f'"{o.headline}"')
    sub(cp, f'CreateAuraGenesisBlock({CUR["time"]}, {CUR["nonce"]}, 0x1f00ffff, 1, 40 * COIN);',
        f'CreateAuraGenesisBlock({o.time}, {nonce}, 0x1f00ffff, 1, 40 * COIN);')
    sub(cp, f'uint256{{"{CUR["hash"]}"}}', f'uint256{{"{h}"}}')
    sub(cp, f'uint256{{"{CUR["merkle"]}"}}', f'uint256{{"{m}"}}')
    sub("src/test/validation_tests.cpp", f'"{CUR["hash"]}"', f'"{h}"')
    sub("test/functional/mining_mainnet.py", f'"{CUR["hash"]}"', f'"{h}"')
    me = Path(__file__)
    s = me.read_text()
    for k, v in (("time", o.time), ("nonce", nonce)):
        s = re.sub(rf"(CUR = dict\(.*?){k}=\d+", lambda mm: f"{mm.group(1)}{k}={v}", s, count=1, flags=re.S)
    s = s.replace(CUR["headline"], o.headline).replace(CUR["hash"], h).replace(CUR["merkle"], m)
    me.write_text(s)
    print("Applied. Now re-mine mainnet_alt.json and regenerate getchainparams-mainnet.json.")

if __name__ == "__main__":
    main()
