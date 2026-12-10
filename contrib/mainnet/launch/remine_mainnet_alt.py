# Re-mine test/functional/data/mainnet_alt.json after the mainnet genesis changes.
# Usage: python3 remine_mainnet_alt.py <genesis_hash> <genesis_time> <devfund_spk_hex> <out.json>
# RXGRIND=path/to/rxgrind (built from rxgrind.cpp in this folder)
import os, sys, json, hashlib, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../../test/functional'))
from test_framework.blocktools import create_coinbase
from test_framework.messages import COIN, CBlock, CTxOut, SEQUENCE_FINAL, uint256_from_compact
COINBASE = "52204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260"
GEN, GT, DEVFUND, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
NB = 0x1f00ffff
g = subprocess.Popen([os.environ.get('RXGRIND', 'rxgrind')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
prev, times, nonces = GEN, [GT + 150, GT + 300], []
for h in (1, 2):
    b = CBlock(); b.nVersion = 0x20000000; b.hashPrevBlock = int(prev, 16)
    b.nTime = times[h-1]; b.nBits = NB; b.nNonce = 0
    cb = create_coinbase(height=h, script_pubkey=bytes.fromhex(COINBASE), nValue=36)
    cb.vout.append(CTxOut(4 * COIN, bytes.fromhex(DEVFUND)))
    cb.nLockTime = 0; cb.vin[0].nSequence = SEQUENCE_FINAL
    b.vtx = [cb]; b.hashMerkleRoot = b.calc_merkle_root()
    hdr = b.serialize()[:80]
    blob = hdr[:39] + b'\0'*4 + hdr[39:76]
    key = hashlib.sha256(hashlib.sha256(b"AURA/RandomX/Epoch/%d" % (b.nTime // 604800)).digest()).digest()
    g.stdin.write(f"{key.hex()} {blob.hex()} {uint256_from_compact(NB):064x}\n"); g.stdin.flush()
    n = int(g.stdout.readline()); assert n >= 0
    b.nNonce = n; nonces.append(n); prev = b.hash_hex
    print(h, n, flush=True)
json.dump({"timestamps": times, "nonces": nonces}, open(OUT, 'w'))
print("done")
