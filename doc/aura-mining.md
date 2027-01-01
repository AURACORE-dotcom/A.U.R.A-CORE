# Mining AURA

AURA uses RandomX proof of work, so mining is done on ordinary CPUs. You can
mine in three ways:

| Way | Good for |
| --- | --- |
| The node's built-in miner | the simplest start: one computer, nothing else to install |
| xmrig through `contrib/mining/aura-stratum.py` | faster hashing (xmrig is heavily tuned); one xmrig rig per bridge for now |
| A pool | steadier payouts once there are pools; they build jobs as described below |

Every block reward must go to a **quantum-safe address** (witness v2,
`aura1z…` on mainnet, `taura1z…` on testnet). Make one in your wallet with
`aura-cli getnewaddress`. AURA chains only make quantum-safe addresses by default.

Memory: fast RandomX mining needs about 2.3 GiB of RAM for the dataset
(shared by all mining threads). Without it, mining falls back to light mode,
which is about 30 times slower.

## 1. Built-in miner

On Windows, `contrib/mainnet/windows/` starts it with a double-click and pays into the
AURA Wallet app. Or start the node yourself,
with your address:

```
aurad -mineaddress=aura1z... [-minethreads=4]
```

or switch it on and off while the node runs:

```
aura-cli setmining true aura1z... 4     # address, threads (0 = all cores)
aura-cli setmining false
aura-cli getmininginfo                  # "localminer": hashrate, blocks found
```

The miner waits until the node is in sync, then mines the node's own block
templates: the reward to your address, the dev-fund output (10% of the
subsidy in the first era) and the transactions from the mempool. It starts a
new block whenever the chain tip changes, and at least every 30 seconds to
pick up new transactions. Blocks it finds are added to the chain and announced
to peers right away.

## 2. xmrig through your node (solo)

`contrib/mining/aura-stratum.py` speaks the stratum protocol that xmrig uses,
and builds blocks from your node's templates. It needs only Python 3.

```
aurad -rpcuser=USER -rpcpassword=PASS
python3 contrib/mining/aura-stratum.py --rpcurl http://USER:PASS@127.0.0.1:7332 \
    --address aura1z... --port 3333
xmrig -o 127.0.0.1:3333 -a rx/0 -u x -p x
```

To mine from another computer on your network, start the bridge with
`--bind 0.0.0.0` and point that computer's xmrig at it. The bridge
has no passwords, so don't expose it to the internet.

**One rig per bridge for now.** The bridge gives every connected miner the
same job, so two rigs on one bridge repeat each other's work. Run one bridge
(on its own `--port`) per rig until this is fixed. The bridge is tested
against a node with a simulated stratum client; please report how it works
with your xmrig version.

Every block found pays your address; the bridge keeps no shares or balances.
It checks each found nonce by submitting the block to the node, so it does not
need RandomX itself.

## 3. For pool software

A pool builds Monero-style stratum jobs from `getblocktemplate {"rules":["segwit"]}`:

- **Coinbase:** height first in the scriptSig (BIP34), then your extranonce.
  Outputs: the pool's payout (`coinbasevalue`, which already excludes the dev
  fund), the dev fund (`devfund.script` paying exactly `devfund.amount`; blocks
  without it are invalid while it is listed), and `default_witness_commitment`
  with the 32-byte zero witness reserved value. On AURA chains every output
  must be quantum-safe (witness v2, OP_RETURN or pay-to-anchor), or the block
  is refused with `bad-txns-classical-output`.
- **Header:** version, previous block hash, merkle root, `curtime`, `bits`,
  nonce, serialized as in Bitcoin (80 bytes).
- **Job blob:** the RandomX input = header bytes 0-38, then 4 zero bytes for
  the nonce, then header bytes 39-75. (The header's own nonce field, bytes
  76-79, is moved to byte 39.) It is 80 bytes.
- **seed_hash:** `randomx.key` from the template. It changes every week
  (`floor(curtime / 604800)`), so a template's key always matches its `curtime`.
- **algo:** `rx/0`. AURA uses the standard RandomX parameters.
- **Share check:** RandomX of the blob with the miner's nonce at byte 39. Read
  the 32-byte hash as a little-endian number, as Monero does. It meets the
  block target when it is at or below the target from `bits`, and a share
  target the same way. xmrig compares the top 64 bits, so send
  `target >> 192` (8 bytes, little-endian) for a full-block job.
- **Block:** the header with the nonce at bytes 76-79, then the transactions.
  Send it with `submitblock`.

`contrib/mining/aura-stratum.py` implements all of this in about 300 lines
and can serve as a reference. `test/functional/feature_aura_stratum.py` checks
it against a node.

## Spending many rewards

Every block you mine is a separate 36 AURA coin in your wallet, and each one
adds about 1,360 virtual bytes (an ML-DSA-65 signature and public key) when you
spend it. One payment can use at most 73 of them, about 2,600 AURA. For a bigger
payment the wallet says
"The inputs size exceeds the maximum weight". Combine your coins first by
paying yourself in parts:

```
ADDR=$(aura-cli -rpcwallet=node getnewaddress)
aura-cli -rpcwallet=node walletpassphrase "your passphrase" 60   # if the wallet is locked
aura-cli -rpcwallet=node sendtoaddress $ADDR 2500
```

Each part costs a small network fee. AURA Pay has a "Combine coins" button that
does the same.

## Numbers

- Block time is 2.5 minutes, and difficulty adjusts every block.
- The reward is 40 AURA, halving every 875,000 blocks (about 4.2 years). In the first era 4 AURA of each block goes to the dev fund, so the miner gets 36 AURA plus fees.
- Coinbase outputs can be spent after 400 blocks (about 17 hours).
- Mainnet's first blocks need about 65,000 hashes each, about a minute for one
  desktop CPU. After that, difficulty follows the hashrate.

Mining earns newly issued coins, and nothing guarantees they will have any
value. Testnet coins have no value.
