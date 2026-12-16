# AURA proof of work: RandomX

AURA mainnet and testnet use [RandomX](https://github.com/tevador/RandomX)
(v1.2.1, vendored in `src/randomx`), a proof of work designed for ordinary
CPUs. Signet keeps SHA256d because its blocks are signed. Regtest keeps
SHA256d so Bitcoin Core's test suite still works; `-test=randomx` switches it
to RandomX.

## Rules

- A block's proof of work is the RandomX hash of its 80-byte header with the
  4-byte nonce moved to byte 39 (bytes 0-38 of the header, then the nonce,
  then bytes 39-75). The hash, read as a little-endian number, must be at or
  below the target from `nBits`. The block id is still the SHA256d of the
  normal header, as in Bitcoin. Byte 39 is where xmrig and other Monero-style
  RandomX miners write their nonce, so they can mine AURA unchanged with the
  standard `rx/0` parameters (decided 2026-12-07, before launch; see
  `doc/aura-mining.md`).
- The RandomX key changes every week (604,800 seconds) and depends only on the
  header's timestamp: `SHA256d("AURA/RandomX/Epoch/<floor(nTime / 604800)>")`.
  A header can therefore be checked without any other block.
- Difficulty adjusts every block (LWMA-1 over 90 blocks, 2.5-minute target).
  Mainnet starts at nBits `0x1f00ffff` (about 65,000 hashes per block, roughly
  a few minutes on two small servers) and keeps that until there are 90 blocks of history. The
  floor (powLimit) is `00ffff…`, about 256 hashes.

## Node behaviour

- Validation uses RandomX light mode (256 MiB per key, about 30 ms per hash on
  the cloud test machine). The two most recent keys are kept, and results are
  cached by block id so a block is hashed once.
- `generatetoaddress` mines with the full 2 GiB dataset on every CPU core
  (about 1,100 hashes per second on 4 cloud cores). It falls back to light mode
  if the memory is not available.
- `getblocktemplate` returns a `randomx` object with the key for `curtime`, for
  outside mining software.
- The node has a built-in CPU miner (`-mineaddress`, `setmining`), and
  `contrib/mining/aura-stratum.py` lets xmrig mine against a node. See
  `doc/aura-mining.md`.
- When loading the block index and reading blocks from disk, Bitcoin Core
  re-checks proof of work as a guard against corrupt data. On RandomX chains
  that guard only checks that nBits is a valid target, since every block was
  fully checked when it was accepted.

## Initial sync

A new node checks each block's RandomX proof of work once:

- Headers arrive first, up to 2,000 per message. Their RandomX hashes are
  computed in parallel on every CPU core (one RandomX virtual machine per core,
  sharing the 256 MiB light-mode cache), and kept in a cache of 16,384 results
  so accepting the same headers right after costs nothing.
- When the full block arrives later, its header is already in the block index,
  so its proof of work is not hashed again (also when it is connected to the
  chain).

Measured on the 4-core cloud test machine with a 200-block RandomX chain: a new
node used to compute 3 RandomX hashes per block and took 17 to 21 seconds; now
it computes 1 per block, in parallel, and takes about 2.4 seconds. At about
7.5 ms per block on 4 cores, a year of AURA blocks (210,000) costs roughly 26
minutes of header checking, less on a machine with more cores.

## Denial-of-service protection

A RandomX check costs the verifier ~30 ms, and a header with a new weekly key
makes it build a new 256 MiB cache (~0.5 s), while forging a header costs an
attacker nothing. So the node never hashes in proportion to what a peer sends,
only in proportion to valid work it has already seen:

- In a headers message, the free checks come first (the headers must link up),
  then headers are hashed in order, in chunks of 1, 2, 4, ... that only grow
  while every header so far was valid; a change of RandomX key starts a new
  chunk of one. The first bad header stops the batch and the peer is
  disconnected.
- A single new header or block (block, compact block, `submitblock`,
  `submitheader`) is hashed only after the free checks pass: its parent is
  known and valid, nBits matches LWMA exactly, the timestamp is after the
  median of the last 11 blocks and at most 10 minutes ahead, and the chain it
  extends has enough work. This also pins the RandomX key to the current week.
- Headers the node already has in its block index are never hashed again
  (their proof of work was checked when they were accepted, and replaying them
  costs a peer nothing). A headers message that doesn't connect to the block
  index is answered with `getheaders` and not hashed. For one that does, the
  free checks above (exact nBits, timestamp) apply to the first header the
  node doesn't have yet, before any hashing.

Measured (test `p2p_aura_randomx_dos.py`): 60 forged headers spread over 60
key epochs used to keep a node busy for 33 seconds (a full 2,000-header
message, about 18 minutes); now 0.6 seconds. A forged block on the tip used
to cost 0.55 s (a cache rebuild while holding the main lock); now it is
refused before any RandomX work.

Releases can later also set `nMinimumChainWork`. Bitcoin Core then checks
headers twice during a first sync (a "presync" pass guards against fake
low-work chains), which would double the cost above.
