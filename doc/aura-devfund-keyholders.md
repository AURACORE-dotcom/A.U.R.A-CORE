# AURA dev fund: keyholder guide

The dev fund (10% of the block subsidy for about the first four years, 3.5
million AURA in all) is paid to a **2-of-3 post-quantum multisig**: three
people each hold one ML-DSA-65 key, and any two of them together can spend.
No one, including the AURA developers, ever sees a keyholder's secret key.

| Key | Holder |
| --- | --- |
| 1 | Keyholder 1 (project lead) |
| 2 | Keyholder 2 |
| 3 | Keyholder 3 (independent backup) |

## What each keyholder does (about 15 minutes)

You need the `aura-util` program from AURA Core (built from source until
release binaries exist; see "Getting aura-util" below).

1. **Use a computer you trust.** Best: a laptop that is offline (Wi-Fi off,
   cable out) while you make the key. At the least: your own up-to-date
   computer, not a shared or work one.

2. **Make your key.**

   ```
   aura-util pqkey-generate aura-devfund-SECRET.txt aura-devfund.pub
   ```

   This prints your key's **fingerprint**, for example `3f9a-0c51-77de-b204`.
   It writes two files:

   - `aura-devfund-SECRET.txt`: your secret key. Only you can read it.
   - `aura-devfund.pub`: your public key. Safe to share.

   The program refuses to overwrite an existing file, so you cannot destroy a
   key by running it twice.

3. **Back up the secret on paper, twice.** Open `aura-devfund-SECRET.txt` in a
   text editor. Copy the `seed:` line (8 groups of 8 characters) and the
   `check:` line by hand onto two sheets of paper. Keep them in two different
   safe places. Do not photograph them, print them, email them, or store them
   in a cloud folder or password manager that syncs.

4. **Test the paper backup.** Make a new file, type the two lines from the
   paper into it exactly as written (`seed: ...` and `check: ...`), and run:

   ```
   aura-util pqkey-show restored.txt
   ```

   It must print the same fingerprint as step 2. If you copied a character
   wrong, it says "the checksum does not match the seed" instead: fix the
   paper copy and try again. Then delete `restored.txt`.

5. **Send only the public key.** Send `aura-devfund.pub` to the release
   coordinator by any channel. Then **read your fingerprint aloud to the coordinator on a
   call or in person**, so a public key swapped in transit would be noticed.

6. **Keep the secret file offline** (for example on a USB stick kept with one
   of the paper copies), or delete it and rely on the paper: you can always
   rebuild it from the paper with step 4.

That's all until the fund needs to be spent.

## What the coordinator does

1. Collect the three `.pub` files and confirm each fingerprint by voice:

   ```
   aura-util pqkey-fingerprint key1.pub
   ```

2. Compute the dev-fund address. Every keyholder can run this too and should
   get the same address:

   ```
   aura-util -chain=main devfund-address key1.pub key2.pub key3.pub
   ```

3. Paste each public key (the hex after `pubkey:`) into
   `AURA_DEVFUND_PUBKEYS_MAIN` in `src/kernel/chainparams.cpp`. Order does not
   matter. Rebuild, then check that the node agrees:

   ```
   aura-util -chain=main devfund-address key1.pub key2.pub key3.pub
   # "matches_chainparams": true
   aura-util -chain=main getchainparams
   # "devfund": { "placeholder": false, "address": "aura1z..." }
   ```

   Do this before mainnet launch: the keys are consensus rules and cannot be
   changed afterwards without a hard fork.

4. Publish the address and the three fingerprints with the release, so anyone
   can check where the dev fund goes.

For a public trial on testnet first, have the keyholders make separate
**test** keys (never their real ones) and put those in
`AURA_DEVFUND_PUBKEYS_TEST`, which testnet and signet use.

## Spending the dev fund

Dev-fund coinbase outputs can be spent after 400 confirmations. Until the
wallet supports post-quantum keys, a spend goes like this; secret keys never
leave their holders' computers:

1. Coordinator, with a node: list the dev-fund outputs (for example with
   `scantxoutset start '["addr(aura1z...)"]'`) and build an unsigned
   transaction:

   ```
   aura-cli createrawtransaction '[{"txid":"…","vout":1}]' '[{"aura1z…":12.34}]'
   contrib/devfund/devfund-spend.py prepare --tx <hex> --amount 4.00 \
       --pubkey key1.pub --pubkey key2.pub --pubkey key3.pub > spend.json
   ```

   Send `spend.json` to two keyholders. It lists the outputs, the fee, and one
   signature hash per input.

2. Each signing keyholder checks the outputs and fee in `spend.json` and, for
   each `sighashes` entry, runs on their own computer:

   ```
   aura-util pqkey-sign aura-devfund-SECRET.txt <sighash> > sig-key1-0.json
   ```

   and sends the `.json` files back. Signatures are not secret.

3. Coordinator:

   ```
   contrib/devfund/devfund-spend.py finalize spend.json sig-*.json > signed.hex
   aura-cli testmempoolaccept "[\"$(cat signed.hex)\"]"
   aura-cli sendrawtransaction "$(cat signed.hex)"
   ```

The node verifies every signature, so a wrong or tampered one is refused.
`test/functional/feature_aura_devfund_keys.py` runs this whole flow on regtest
with throwaway keys.

## Getting aura-util

Until AURA publishes signed release binaries, build AURA Core from source
(`cmake -B build -DBUILD_GUI=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF && cmake
--build build -j4 --target bitcoin-util`); the program is
`build/bin/aura-util`. Only `aura-util` is needed for making keys and
signing; it never connects to the network.

## Details

- Key: ML-DSA-65 (FIPS 204), via mldsa-native in `src/mldsa-native`. The secret
  is the 32-byte FIPS 204 seed, drawn from the operating system's random
  number generator mixed with other entropy (`GetStrongRandBytes`). The full
  key pair is derived from it, so the seed is the whole backup.
- `check:` is the first 4 bytes of SHA256(seed); the fingerprint is the first 8
  bytes of SHA256(public key).
- Signatures use hedged (randomized) ML-DSA signing with the context
  `AURA witness v2`, over the witness v2 signature hash in
  `doc/aura-post-quantum.md`, with the default hash type (all inputs and
  outputs committed).
- Payout script: `<k1> OP_CHECKSIG <k2> OP_CHECKSIGADD <k3> OP_CHECKSIGADD 2
  OP_NUMEQUAL` with the keys sorted, paid to `OP_2 <SHA256(script)>`. A 2-of-3
  spend is about 3,220 vbytes per input.
