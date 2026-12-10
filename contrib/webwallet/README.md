# AURA Web Wallet

A quantum-safe AURA wallet that runs in the browser. It is one self-contained
HTML file (`dist/aura-web-wallet.html`) with no outside scripts, fonts or images.

## How it keeps coins safe

- **Keys never leave the browser.** The 24 recovery words are made in the page
  with the browser's secure random generator. The server only ever sees public
  addresses and transactions that are already signed.
- **Locked at rest.** The words are stored in the browser encrypted with
  AES-256-GCM under a key made from the password by scrypt (N=2^17, r=8, p=1).
  The password is asked again before every payment. The wallet locks itself
  after 5 minutes without use.
- **Quantum-safe only.** Every address is witness v2 with an ML-DSA-65 key
  (`aura1z…`). The wallet refuses to pay old-style addresses.
- **Checked signing.** A built-in known-answer test checks the ML-DSA code
  against AURA Core when the page opens (the wallet switches off if it fails),
  and every signature is verified before anything is sent. The signature
  commits to the amount and script of every coin spent, so a dishonest server
  can't trick the page into paying a hidden fee.
- **Locked-down page.** A Content-Security-Policy allows only the page's own
  script (pinned by its SHA-256), no frames, no forms, and network access only
  to its own server. No cookies, no analytics, no third-party code at runtime.
- **Small, audited libraries.** ML-DSA-65 from `@noble/post-quantum`, BIP39 and
  BIP32 from `@scure/bip39` and `@scure/bip32`, hashes from `@noble/hashes`,
  QR codes from `qr`. All versions are pinned in `package-lock.json`.

## Same keys as AURA Wallet (desktop)

The words give a BIP32 master key, and address *i* is
`pq(<master>/9000h/<coin>h/0h/<0 receive | 1 change>/i)`, exactly as the
desktop wallet derives them: the ML-DSA-65 seed is
`TaggedHash("AURA/MLDSA/KeyGen/v2", master secret || address secret)`.
**Settings → Move to AURA Wallet desktop** prints an `importdescriptors`
command that loads the same wallet into the desktop app.

## Running it on a server

The block explorer serves the page at `/wallet` and its API when started with
`--wallet-api`:

    python3 aura-explorer.py --network mainnet --port 8080 --wallet-api --hsts --behind-proxy

| API | What it does |
| --- | --- |
| `GET /api/wallet/info` | network name and block height |
| `GET /api/wallet/utxos?a=addr1,addr2,…` | unspent coins of up to 60 quantum-safe addresses (`scantxoutset`) |
| `GET /api/wallet/fee` | fee rate in sat/vB |
| `GET /api/wallet/tx/<txid>` | confirmations of a transaction |
| `POST /api/wallet/broadcast {"hex": …}` | relays a signed transaction (10 per minute per visitor) |

**Serve it only over HTTPS.** A wallet page sent over plain HTTP can be
changed on the way, so put the explorer behind a TLS proxy (for example Caddy
with a Let's Encrypt certificate) and pass `--hsts --behind-proxy`. The page
shows a red warning when it is opened without HTTPS.

The page can also be saved and opened from disk; it then asks which `https://`
server to use. Check the file against `dist/aura-web-wallet.html.sha256`.

## Building

    npm ci
    npm run build          # writes dist/aura-web-wallet.html and its .sha256

## Testing

`test/derive.mjs` prints the descriptors and first addresses for a phrase;
`test/spend.mjs` signs a payment from `scantxoutset` output. On a regtest node
started with `-test=pqonly`, `testmempoolaccept` accepts the result, and
importing the descriptors into AURA Core gives the same addresses and balance.
`test/e2e.mjs` drives the whole page in headless Chrome against an explorer
running with `--network regtest --wallet-api`.

## Limits of this first version

- Balances come from `scantxoutset`, so the page shows coins and payments it
  sent, not a full history (the explorer keeps no address index yet).
- Coins received while the page is closed are found when it next refreshes;
  restored wallets find addresses up to 20 past the last one holding coins.
- It is not a hardware wallet: malware on the computer, or a browser extension
  with access to all sites, could read the unlocked wallet. Keep large amounts
  in the desktop app on a clean computer, or offline.
