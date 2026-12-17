# AURA Core v1.0.1

A wallet, security and polish release. **No consensus change:** v1.0 and v1.0.1 nodes follow
the same chain and talk to each other. Upgrading is recommended for everyone, and strongly
for anyone using the desktop wallet.

## Desktop wallet (AURA Wallet)

- The desktop app is now AURA Wallet: AURA name, gold logo, amounts in AURA / mAURA / µAURA / sat.
- **Quantum-safe addresses only.** On mainnet the wallet only creates, shows and pays
  quantum-safe `aura1z…` addresses. In v1.0 the "Receive" screen could hand out an old-style
  `A…` address that the network refuses to pay. That is fixed. Payments to such
  addresses were always refused by the network, so no coins were lost.
- Sending to an old-style address now shows a clear explanation instead of a generic error.
- Coin Control no longer closes the app when a quantum-safe coin is ticked.
- The bundled translations were inherited and still said "Bitcoin", so the app is
  English-only for now.

## Wallet and RPC

- New wallets get only quantum-safe `pq()` keys. `getnewaddress`, `getrawchangeaddress`,
  `createwalletdescriptor`, `importdescriptors`, `deriveaddresses`, `createmultisig`,
  `send`, `sendall` and `sendtoaddress` refuse old address types on mainnet.
- Wallets made with v1.0 still load. Their old address types are reported with a warning and
  never handed out again.
- `validateaddress` reports `quantum_safe`.
- `send`, `sendall`, `walletprocesspsbt` and `finalizepsbt` now finish quantum-safe inputs
  (in v1.0 they always returned `complete: false` on mainnet).
- Default `-fallbackfee` is 0.0001 AURA/kvB, so a fresh wallet can send before it has seen
  fee estimates.
- Help text, units (`AURA/kvB`, `sat`), example addresses, ports (7333 / 7332) and program
  names (`aurad`, `aura-cli`, `aura-qt`, `aura-wallet`, `aura-tx`, `aura-util`) are AURA's.

## Network

- **Encrypted connections only, by default.** Nodes refuse peers that use the old
  unencrypted protocol, incoming and outgoing. All AURA releases speak the
  post-quantum hybrid encrypted transport (BIP324 + ML-KEM-768), so AURA nodes keep
  connecting to each other. Set `-v2only=0` to also allow unencrypted peers.
  Details: `doc/aura-encrypted-p2p.md`.

## Security fixes (from internal reviews)

- Fixes 101-106 and 201-210 from two internal AI-assisted code reviews: wallet and mempool
  only create spendable quantum-safe outputs, cheaper rejection of bad RandomX headers,
  ML-KEM secrets wiped from memory, `pqmulti` limited to 4 keys, duplicate-key rejection,
  a per-script hashing limit and more. These were internal reviews, not an independent audit.

## Packages

- Linux (x86_64, tar.gz with installer script), Windows (64-bit installer) and macOS
  (Apple Silicon .dmg, added to this release when GitHub's Mac build machines are available).
- The packages are not code-signed yet, so macOS Gatekeeper and Windows SmartScreen show a
  warning. Check the SHA-256 against `SHA256SUMS-packages.txt`.
- The program version string stays `v32.99.0` for compatibility with tools that read it; the release is v1.0.1.
