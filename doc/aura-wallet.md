# AURA Wallet (desktop app)

AURA Wallet is the graphical wallet of AURA Core (`aura-qt`), built from
Bitcoin Core's Qt wallet with AURA's name, gold coin logo and quantum-safe rules.
It runs a full node, so it checks every block itself and needs no server.

## What is different from Bitcoin-Qt

- Named **AURA Wallet**: `aura-qt` on Linux, `AURA Wallet.app` on macOS,
  `aura-wallet-win64-setup.exe` on Windows. Units are AURA, mAURA and µAURA.
  Payment links use `aura:`.
- **Quantum-safe only** on mainnet, testnet and signet: the Receive tab makes
  only ML-DSA-65 (witness v2, `aura1z…`) addresses; the Send tab marks any other
  kind of address invalid and explains why; message signing (which needs old
  ECDSA keys) and hardware-wallet signers are hidden.
- New wallets are **encrypted by default** (the box is ticked).
- A default fee rate of 0.0001 AURA/kvB is used until the node has enough fee
  history to estimate one (`-fallbackfee` in `aura.conf` overrides it). A typical
  quantum-safe payment is about 1,460 vB, so about 0.00015 AURA.

Backups: **File → Backup Wallet** saves the wallet file, which covers the
quantum-safe keys too (they are derived from the wallet's master key). Never
share an xpub from an AURA wallet.

## Building

Linux (Ubuntu 24.04):

    sudo apt install build-essential cmake pkgconf python3 libevent-dev libboost-dev \
        libsqlite3-dev qt6-base-dev qt6-tools-dev qt6-l10n-tools libqrencode-dev
    cmake -B build -DBUILD_GUI=ON -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
    cmake --build build -j$(nproc)
    QT_QPA_PLATFORM=offscreen build/bin/test_bitcoin-qt

macOS (Apple Silicon), with Homebrew:

    brew install cmake boost pkgconf libevent qt@6 qrencode
    cmake -B build -DBUILD_GUI=ON -DENABLE_IPC=OFF -DWITH_ZMQ=OFF -DCMAKE_PREFIX_PATH="$(brew --prefix qt@6)"
    cmake --build build -j$(sysctl -n hw.ncpu)
    cmake --build build --target deploy
    contrib/wallet/make-dmg.sh build

Windows installer, cross-built on Debian trixie (Mingw-w64 12+ with UCRT):

    sudo apt install g++-mingw-w64-ucrt64 nsis
    make -C depends HOST=x86_64-w64-mingw32ucrt NO_ZMQ=1 -j$(nproc)
    cmake -B build --toolchain depends/x86_64-w64-mingw32ucrt/toolchain.cmake -DBUILD_GUI=ON -DWITH_ZMQ=OFF
    cmake --build build -j$(nproc) && cmake --build build --target deploy

The GitHub Actions workflow `.github/workflows/aura-wallet-build.yml` does the
macOS and Windows builds; it runs only when started by hand.

The macOS app is signed ad hoc, not with an Apple Developer ID, and the Windows
installer is not code-signed, so both systems warn the first time. On macOS,
right-click the app and choose Open; on Windows, choose More info → Run anyway.
Publish SHA-256 sums next to every download.

## Moving a web wallet into the desktop app

The AURA web wallet derives keys the same way (BIP39 words, then
`pq(<master>/9000h/<coin>h/0h/<0|1>/*)`). Import those two descriptors with
`importdescriptors` into a new blank wallet (Window → Console), then run
`rescanblockchain`, and the same addresses and coins appear.
