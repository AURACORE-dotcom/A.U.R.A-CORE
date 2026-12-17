#!/usr/bin/env bash
# Wraps the deployed "AURA-Wallet.app" (from `cmake --build build --target deploy`)
# into AURA-Wallet-<version>-macos-arm64.dmg with an Applications shortcut.
# Run on a Mac: contrib/wallet/make-dmg.sh build [version]
set -euo pipefail
BUILD=${1:-build}
VERSION=${2:-$(git describe --tags --always 2>/dev/null || echo dev)}
APP=$(find "$BUILD" -maxdepth 3 -name 'AURA-Wallet.app' -type d | grep '/dist/' | head -1)
[ -z "$APP" ] && APP=$(find "$BUILD" -maxdepth 2 -name 'AURA-Wallet.app' -type d | head -1)
[ -d "$APP" ] || { echo "AURA-Wallet.app not found under $BUILD (run the deploy target first)"; exit 1; }
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/AURA Wallet.app"
ln -s /Applications "$STAGE/Applications"
# Ad-hoc signature so macOS on Apple Silicon will run it (not a Developer ID signature).
codesign --force --deep --sign - "$STAGE/AURA Wallet.app"
OUT="AURA-Wallet-${VERSION}-macos-$(uname -m).dmg"
rm -f "$OUT"
hdiutil create -volname "AURA Wallet" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$OUT"
rm -rf "$STAGE"
shasum -a 256 "$OUT" | tee "$OUT.sha256"
