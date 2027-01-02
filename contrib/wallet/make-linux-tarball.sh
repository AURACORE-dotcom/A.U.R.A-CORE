#!/usr/bin/env bash
# Packs a Linux build of AURA Wallet into aura-wallet-<version>-x86_64-linux.tar.gz.
# Usage: contrib/wallet/make-linux-tarball.sh <build-dir> <version-label>
set -euo pipefail

build=${1:?build dir}
label=${2:?version label}
root=$(cd "$(dirname "$0")/../.." && pwd)
name="aura-wallet-${label}-x86_64-linux"
stage=$(mktemp -d)
dest="$stage/$name"

mkdir -p "$dest/bin" "$dest/share/applications" "$dest/share/icons/hicolor/256x256/apps" "$dest/share/icons/hicolor/scalable/apps"
for exe in aura-qt aurad aura-cli aura-wallet aura-util aura-tx; do
    if [ -f "$build/bin/$exe" ]; then
        install -m 0755 "$build/bin/$exe" "$dest/bin/$exe"
        # The build ID depends on the build folder's name, so leave it out.
        strip -R .note.gnu.build-id "$dest/bin/$exe" 2>/dev/null || true
    fi
done
install -m 0644 "$root/share/pixmaps/bitcoin256.png" "$dest/share/icons/hicolor/256x256/apps/aura-wallet.png"
install -m 0644 "$root/share/pixmaps/aura-logo.svg" "$dest/share/icons/hicolor/scalable/apps/aura-wallet.svg"

cat > "$dest/share/applications/aura-wallet.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=AURA Wallet
GenericName=Quantum-safe AURA wallet
Comment=Send and receive AURA with quantum-safe (ML-DSA-65) addresses
Exec=aura-qt %u
Icon=aura-wallet
Terminal=false
Categories=Office;Finance;
MimeType=x-scheme-handler/aura;
StartupWMClass=AURA-Wallet
DESKTOP

cat > "$dest/install.sh" <<'INSTALL'
#!/usr/bin/env bash
# Installs AURA Wallet for the current user (no sudo): ~/.local/bin and the app menu.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" \
         "$HOME/.local/share/icons/hicolor/256x256/apps" "$HOME/.local/share/icons/hicolor/scalable/apps"
install -m 0755 "$here"/bin/* "$HOME/.local/bin/"
install -m 0644 "$here/share/icons/hicolor/256x256/apps/aura-wallet.png" "$HOME/.local/share/icons/hicolor/256x256/apps/"
install -m 0644 "$here/share/icons/hicolor/scalable/apps/aura-wallet.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/"
sed "s|^Exec=aura-qt|Exec=$HOME/.local/bin/aura-qt|" "$here/share/applications/aura-wallet.desktop" \
    > "$HOME/.local/share/applications/aura-wallet.desktop"
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
echo "AURA Wallet installed. Open it from your app menu, or run: $HOME/.local/bin/aura-qt"
INSTALL
chmod 0755 "$dest/install.sh"

cat > "$dest/README.txt" <<'README'
AURA Wallet for Linux (x86_64)

Run without installing:   ./bin/aura-qt
Install for this user:    ./install.sh   (adds "AURA Wallet" to your app menu)

Also included: aurad (node), aura-cli, aura-wallet, aura-util, aura-tx.
Needs glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, Fedora 36+) and the usual X11/Wayland desktop libraries.
README

# Same input, same file: fixed order, owner and times, so anyone can rebuild and compare the package.
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || echo 0)}
tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" --mode=u=rwX,go=rX \
    -cf - "$name" | gzip -n9 > "$name.tar.gz"
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
rm -rf "$stage"
