# AURA release checklist

This list runs before **every** release: a new version, a rebuilt kit or a re-uploaded
installer. A release isn't published until every box is ticked and the results are saved
with the release notes.

The v1.0 desktop app shipped with Bitcoin's own "Request payment" screen. It offered a
classical address (`A…`) that the network refuses to pay, and showed BTC units and the
Bitcoin icons. The code reviews covered the node but not the app's screens, and nobody
installed the published package and clicked through it. This checklist is there to catch
that kind of problem.

## 1. Source

- [ ] The release commit is on `main` and tagged. The binaries are built from that tag in
      a clean checkout, so the version string shows the same commit.
- [ ] No consensus change unless it was decided and announced on purpose. Compare
      `src/kernel/chainparams.cpp`, `src/validation.cpp`, `src/consensus/` and
      `src/script/interpreter.cpp` with the previous tag.
- [ ] Public text has no personal names. Keyholders appear only as Keyholder 1/2/3.

## 2. Automated tests (on the release commit)

- [ ] Unit tests: `build/bin/test_bitcoin`, all pass.
- [ ] GUI tests: `QT_QPA_PLATFORM=offscreen build/bin/test_bitcoin-qt`, all pass.
- [ ] Functional tests: `build/test/functional/test_runner.py -j4`. Only the 3 known IPv6
      or bind tests may fail. These must pass: `wallet_aura_pq.py`, `wallet_aura_qsonly.py`,
      `feature_aura_*.py`, `rpc_validateaddress.py`.
- [ ] The installers come from the GitHub workflow "AURA Wallet installers" (target `all`),
      and every job is green.

## 3. Smoke test of the BUILT PACKAGES (every platform)

Use the files people will download, on a computer that has never run AURA, or with a new
data folder.

**Command line (Linux and Mac kits, and the Linux wallet package):**

- [ ] Run `contrib/wallet/smoke-test.sh <folder with aurad and aura-cli>` and get
      `ALL CHECKS PASSED`. It covers the version text, help text, the AURA/kvB unit, new
      wallets having only pq() keys, Receive giving `aura1z…`, Bitcoin address types being
      refused, and Send to a classical address being refused.

**Desktop app (Linux, Mac and Windows). Take a screenshot of each step:**

- [ ] Install from the package (.tar.gz, .dmg or setup.exe). The app is named "AURA Wallet"
      and uses the gold AURA icon in the menu, dock or taskbar and in the window.
- [ ] First start: the splash screen and window title say AURA Wallet. There is no Bitcoin
      logo or name anywhere.
- [ ] Create a wallet. "Encrypt wallet" is ticked, and there is no hardware-signer option.
- [ ] Receive → Create new receiving address. The address starts with `aura1z`, the address
      type box offers only "Quantum-safe (ML-DSA-65)", and the URI starts with `aura:`.
- [ ] Amounts and fees are shown in AURA, mAURA or µAURA, never BTC.
- [ ] Send: paste a classical address (for example `AGXQH3dfpnrufTGQV853Czba6kwoxFnSg1`). It
      is marked invalid and the app explains that only quantum-safe addresses are accepted.
- [ ] Help → About shows AURA Core and the project's links.

## 4. Publish

- [ ] SHA-256 sums for every file are in the release notes and match the files you
      downloaded again from the release page.
- [ ] The release notes say what changed and what it means for users, including anything
      they must do (for example "make a new receiving address").
- [ ] The smoke-test output and screenshots are saved in the project files next to the
      release.
- [ ] Ram gives the final OK.
