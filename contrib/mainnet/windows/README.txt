MINE AURA ON WINDOWS
====================

You need: Windows 10 or 11 (64-bit), 4 GB of memory or more (about 2.3 GB free),
and an internet connection.

1. INSTALL THE WALLET (once)
   Download aura-wallet-win64-setup.exe from
   https://github.com/AURACORE-dotcom/A.U.R.A-CORE/releases/latest
   and run it. The installer isn't signed yet, so Windows may show a blue
   "Windows protected your PC" box. Check that the file came from the address
   above, then choose More info > Run anyway.

2. START MINING
   Unzip this folder (right-click > Extract All), then double-click
   "Mine AURA". Windows may warn about this file too, for the same reason.
   - It opens AURA Wallet.
   - The first time, choose "Create a new wallet" in the app. Encrypt it, and
     write the passphrase on paper. Without it the coins can never be spent.
   - It waits until the app has downloaded all blocks, which takes longest the
     first time.
   - It asks how many CPU threads to use. Press Enter for half of them.
   The window then shows your speed and the blocks you find. The coins go
   straight into your wallet.

3. STOP
   Press Q in the mining window, or close AURA Wallet. If you close only the
   mining window with its X, the app keeps mining until you close the app.

4. BACK UP (right after the first start)
   In AURA Wallet: File > Backup Wallet. Keep the copy on two USB sticks in
   different places. Never keep it in cloud storage, email or chat apps.

GOOD TO KNOW
- You mine on your own, not in a pool: a block pays 36 AURA plus fees, or
  nothing until you find one. The window shows your average waiting time,
  but luck varies a lot.
- Mined coins can be spent after 400 more blocks (about 17 hours).
- Mining runs the processor hard. It uses electricity, makes heat, and
  drains a laptop battery, so keep a laptop plugged in and well aired.
- Some antivirus programs flag any mining software. This kit has no miner
  and no hidden parts: it is two short text files that you can open in
  Notepad. The miner is inside AURA Wallet, and its source code is public.
- Only mine on computers you own or have permission to use.
- Mining earns newly issued coins. Nothing guarantees they will have value.

IF SOMETHING GOES WRONG
- "AURA Wallet is open, but not in a way this window can use": close the
  app with File > Exit and wait. The window opens it again by itself.
- "Looking for other AURA computers" doesn't go away: check your internet
  connection and firewall. AURA uses port 7333.
- Very low speed: close other programs so that 2.3 GB of memory is free,
  then stop and start again.

Without this kit: in AURA Wallet, open Window > Console and type
   setmining true YOUR_aura1z_ADDRESS 4       (4 = CPU threads)
   setmining false                            to stop
