# Sealed wallet files and restoring encrypted backups

## Why
A quantum-safe (`pq()`) key is derived from the wallet's master private key. Up to v1.0.1 an encrypted
wallet file still held the **master public key** in plain form, in the descriptor record and in the key
record's name. Today that is harmless. A future quantum computer, though, could turn that public key
back into the master private key and rebuild every quantum-safe key, without the passphrase.

## What changes
- An encrypted wallet now keeps on disk only the descriptor from its last hardened step on (the form
  `listdescriptors` already shows). The full descriptor and the key records are encrypted with the
  wallet's encryption key ("sealed"). Addresses and keys stay exactly the same.
- New encrypted wallets are sealed when they are created. `encryptwallet`, and descriptors imported
  into an encrypted wallet, are sealed too.
- A wallet made by an earlier version is sealed the **first time it is unlocked**. Then the file is
  rewritten, so the old records don't stay in its free space. While locked the wallet works as
  before: it gives out new addresses from the ones already prepared, and it shows payments.
- The wallet turns on the flag `sealed_descriptors` (see `getwalletinfo`). **Earlier versions refuse
  to open a sealed wallet.** Keep a backup made before upgrading if you might go back.
- Backups made after the upgrade are sealed. **Backups made before it still hold the plain master
  public key: replace them.** If an old backup may have been seen by someone else, move the coins
  to a new wallet.
- A descriptor without a hardened step (imported as `pq(xprv.../*)`) cannot be sealed, because its
  master public key is part of the short form. It stays as it is.

## Restoring an encrypted backup
Quantum-safe addresses can only be prepared with the private keys. A locked wallet therefore looks
only for payments to the addresses it had already prepared (1,000 by default) and misses later ones.
- `restorewallet` and `loadwallet` take an optional `passphrase`: the wallet is unlocked for its
  catch-up scan and locked again afterwards. The app's **Restore Wallet** window asks for it.
- Without the passphrase, a wallet that could not look far enough ahead says so in a warning.
  Coins are not lost: unlock the wallet and run `rescanblockchain` until the balance stops growing.

Test: `test/functional/wallet_aura_sealed.py`.
