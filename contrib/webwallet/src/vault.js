// Encrypted storage of the recovery phrase in this browser (localStorage).
// scrypt (N=2^17, r=8, p=1) turns the password into an AES-256-GCM key. The
// network name is bound into the ciphertext so a testnet vault can't be swapped in.

import { scryptAsync } from '@noble/hashes/scrypt.js';
import { wipe } from './core.js';

const VERSION = 1;
const KDF = { N: 2 ** 17, r: 8, p: 1, dkLen: 32 };
const keyName = (net) => `aura-web-wallet:v1:${net}`;
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const enc = new TextEncoder();
const dec = new TextDecoder();

async function aesKey(password, salt, onProgress) {
  const raw = await scryptAsync(enc.encode(password.normalize('NFKC')), salt, { ...KDF, onProgress });
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  wipe(raw);
  return key;
}

export function hasVault(net) { return !!localStorage.getItem(keyName(net)); }

export async function saveVault(net, password, secret, onProgress) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(password, salt, onProgress);
  const data = enc.encode(JSON.stringify(secret));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(keyName(net)) }, key, data));
  wipe(data);
  localStorage.setItem(keyName(net), JSON.stringify({ v: VERSION, kdf: 'scrypt', ...KDF, salt: b64(salt), iv: b64(iv), ct: b64(ct) }));
}

/** Returns the stored secret ({ mnemonic, passphrase }) or throws 'wrong password'. */
export async function openVault(net, password, onProgress) {
  const box = JSON.parse(localStorage.getItem(keyName(net)) || 'null');
  if (!box || box.v !== VERSION) throw new Error('No wallet is saved in this browser.');
  const key = await aesKey(password, unb64(box.salt), onProgress);
  let pt;
  try {
    pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: enc.encode(keyName(net)) }, key, unb64(box.ct)));
  } catch {
    throw new Error('Wrong password.');
  }
  const secret = JSON.parse(dec.decode(pt));
  wipe(pt);
  return secret;
}

export function deleteVault(net) { localStorage.removeItem(keyName(net)); localStorage.removeItem(`aura-web-wallet:state:${net}`); }

// Non-secret state (address counters, pending payments) kept beside the vault.
export function loadState(net) {
  try { return JSON.parse(localStorage.getItem(`aura-web-wallet:state:${net}`)) || {}; } catch { return {}; }
}
export function saveState(net, state) { localStorage.setItem(`aura-web-wallet:state:${net}`, JSON.stringify(state)); }
