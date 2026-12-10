// AURA Web Wallet: key derivation, addresses and transactions (no UI, no network).
//
// Keys are compatible with AURA Wallet / AURA Core: the 24 words give a BIP32 master
// key, and each address is pq(<master>/9000h/<coin>h/0h/<0|1>/<i>), whose ML-DSA-65
// seed is TaggedHash("AURA/MLDSA/KeyGen/v2", master secret || address secret).
// So `importdescriptors` with pq(<xprv>/9000h/<coin>h/0h/0/*) in AURA Wallet finds
// the same addresses and can spend the same coins.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { bech32, bech32m } from '@scure/base';

export const CONTEXT = new TextEncoder().encode('AURA witness v2');
export const PUBKEY_LEN = 1952;
export const SIG_LEN = 3309;
export const COIN = 100000000n;

export const NETWORKS = {
  mainnet: { name: 'mainnet', hrp: 'aura', coin: 0, unit: 'AURA', versions: { private: 0x0488ade4, public: 0x0488b21e } },
  testnet: { name: 'testnet', hrp: 'taura', coin: 1, unit: 'tAURA', versions: { private: 0x04358394, public: 0x043587cf } },
  regtest: { name: 'regtest', hrp: 'bcrt', coin: 1, unit: 'rAURA', versions: { private: 0x04358394, public: 0x043587cf } },
};

// ---------------------------------------------------------------- bytes
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function unhex(s) {
  if (typeof s !== 'string' || !/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error('bad hex');
  return Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
}
export function concat(...arrs) {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
const i32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, n, true); return b; };
const u64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
export function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return concat(Uint8Array.of(0xfe), u32le(n));
}
const varBytes = (b) => concat(compactSize(b.length), b);
const reverse = (b) => Uint8Array.from(b).reverse();
export function wipe(...arrs) { for (const a of arrs) if (a && a.fill) a.fill(0); }

export function taggedHash(tag, ...msgs) {
  const t = sha256(new TextEncoder().encode(tag));
  return sha256(concat(t, t, ...msgs));
}

// ---------------------------------------------------------------- amounts
/** "1.5" -> 150000000n; strict: at most 8 decimals, no signs or exponents. */
export function parseAmount(text) {
  const s = String(text).trim();
  if (!/^\d+(\.\d{1,8})?$/.test(s)) throw new Error('Enter an amount like 12.5 (at most 8 decimals).');
  const [w, f = ''] = s.split('.');
  return BigInt(w) * COIN + BigInt((f + '00000000').slice(0, 8));
}
export function formatAmount(sats) {
  const v = BigInt(sats);
  const neg = v < 0n; const a = neg ? -v : v;
  const f = (a % COIN).toString().padStart(8, '0').replace(/0+$/, '');
  return (neg ? '-' : '') + (a / COIN).toString() + (f ? '.' + f : '');
}

// ---------------------------------------------------------------- keys & addresses
export function newMnemonic() { return generateMnemonic(wordlist, 256); }
export function normalizeMnemonic(text) { return String(text).trim().toLowerCase().split(/\s+/).join(' '); }
export function isValidMnemonic(m) { return validateMnemonic(normalizeMnemonic(m), wordlist); }

/** The BIP32 master key for 24 words (optional BIP39 passphrase). */
export function masterFromMnemonic(mnemonic, net, passphrase = '') {
  const m = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(m, wordlist)) throw new Error('These words are not a valid recovery phrase. Check each word and the order.');
  const seed = mnemonicToSeedSync(m, passphrase);
  const master = HDKey.fromMasterSeed(seed, net.versions);
  wipe(seed);
  return master;
}

export function pqScript(pub) {
  if (pub.length !== PUBKEY_LEN) throw new Error('bad ML-DSA-65 public key');
  // <pubkey> OP_CHECKSIG, with the 1,952-byte push as OP_PUSHDATA2.
  return concat(Uint8Array.of(0x4d, PUBKEY_LEN & 0xff, PUBKEY_LEN >> 8), pub, Uint8Array.of(0xac));
}
export function scriptPubKeyFor(program) { return concat(Uint8Array.of(0x52, 0x20), program); }

export function encodeAddress(hrp, program) {
  return bech32m.encode(hrp, [2, ...bech32m.toWords(program)], 120);
}
/** Decode an AURA quantum-safe address for this network; throws with a readable reason. */
export function decodeAddress(net, address) {
  const a = String(address).trim();
  let dec;
  try { dec = bech32m.decode(a.toLowerCase(), 120); } catch {
    let old = null;
    try { old = bech32.decode(a.toLowerCase(), 120); } catch { /* not bech32 either */ }
    if (old) throw new Error(`This is an old-style (not quantum-safe) address. AURA only pays quantum-safe addresses, which start with ${net.hrp}1z.`);
    if (/^[13mn2][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(a)) throw new Error('This looks like a Bitcoin-style address. AURA only pays quantum-safe addresses, which start with ' + net.hrp + '1z.');
    throw new Error('This is not a valid AURA address (the checksum is wrong: a character may be mistyped).');
  }
  if (a !== a.toLowerCase() && a !== a.toUpperCase()) throw new Error('This address mixes upper- and lower-case letters.');
  if (dec.prefix !== net.hrp) throw new Error(`This address is for another network. ${net.name} addresses start with ${net.hrp}1z.`);
  const [ver, ...words] = dec.words;
  if (ver !== 2) throw new Error(`Only quantum-safe addresses can be paid. They start with ${net.hrp}1z.`);
  const program = bech32m.fromWords(words);
  if (program.length !== 32) throw new Error('This address has the wrong length.');
  return { program, scriptPubKey: scriptPubKeyFor(program) };
}

/**
 * The ML-DSA-65 key and address for one path. change = 0 (receive) or 1 (change).
 * Returns { path, address, program, script, scriptPubKey, pub, seed } (seed is secret).
 */
export function deriveAddress(master, net, change, index) {
  const path = `m/9000'/${net.coin}'/0'/${change}/${index}`;
  const child = master.derive(path);
  const seed = taggedHash('AURA/MLDSA/KeyGen/v2', master.privateKey, child.privateKey);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  wipe(secretKey);
  const script = pqScript(publicKey);
  const program = sha256(script);
  return { path, change, index, address: encodeAddress(net.hrp, program), program, script,
    scriptPubKey: scriptPubKeyFor(program), pub: publicKey, seed };
}

/** Descriptors to import the same wallet into AURA Wallet (Window > Console). */
export function exportDescriptors(master, net) {
  const xprv = master.privateExtendedKey; // xprv (mainnet) or tprv (test chains), as AURA uses
  return [0, 1].map((c) => `pq(${xprv}/9000h/${net.coin}h/0h/${c}/*)`);
}

// ---------------------------------------------------------------- transactions
const SEQUENCE = 0xfffffffd; // opt-in replace-by-fee, as AURA Wallet uses
const WITNESS_SCRIPT_LEN = 3 + PUBKEY_LEN + 1;

/** Virtual size of a transaction with n quantum-safe inputs and the given output scripts. */
export function estimateVsize(nIn, outScripts) {
  const base = 4 + 4 + compactSize(nIn).length + nIn * (36 + 1 + 4) +
    compactSize(outScripts.length).length + outScripts.reduce((s, o) => s + 8 + compactSize(o.length).length + o.length, 0);
  // witness per input: item count, signature (+ room for a hash-type byte), script
  const wit = 2 + nIn * (1 + 3 + SIG_LEN + 1 + 3 + WITNESS_SCRIPT_LEN);
  return Math.ceil((base * 4 + wit) / 4);
}

function serializeOutputs(outputs) {
  return concat(...outputs.map((o) => concat(u64le(o.value), varBytes(o.scriptPubKey))));
}

/** BIP341-style message hash for witness v2 (tag AURA/PQSighash, key_version 0x02, SIGHASH_DEFAULT). */
export function pqSighash(tx, inPos) {
  const prevouts = concat(...tx.inputs.map((i) => concat(reverse(unhex(i.txid)), u32le(i.vout))));
  const amounts = concat(...tx.inputs.map((i) => u64le(i.value)));
  const spks = concat(...tx.inputs.map((i) => varBytes(i.scriptPubKey)));
  const seqs = concat(...tx.inputs.map((i) => u32le(i.sequence)));
  const leaf = tx.inputs[inPos].program; // SHA256(script)
  return taggedHash('AURA/PQSighash',
    Uint8Array.of(0x00),            // epoch
    Uint8Array.of(0x00),            // hash type: SIGHASH_DEFAULT
    i32le(tx.version), u32le(tx.locktime),
    sha256(prevouts), sha256(amounts), sha256(spks), sha256(seqs),
    sha256(serializeOutputs(tx.outputs)),
    Uint8Array.of(0x02),            // spend type: ext_flag 1, no annex
    u32le(inPos),
    leaf, Uint8Array.of(0x02),      // "tapleaf" hash = script hash; key_version 0x02 (ML-DSA-65)
    u32le(0xffffffff));             // no OP_CODESEPARATOR
}

export function serializeTx(tx, withWitness = true) {
  const parts = [i32le(tx.version)];
  if (withWitness) parts.push(Uint8Array.of(0x00, 0x01));
  parts.push(compactSize(tx.inputs.length));
  for (const i of tx.inputs) parts.push(reverse(unhex(i.txid)), u32le(i.vout), Uint8Array.of(0), u32le(i.sequence));
  parts.push(compactSize(tx.outputs.length), serializeOutputs(tx.outputs));
  if (withWitness) for (const i of tx.inputs) parts.push(compactSize(i.witness.length), ...i.witness.map(varBytes));
  parts.push(u32le(tx.locktime));
  return concat(...parts);
}
export function txid(tx) { return hex(reverse(sha256(sha256(serializeTx(tx, false))))); }

/**
 * Pick coins and build an unsigned payment.
 * utxos: [{ txid, vout, value (bigint), key }] where key is a deriveAddress() result.
 * Returns { tx, fee, change } or throws a readable error.
 */
export function buildPayment({ utxos, to, amount, feeRate, changeKey, subtractFee = false }) {
  const DUST = 10000n; // keep change outputs well above relay dust for 1,956-byte spends
  if (amount <= 0n) throw new Error('The amount must be more than zero.');
  const sorted = [...utxos].sort((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0));
  const chosen = [];
  let total = 0n;
  const rate = BigInt(Math.ceil(feeRate)); // sat per vB
  for (const u of sorted) {
    chosen.push(u); total += u.value;
    const feeWithChange = rate * BigInt(estimateVsize(chosen.length, [to.scriptPubKey, changeKey.scriptPubKey]));
    const need = subtractFee ? amount : amount + feeWithChange;
    if (total >= need) break;
  }
  if (chosen.length > 50) throw new Error('This payment needs too many coins at once. Send a smaller amount first, or consolidate in AURA Wallet.');
  const feeNoChange = rate * BigInt(estimateVsize(chosen.length, [to.scriptPubKey]));
  const feeWithChange = rate * BigInt(estimateVsize(chosen.length, [to.scriptPubKey, changeKey.scriptPubKey]));
  const send = subtractFee ? amount - feeWithChange : amount;
  if (send <= DUST) throw new Error('After the network fee, too little would arrive.');
  if (total < (subtractFee ? amount : amount + feeNoChange)) {
    throw new Error(`Not enough confirmed AURA. You have ${formatAmount(total)}; this payment needs ${formatAmount(amount + feeNoChange)} including the fee.`);
  }
  const outputs = [{ value: send, scriptPubKey: to.scriptPubKey }];
  let fee = total - send;
  let change = 0n;
  const leftover = total - send - feeWithChange;
  if (leftover > DUST) {
    change = leftover; fee = feeWithChange;
    outputs.push({ value: change, scriptPubKey: changeKey.scriptPubKey });
    // put the change at a random position so it is not obvious which output it is
    if (crypto.getRandomValues(new Uint8Array(1))[0] & 1) outputs.reverse();
  } else if (subtractFee) {
    // no change: the recipient gets everything but the fee
    outputs[0].value = total - feeNoChange; fee = feeNoChange;
  }
  const tx = {
    version: 2, locktime: 0, outputs,
    inputs: chosen.map((u) => ({ txid: u.txid, vout: u.vout, value: u.value, sequence: SEQUENCE,
      scriptPubKey: u.key.scriptPubKey, program: u.key.program, script: u.key.script, key: u.key, witness: [] })),
  };
  return { tx, fee, change, amount: outputs.find((o) => o.scriptPubKey === to.scriptPubKey).value };
}

/** Sign every input with its ML-DSA-65 key (hedged signatures) and self-check each one. */
export function signTx(tx) {
  tx.inputs.forEach((inp, n) => {
    const msg = pqSighash(tx, n);
    const { publicKey, secretKey } = ml_dsa65.keygen(inp.key.seed);
    const sig = ml_dsa65.sign(msg, secretKey, { context: CONTEXT });
    wipe(secretKey);
    if (sig.length !== SIG_LEN || !ml_dsa65.verify(sig, msg, publicKey, { context: CONTEXT })) {
      throw new Error('A signature failed its self-check. Nothing was sent.');
    }
    inp.witness = [sig, inp.script];
  });
  return { hex: hex(serializeTx(tx)), txid: txid(tx), vsize: Math.ceil((serializeTx(tx, false).length * 3 + serializeTx(tx).length) / 4) };
}

/** Known-answer test: the bundled ML-DSA-65 must match AURA Core for seed 00..1f. */
export function selfTest() {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const fp = hex(sha256(publicKey).slice(0, 8));
  const msg = new Uint8Array(32);
  const sig = ml_dsa65.sign(msg, secretKey, { context: CONTEXT });
  return fp === 'd666806e11cee19a' && ml_dsa65.verify(sig, msg, publicKey, { context: CONTEXT });
}
