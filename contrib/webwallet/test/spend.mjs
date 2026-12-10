// Spend coins found by scantxoutset with the JS signer; print the raw tx.
import * as W from '../src/core.js';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const [phrase, scanJson, toAddr, amount] = process.argv.slice(2);
const net = W.NETWORKS.regtest;
const m = W.masterFromMnemonic(phrase, net);
const keys = new Map();
for (const c of [0, 1]) for (let i = 0; i < 5; i++) { const k = W.deriveAddress(m, net, c, i); keys.set(W.hex(k.scriptPubKey), k); }
const scan = JSON.parse(scanJson);
const utxos = scan.unspents.map((u) => ({ txid: u.txid, vout: u.vout, value: BigInt(Math.round(u.amount * 1e8)), key: keys.get(u.scriptPubKey) }));
const to = W.decodeAddress(net, toAddr);
const p = W.buildPayment({ utxos, to, amount: W.parseAmount(amount), feeRate: 10, changeKey: W.deriveAddress(m, net, 1, 0) });
const s = W.signTx(p.tx);
console.log(JSON.stringify({ hex: s.hex, txid: s.txid, vsize: s.vsize, fee: p.fee.toString(), change: p.change.toString() }));
