// Prints descriptors and the first addresses for a fixed test phrase (regtest).
import * as W from '../src/core.js';
const phrase = process.argv[2];
const net = W.NETWORKS[process.argv[3] || 'regtest'];
const m = W.masterFromMnemonic(phrase, net);
const out = { descriptors: W.exportDescriptors(m, net), receive: [], change: [] };
for (let i = 0; i < 3; i++) out.receive.push(W.deriveAddress(m, net, 0, i).address);
out.change.push(W.deriveAddress(m, net, 1, 0).address);
console.log(JSON.stringify(out, null, 1));
