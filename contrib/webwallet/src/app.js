// AURA Web Wallet: user interface. Keys stay in this browser; the server only
// looks up coins for public addresses and relays transactions signed here.

import * as W from './core.js';
import * as V from './vault.js';
import { encodeQR } from 'qr';

const $ = (id) => document.getElementById(id);
const show = (id) => { document.querySelectorAll('section.screen').forEach((s) => { s.hidden = s.id !== id; }); window.scrollTo(0, 0); };
const setText = (id, t) => { $(id).textContent = t; };
const err = (id, e) => { $(id).textContent = e ? (e.message || String(e)) : ''; };
const GAP = 20;
const AUTO_LOCK_MS = 5 * 60 * 1000;

let API = '';           // '' = same server as the page
let net = null;         // W.NETWORKS entry
let session = null;     // { master, keys: Map(spkHex -> key), recv: [], change: [] } while unlocked
let state = {};         // { recvIndex, changeIndex, pending: [{txid, spent: ['txid:vout'], time}] }
let coins = [];         // last coin list from the server
let tip = 0;
let lastActivity = Date.now();

// ---------------------------------------------------------------- server
async function api(path, body) {
  const opt = body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {};
  const r = await fetch(API + path, { ...opt, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' });
  let j = null;
  try { j = await r.json(); } catch { /* fall through */ }
  if (!r.ok) throw new Error((j && j.error) || `The server answered ${r.status}.`);
  return j;
}

async function connect() {
  if (location.protocol === 'file:') {
    API = (localStorage.getItem('aura-web-wallet:server') || '').replace(/\/+$/, '');
    if (!API) { show('s-server'); return false; }
  }
  if (location.protocol === 'http:' && !/^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname)) {
    $('insecure').hidden = false; // never type a recovery phrase into a page without HTTPS
  }
  const info = await api('/api/wallet/info');
  net = W.NETWORKS[info.network];
  if (!net) throw new Error('Unknown network from the server.');
  tip = info.height;
  document.querySelectorAll('.unit').forEach((e) => { e.textContent = net.unit; });
  setText('netname', net.name === 'mainnet' ? '' : net.name.toUpperCase() + ' (coins have no value)');
  return true;
}

// ---------------------------------------------------------------- keys
function keyAt(change, i) {
  const list = change ? session.change : session.recv;
  while (list.length <= i) {
    const k = W.deriveAddress(session.master, net, change, list.length);
    list.push(k);
    session.keys.set(W.hex(k.scriptPubKey), k);
  }
  return list[i];
}

function lock() {
  if (session) {
    for (const k of session.keys.values()) W.wipe(k.seed);
    session.master.wipePrivateData();
  }
  session = null; coins = [];
  $('send-to').value = ''; $('send-amount').value = '';
  if (net && V.hasVault(net.name)) show('s-unlock'); else show('s-welcome');
}

function startSession(secret) {
  session = { master: W.masterFromMnemonic(secret.mnemonic, net, secret.passphrase || ''), keys: new Map(), recv: [], change: [] };
  state = V.loadState(net.name);
  state.recvIndex ??= 0; state.changeIndex ??= 0; state.pending ??= [];
  lastActivity = Date.now();
  showMain();
}

// ---------------------------------------------------------------- main screen
function showMain() {
  show('s-main');
  renderReceive();
  refresh();
}

function renderReceive() {
  const k = keyAt(0, state.recvIndex);
  setText('recv-addr', k.address);
  $('recv-qr').innerHTML = encodeQR(k.address.toUpperCase(), 'svg', { ecc: 'medium', border: 2 });
}

async function refresh() {
  if (!session) return;
  err('main-err');
  $('refresh').disabled = true;
  try {
    for (let i = 0; i <= state.recvIndex + GAP; i++) keyAt(0, i);
    for (let i = 0; i <= state.changeIndex + GAP; i++) keyAt(1, i);
    const all = [...session.recv, ...session.change].map((k) => k.address);
    const found = [];
    for (let i = 0; i < all.length; i += 60) {
      const r = await api('/api/wallet/utxos?a=' + all.slice(i, i + 60).join(','));
      tip = r.height; found.push(...r.coins);
    }
    // Only coins whose script really is one of ours (never trust the server's labels).
    coins = found.filter((c) => session.keys.has(c.scriptPubKey.toLowerCase()))
      .map((c) => ({ ...c, value: BigInt(c.sats), key: session.keys.get(c.scriptPubKey.toLowerCase()) }));
    // Move the address counters past any address that holds coins (restores, other devices).
    let moved = false;
    for (const c of coins) {
      const k = c.key;
      if (k.change === 0 && k.index >= state.recvIndex) { state.recvIndex = k.index + 1; moved = true; }
      if (k.change === 1 && k.index >= state.changeIndex) { state.changeIndex = k.index + 1; moved = true; }
    }
    // Forget pending payments once confirmed or after a day.
    const now = Date.now();
    const still = [];
    for (const p of state.pending) {
      if (now - p.time > 86400000) continue;
      try { const t = await api('/api/wallet/tx/' + p.txid); if (t.confirmations > 0) continue; } catch { /* keep */ }
      still.push(p);
    }
    state.pending = still;
    V.saveState(net.name, state);
    if (moved) { renderReceive(); return refresh(); }
    renderBalance();
  } catch (e) {
    err('main-err', new Error('Could not reach the AURA server: ' + e.message));
  } finally {
    $('refresh').disabled = false;
  }
}

function spentByPending() { return new Set(state.pending.flatMap((p) => p.spent)); }
function spendable() {
  const spent = spentByPending();
  return coins.filter((c) => c.spendable && !spent.has(`${c.txid}:${c.vout}`));
}

function renderBalance() {
  const spent = spentByPending();
  const live = coins.filter((c) => !spent.has(`${c.txid}:${c.vout}`));
  const sum = (a) => a.reduce((s, c) => s + c.value, 0n);
  setText('bal', W.formatAmount(sum(live.filter((c) => c.spendable))));
  const immature = sum(live.filter((c) => !c.spendable));
  setText('bal-immature', immature > 0n ? `+ ${W.formatAmount(immature)} ${net.unit} from mining, spendable once it matures` : '');
  setText('bal-height', `Block ${tip}`);
  const list = $('pending'); list.textContent = '';
  for (const p of state.pending) {
    const li = document.createElement('li');
    const back = BigInt(p.change || '0');
    li.textContent = `Sent ${W.formatAmount(BigInt(p.amount))} ${net.unit}, waiting for a block (${p.txid.slice(0, 16)}…)` +
      (back > 0n ? `. ${W.formatAmount(back)} ${net.unit} change comes back to you with it.` : '');
    list.appendChild(li);
  }
}

// ---------------------------------------------------------------- send
let draft = null;
async function reviewSend() {
  err('send-err'); draft = null;
  try {
    const to = W.decodeAddress(net, $('send-to').value);
    if (session.keys.has(W.hex(to.scriptPubKey))) {
      if (!confirm('This is one of your own addresses. Send to yourself anyway?')) return;
    }
    const amount = W.parseAmount($('send-amount').value);
    const fee = await api('/api/wallet/fee');
    const changeKey = keyAt(1, state.changeIndex);
    const p = W.buildPayment({ utxos: spendable(), to, amount, feeRate: fee.sat_per_vb, changeKey, subtractFee: $('send-subfee').checked });
    if (p.fee > W.COIN / 10n) throw new Error('The network fee would be over 0.1 AURA. Something is wrong; nothing was sent.');
    draft = { ...p, to: $('send-to').value.trim().toLowerCase() };
    setText('rv-to', draft.to);
    setText('rv-amount', W.formatAmount(draft.amount));
    setText('rv-fee', W.formatAmount(draft.fee));
    setText('rv-total', W.formatAmount(draft.amount + draft.fee));
    $('rv-pass').value = '';
    show('s-review');
  } catch (e) { err('send-err', e); }
}

async function confirmSend() {
  err('review-err');
  if (!draft) return;
  $('rv-send').disabled = true;
  try {
    // Ask for the password again before money leaves the wallet.
    await V.openVault(net.name, $('rv-pass').value);
    $('rv-pass').value = '';
    const signed = W.signTx(draft.tx);
    const r = await api('/api/wallet/broadcast', { hex: signed.hex });
    if (r.txid !== signed.txid) throw new Error('The server answered with a different transaction id.');
    state.pending.push({ txid: r.txid, amount: draft.amount.toString(), change: draft.change.toString(), time: Date.now(),
      spent: draft.tx.inputs.map((i) => `${i.txid}:${i.vout}`) });
    if (draft.change > 0n) state.changeIndex += 1;
    V.saveState(net.name, state);
    setText('sent-txid', r.txid);
    draft = null;
    $('send-to').value = ''; $('send-amount').value = '';
    show('s-sent');
  } catch (e) {
    err('review-err', e);
  } finally {
    $('rv-send').disabled = false;
  }
}

// ---------------------------------------------------------------- create / restore
let newWords = null;
function startCreate() {
  newWords = W.newMnemonic();
  const ol = $('words'); ol.textContent = '';
  newWords.split(' ').forEach((w) => { const li = document.createElement('li'); li.textContent = w; ol.appendChild(li); });
  show('s-create');
}
let quiz = [];
function startQuiz() {
  const idx = new Set();
  while (idx.size < 3) idx.add(crypto.getRandomValues(new Uint32Array(1))[0] % 24);
  quiz = [...idx].sort((a, b) => a - b);
  quiz.forEach((n, j) => { setText(`q${j}-label`, `Word ${n + 1}`); $(`q${j}`).value = ''; });
  $('words').textContent = '';
  show('s-quiz');
}
function checkQuiz() {
  const words = newWords.split(' ');
  const ok = quiz.every((n, j) => $(`q${j}`).value.trim().toLowerCase() === words[n]);
  if (!ok) { err('quiz-err', new Error('One of the words does not match. Go back and check your paper.')); return; }
  err('quiz-err');
  pendingSecret = { mnemonic: newWords, passphrase: '' };
  newWords = null;
  show('s-password');
}
let pendingSecret = null;
function restore() {
  err('restore-err');
  const m = W.normalizeMnemonic($('restore-words').value);
  if (m.split(' ').length !== 24 && m.split(' ').length !== 12) { err('restore-err', new Error('Type all 24 words, separated by spaces.')); return; }
  if (!W.isValidMnemonic(m)) { err('restore-err', new Error('These words are not a valid recovery phrase. Check each word and the order.')); return; }
  pendingSecret = { mnemonic: m, passphrase: '' };
  $('restore-words').value = '';
  show('s-password');
}
function passwordProblem(p) {
  if (p.length < 12) return 'Use at least 12 characters. A few random words make a strong, memorable password.';
  if (/^(.)\1+$/.test(p) || /^(?:0123|1234|abcd|password|qwerty)/i.test(p)) return 'That password is too easy to guess.';
  return null;
}
async function savePassword() {
  err('pw-err');
  const p1 = $('pw1').value; const p2 = $('pw2').value;
  const bad = passwordProblem(p1);
  if (bad) { err('pw-err', new Error(bad)); return; }
  if (p1 !== p2) { err('pw-err', new Error('The two passwords are different.')); return; }
  $('pw-save').disabled = true;
  try {
    await V.saveVault(net.name, p1, pendingSecret, (x) => setText('pw-progress', `Protecting your wallet… ${Math.round(x * 100)}%`));
    $('pw1').value = ''; $('pw2').value = ''; setText('pw-progress', '');
    const s = pendingSecret; pendingSecret = null;
    state = { recvIndex: 0, changeIndex: 0, pending: [] };
    V.saveState(net.name, state);
    startSession(s);
  } catch (e) { err('pw-err', e); } finally { $('pw-save').disabled = false; }
}
async function unlock() {
  err('unlock-err');
  $('unlock-btn').disabled = true;
  try {
    const s = await V.openVault(net.name, $('unlock-pw').value, (x) => setText('unlock-progress', `Unlocking… ${Math.round(x * 100)}%`));
    $('unlock-pw').value = ''; setText('unlock-progress', '');
    startSession(s);
  } catch (e) { setText('unlock-progress', ''); err('unlock-err', e); } finally { $('unlock-btn').disabled = false; }
}

// ---------------------------------------------------------------- settings
async function revealWords() {
  err('set-err');
  try {
    const s = await V.openVault(net.name, $('set-pw').value);
    $('set-pw').value = '';
    setText('set-out', s.mnemonic);
    $('set-out-box').hidden = false;
    setTimeout(() => { setText('set-out', ''); $('set-out-box').hidden = true; }, 60000);
  } catch (e) { err('set-err', e); }
}
async function exportDescriptors() {
  err('set-err');
  try {
    await V.openVault(net.name, $('set-pw').value);
    $('set-pw').value = '';
    const d = W.exportDescriptors(session.master, net);
    const ts = 'now';
    const cmd = `importdescriptors '[{"desc":"${d[0]}","timestamp":"${ts}","active":true,"internal":false},{"desc":"${d[1]}","timestamp":"${ts}","active":true,"internal":true}]'`;
    setText('set-out', 'In AURA Wallet: File > Create Wallet (tick "Blank wallet"), then Window > Console, choose that wallet, and paste this line. It contains your private key: never show it to anyone.\n\n' + cmd + '\n\nThen run: rescanblockchain');
    $('set-out-box').hidden = false;
    setTimeout(() => { setText('set-out', ''); $('set-out-box').hidden = true; }, 120000);
  } catch (e) { err('set-err', e); }
}
function forget() {
  if (!confirm('Remove this wallet from this browser? You can only get it back with your 24 words. Make sure you have them.')) return;
  V.deleteVault(net.name);
  lock();
}

// ---------------------------------------------------------------- wiring
function wire() {
  const on = (id, f) => $(id).addEventListener('click', f);
  on('retry', () => location.reload());
  on('go-create', startCreate);
  on('go-restore', () => show('s-restore'));
  on('create-next', startQuiz);
  on('quiz-back', startCreate);
  on('quiz-next', checkQuiz);
  on('restore-next', restore);
  on('pw-save', savePassword);
  on('unlock-btn', unlock);
  $('unlock-pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') unlock(); });
  on('refresh', refresh);
  on('copy-addr', async () => { await navigator.clipboard.writeText($('recv-addr').textContent); setText('copy-addr', 'Copied'); setTimeout(() => setText('copy-addr', 'Copy'), 1500); });
  on('new-addr', () => { state.recvIndex += 1; V.saveState(net.name, state); renderReceive(); });
  on('send-review', reviewSend);
  on('rv-cancel', () => { draft = null; showMain(); });
  on('rv-send', confirmSend);
  on('sent-done', showMain);
  on('lock', lock);
  on('go-settings', () => { $('set-out-box').hidden = true; show('s-settings'); });
  on('set-back', showMain);
  on('set-reveal', revealWords);
  on('set-export', exportDescriptors);
  on('set-forget', forget);
  on('server-save', async () => {
    const u = $('server-url').value.trim().replace(/\/+$/, '');
    if (!/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(u)) { err('server-err', new Error('Enter an https:// address, like https://explorer.example.org')); return; }
    localStorage.setItem('aura-web-wallet:server', u);
    boot();
  });
  ['click', 'keydown', 'pointermove'].forEach((ev) => document.addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true }));
  setInterval(() => { if (session && Date.now() - lastActivity > AUTO_LOCK_MS) lock(); }, 10000);
  setInterval(() => { if (session && !document.hidden && $('s-main').hidden === false) refresh(); }, 60000);
}

async function boot() {
  if (!W.selfTest()) { show('s-broken'); return; }
  try {
    if (!(await connect())) return;
    lock();
  } catch (e) {
    err('boot-err', new Error('Could not reach the AURA server: ' + e.message));
    show('s-offline');
  }
}

wire();
boot();
