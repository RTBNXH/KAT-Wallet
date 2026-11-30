// KAT Wallet web app v1 — REGTEST ONLY.
// Non-custodial: the mnemonic is generated here, encrypted with the user's
// password (PBKDF2 600k + AES-256-GCM, see src/core.js) and stored in
// localStorage as ciphertext. It is NEVER sent anywhere, NEVER logged, and
// the seed only exists in memory while unlocked. All chain reads go through
// the local dev bridge (127.0.0.1:8787) — no server, no analytics, no tracking.
import { Buffer } from 'buffer';
globalThis.Buffer = Buffer; // bitcoinjs-lib needs Buffer in the browser
import {
  NETWORKS, generateMnemonic, validateMnemonic, mnemonicToSeed,
  deriveTaproot, isValidAddress, encryptSeed, decryptSeed,
  buildSignedTx, decodeTx, selectSpendableUtxos, outpointKey,
} from '../src/core.js';

const BRIDGE = 'http://127.0.0.1:8787';
const VAULT_KEY = 'kat-wallet-vault-v1';
const FEE_SAT = 1000;
const SCAN_RECEIVE = 5; // receive indices scanned for balances/UTXOs
const SCAN_CHANGE = 2;  // change indices scanned

const $ = (id) => document.getElementById(id);
const msg = $('msg');
function showErr(t) { msg.innerHTML = `<div class="err">${escapeHtml(t)}</div>`; }
function showOk(t) { msg.innerHTML = `<div class="ok">${escapeHtml(t)}</div>`; }
function clearMsg() { msg.innerHTML = ''; }
function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
const fmt = (sats) => (sats / 1e8).toFixed(8).replace(/0+$/, '').replace(/\.$/, '') || '0';

let mnemonic = null; // in-memory only while unlocked; cleared on lock
let seed = null;
let sendChain = 'kat';
let recvChain = 'kat';
let recvIndex = { kat: 0, btc: 0 };
let pendingSend = null;

async function bridge(path, body) {
  const res = await fetch(BRIDGE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const j = await res.json();
  if (j.error) throw new Error(`Bridge ${path}: ${j.error}`);
  return j;
}
const net = (chain) => (chain === 'kat' ? NETWORKS.katRegtest : NETWORKS.btcRegtest);

// ------------------------------------------------------------- screens
function showScreen(name) {
  for (const s of ['setup', 'unlock', 'main']) $('screen-' + s).classList.toggle('hidden', s !== name);
  clearMsg();
}
function hasVault() { try { return !!localStorage.getItem(VAULT_KEY); } catch { return false; } }
function lock() {
  mnemonic = null; seed = null; pendingSend = null;
  $('unlock-pass').value = '';
  showScreen('unlock');
}

// ------------------------------------------------------------- setup
let draftMnemonic = null;
$('btn-create').onclick = () => { $('create-box').classList.remove('hidden'); $('restore-box').classList.add('hidden'); };
$('btn-restore').onclick = () => { $('restore-box').classList.remove('hidden'); $('create-box').classList.add('hidden'); };
$('wrote-down').onchange = (e) => { $('btn-finish-create').disabled = !e.target.checked; };

$('btn-gen').onclick = async () => {
  clearMsg();
  const p1 = $('create-pass').value, p2 = $('create-pass2').value;
  if (!p1 || p1.length < 8) return showErr('Choose a password of at least 8 characters.');
  if (p1 !== p2) return showErr('The two passwords do not match.');
  draftMnemonic = generateMnemonic();
  $('words').innerHTML = draftMnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
  $('words-box').classList.remove('hidden');
  $('btn-finish-create').disabled = !$('wrote-down').checked;
};

$('btn-finish-create').onclick = async () => {
  clearMsg();
  try {
    const pass = $('create-pass').value;
    // Vault the ENCRYPTED mnemonic (not the seed): the words must be
    // showable again after a later unlock, and the seed re-derives from them.
    const blob = await encryptSeed(new TextEncoder().encode(draftMnemonic), pass);
    localStorage.setItem(VAULT_KEY, blob);
    mnemonic = draftMnemonic; draftMnemonic = null; seed = mnemonicToSeed(mnemonic);
    $('create-pass').value = ''; $('create-pass2').value = '';
    enterMain();
    showOk('Wallet created. Your 12 words are locked on this device with your password.');
  } catch (e) { showErr('Could not create wallet: ' + e.message); }
};

$('btn-do-restore').onclick = async () => {
  clearMsg();
  const phrase = $('restore-phrase').value.trim().toLowerCase().replace(/\s+/g, ' ');
  const pass = $('restore-pass').value;
  if (!validateMnemonic(phrase)) return showErr('Those words are not a valid 12-word phrase. Check the spelling and order.');
  if (!pass || pass.length < 8) return showErr('Choose a password of at least 8 characters.');
  try {
    const blob = await encryptSeed(new TextEncoder().encode(phrase), pass);
    localStorage.setItem(VAULT_KEY, blob);
    mnemonic = phrase; seed = mnemonicToSeed(mnemonic);
    $('restore-phrase').value = ''; $('restore-pass').value = '';
    enterMain();
    showOk('Wallet restored.');
  } catch (e) { showErr('Could not restore wallet: ' + e.message); }
};

// ------------------------------------------------------------- unlock / wipe
$('btn-unlock').onclick = async () => {
  clearMsg();
  const pass = $('unlock-pass').value;
  try {
    const pt = await decryptSeed(localStorage.getItem(VAULT_KEY), pass);
    mnemonic = new TextDecoder().decode(pt);
    if (!validateMnemonic(mnemonic)) throw new Error('Vault contents are not a valid phrase.');
    seed = mnemonicToSeed(mnemonic);
    $('unlock-pass').value = '';
    enterMain();
  } catch (e) { showErr('Wrong password, or the vault is damaged. (' + e.message + ')'); }
};
$('unlock-pass').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('btn-unlock').click(); });

async function wipeWallet() {
  if (!confirm('Forget this wallet on THIS device? The encrypted vault is deleted. You can only get the wallet back with your 12 words.')) return;
  if (!confirm('Are you sure? Without the 12 words there is no way back.')) return;
  localStorage.removeItem(VAULT_KEY);
  lock();
  showScreen('setup');
  showOk('Wallet forgotten on this device. Your 12 words still restore it anywhere.');
}
$('btn-wipe-from-lock').onclick = wipeWallet;
$('btn-wipe').onclick = wipeWallet;
$('btn-lock').onclick = () => { lock(); showOk('Wallet locked.'); };

// ------------------------------------------------------------- main screen
function enterMain() {
  showScreen('main');
  showRecvAddr(); // pure derivation — show it immediately, don't wait on the node
  refreshAll();
}

function setTab(name) {
  for (const t of ['receive', 'send', 'history', 'runes']) {
    $('tab-' + t).classList.toggle('on', t === name);
    $('pane-' + t).classList.toggle('hidden', t !== name);
  }
  if (name === 'history') refreshHistory();
  if (name === 'runes') refreshRunes();
}
for (const t of ['receive', 'send', 'history', 'runes']) $('tab-' + t).onclick = () => setTab(t);

function setChain(kind, chain) {
  if (kind === 'send') { sendChain = chain; $('send-kat').classList.toggle('on', chain === 'kat'); $('send-btc').classList.toggle('on', chain === 'btc'); }
  else { recvChain = chain; $('recv-kat').classList.toggle('on', chain === 'kat'); $('recv-btc').classList.toggle('on', chain === 'btc'); showRecvAddr(); }
}
$('send-kat').onclick = () => setChain('send', 'kat');
$('send-btc').onclick = () => setChain('send', 'btc');
$('recv-kat').onclick = () => setChain('recv', 'kat');
$('recv-btc').onclick = () => setChain('recv', 'btc');

function scanAddresses(chain) {
  // [{ address, derivation }] for receive[0..4] + change[0..1]
  const out = [];
  for (let i = 0; i < SCAN_RECEIVE; i++) {
    const d = { account: 0, change: 0, index: i };
    out.push({ address: deriveTaproot(seed, net(chain), d).address, derivation: d });
  }
  for (let i = 0; i < SCAN_CHANGE; i++) {
    const d = { account: 0, change: 1, index: i };
    out.push({ address: deriveTaproot(seed, net(chain), d).address, derivation: d });
  }
  return out;
}

async function refreshBalances() {
  for (const chain of ['kat', 'btc']) {
    let total = 0; let failed = 0;
    for (const a of scanAddresses(chain)) {
      try { total += (await bridge('/api/balance', { chain, address: a.address })).confirmedSat; }
      catch { failed++; }
    }
    // Never display a partial sum: if any address check failed, keep the
    // old balance on screen and say so instead of showing a wrong number.
    if (failed) {
      $('sync-note').textContent = `Balance may be incomplete — ${failed} address check(s) failed on ${chain.toUpperCase()}. Tap Refresh to retry.`;
      continue;
    }
    $('bal-' + chain).textContent = fmt(total);
  }
}

async function refreshNodeStatus() {
  try {
    const st = await bridge('/api/status', {});
    const lines = [];
    for (const chain of ['kat', 'btc']) {
      const s = st[chain];
      lines.push(`${chain.toUpperCase()}: ${s.ok ? `height ${s.height} · ${s.chain} · ${String(s.bestblockhash).slice(0, 12)}…` : 'UNREACHABLE — ' + s.error}`);
    }
    $('node-status').textContent = lines.join('\n');
  } catch (e) { $('node-status').textContent = 'Bridge unreachable — is node src/bridge.js running? (' + e.message + ')'; }
}

function showRecvAddr() {
  const addr = deriveTaproot(seed, net(recvChain), { account: 0, change: 0, index: recvIndex[recvChain] }).address;
  $('recv-addr').textContent = addr;
}
$('btn-copy-addr').onclick = async () => {
  try { await navigator.clipboard.writeText($('recv-addr').textContent); showOk('Address copied.'); } catch { showErr('Copy failed — long-press the address to copy it.'); }
};
$('btn-new-addr').onclick = () => { recvIndex[recvChain]++; showRecvAddr(); };

async function refreshHistory() {
  const list = $('history-list');
  list.innerHTML = '<p class="sub">Loading…</p>';
  try {
    const all = [];
    for (const chain of ['kat', 'btc']) {
      // Watch ALL scanned addresses (receive + change): a send's inputs live
      // at receive[1+]/change, and a single-address watch would miss it.
      const addrs = scanAddresses(chain).map((a) => a.address);
      const h = await bridge('/api/history', { chain, addresses: addrs });
      for (const t of h.transactions) all.push({ ...t, chain });
    }
    all.sort((a, b) => (b.time || 0) - (a.time || 0));
    if (!all.length) { list.innerHTML = '<p class="sub">No transactions yet.</p>'; return; }
    // Show the 50 most recent by time. (Regtest mocktime is not monotonic
    // across runs, so a just-made send can rank below 20 by `time` — 20 was
    // too small a window and hid it. On a real chain, times are monotonic.)
    list.innerHTML = all.slice(0, 50).map((t) => {
      const isIn = t.category === 'receive' || (t.amountSat > 0 && t.category !== 'send');
      const amt = fmt(Math.abs(t.amountSat));
      // KAT rows carry the token logo; BTC rows have no logo asset.
      const icon = t.chain === 'kat' ? '<img class="logo-inline" src="../assets/kat-emblem.png" alt="KAT"> ' : '';
      return `<div class="tx"><div class="amt ${isIn ? 'in' : 'out'}">${icon}${isIn ? '+' : '−'}${amt} ${t.chain.toUpperCase()}</div><div class="mono">${escapeHtml(t.txid)}</div><div class="sub">${escapeHtml(t.category)} · ${t.confirmations ?? 0} confirmations${t.time ? ' · ' + new Date(t.time * 1000).toLocaleString() : ''}</div></div>`;
    }).join('');
  } catch (e) { list.innerHTML = `<p class="sub">History unavailable: ${escapeHtml(e.message)}</p>`; }
}

// ------------------------------------------------------------- runes
async function refreshRunes() {
  const list = $('runes-list');
  list.innerHTML = '<p class="sub">Loading…</p>';
  try {
    const addrs = scanAddresses('kat').map((a) => a.address);
    const r = await bridge('/api/runes', { chain: 'kat', addresses: addrs });
    if (!r.connected) {
      list.innerHTML = `<div class="note"><b>Not connected yet.</b> ${escapeHtml(r.reason || 'ord index not connected.')} Rune balances need the ord index — this tab shows nothing until it is live. No balance here is real until then, and none is invented.</div>`;
      return;
    }
    let html = '';
    if (r.runes.length) {
      html += r.runes.map((x) => `<div class="tx"><div class="amt in"><img class="logo-inline" src="../assets/kat-emblem.png" alt="KAT"> ${escapeHtml(x.amount)} ${escapeHtml(x.symbol || '')} ${escapeHtml(x.name)}</div><div class="sub">KAT rune · from the local ord index</div></div>`).join('');
    } else {
      html += '<p class="sub">No runes in this wallet yet.</p>';
    }
    if (r.inscriptions.length) {
      html += '<h3>Inscriptions</h3>' + r.inscriptions.map((ins) => `<div class="tx"><div class="mono">${escapeHtml(ins.id)}</div><div class="sub">at ${escapeHtml(ins.address)}</div></div>`).join('');
    }
    html += '<p class="sub">Locked: the outputs holding these Runes and inscriptions are protected — ordinary sends never spend them. Move a Rune with a split (Runestone) transfer, never as a normal input.</p>';
    list.innerHTML = html;
  } catch (e) { list.innerHTML = `<p class="sub">Runes unavailable: ${escapeHtml(e.message)}</p>`; }
}

// ------------------------------------------------------------- send
$('btn-review-send').onclick = async () => {
  clearMsg(); $('send-result').innerHTML = '';
  const to = $('send-to').value.trim();
  const amount = parseFloat($('send-amount').value);
  if (!isValidAddress(to, net(sendChain))) return showErr('That address is not valid for ' + sendChain.toUpperCase() + ' regtest.');
  if (!amount || amount <= 0) return showErr('Enter an amount greater than 0.');
  try {
    const res = await bridge('/api/utxos', { chain: sendChain, addresses: scanAddresses(sendChain) });
    // Coin control: on KAT the bridge tells us which UTXOs hold an
    // inscription or Rune (from the local ord index). If the index is
    // unreachable the protection state is UNKNOWN — the send is blocked
    // rather than risking a Rune/inscription as an ordinary input.
    if (sendChain === 'kat' && !res.protectedKnown) {
      return showErr('Cannot verify which UTXOs hold Runes or inscriptions — the ord index is unreachable (' + (res.protectedReason || 'unknown') + '). Send blocked to protect them. Start the ord server and try again.');
    }
    const protectedSet = new Set((res.utxos || []).filter((u) => u.protected).map((u) => outpointKey(u.txid, u.vout)));
    const amountSat = Math.round(amount * 1e8);
    const spendable = selectSpendableUtxos(res.utxos, amountSat, FEE_SAT, protectedSet);
    const hex = buildSignedTx({ network: net(sendChain), seed, utxos: spendable, toAddress: to, amountSat, feeSat: FEE_SAT, protectedOutpoints: protectedSet });
    const decoded = decodeTx(hex);
    pendingSend = { hex, chain: sendChain };
    const lockedNote = protectedSet.size ? `\nProtected (locked, never spent): ${protectedSet.size} UTXO(s) holding a Rune or inscription` : '';
    $('send-summary').textContent =
      `Send ${fmt(amountSat)} ${sendChain.toUpperCase()} to ${to}\nFee ${fmt(FEE_SAT)} ${sendChain.toUpperCase()}\nInputs: ${decoded.inputs} · Outputs: ${decoded.outputs}${lockedNote}\nTx size: ${hex.length / 2} bytes (signed on this device)`;
    $('send-review').classList.remove('hidden');
  } catch (e) { showErr('Cannot build this send: ' + e.message); }
};
$('btn-cancel-send').onclick = () => { pendingSend = null; $('send-review').classList.add('hidden'); };

$('btn-confirm-send').onclick = async () => {
  if (!pendingSend) return;
  clearMsg();
  try {
    const r = await bridge('/api/broadcast', { chain: pendingSend.chain, hex: pendingSend.hex });
    $('send-result').innerHTML = `<div class="ok">Sent. Transaction ID:<br><span class="mono">${escapeHtml(r.txid)}</span><br><span class="sub">It confirms when the next regtest block is mined.</span></div>`;
    $('send-review').classList.add('hidden');
    $('send-to').value = ''; $('send-amount').value = '';
    pendingSend = null;
    await refreshBalances();
  } catch (e) { showErr('Broadcast failed: ' + e.message); }
};

$('btn-refresh').onclick = () => refreshAll();
$('btn-refresh-history').onclick = () => refreshHistory();
$('btn-refresh-runes').onclick = () => refreshRunes();
$('btn-kat-details').onclick = () => { $('kat-details').classList.toggle('hidden'); };
async function refreshAll() { await refreshBalances(); await refreshNodeStatus(); await refreshRunes(); showRecvAddr(); }

// ------------------------------------------------------------- advanced
$('contributor-toggle').onchange = (e) => {
  if (e.target.checked) {
    e.target.checked = false; // not implemented yet — never pretend it is on
    showOk('Contributor mode is not built yet. The switch stays off until the node feature lands.');
  }
};
$('btn-show-seed').onclick = () => {
  $('seed-words').innerHTML = mnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
  $('seed-box').classList.remove('hidden');
};
$('btn-hide-seed').onclick = () => { $('seed-box').classList.add('hidden'); $('seed-words').innerHTML = ''; };

// ------------------------------------------------------------- boot
if (hasVault()) showScreen('unlock');
else showScreen('setup');
