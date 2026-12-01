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
  deriveTaproot, getChangeAddress, isValidAddress, encryptSeed, decryptSeed,
  verifyTxAgainstIntent, estimateFeeSat,
  buildPsbt, signPsbt, validatePsbt, finalizePsbt,
  pickBackupCheckPositions, checkBackupAnswers, shuffledCopy,
  checkProtectionGate, findUsedAddresses,
  selectSpendableUtxos, outpointKey,
} from '../src/core.js';

const BRIDGE = 'http://127.0.0.1:8787';
const VAULT_KEY = 'kat-wallet-vault-v1';
// RTW-05: plaintext address-usage state (see loadAddrState). localStorage
// holds ONLY the encrypted vault plus these usage indices — never keys.
const ADDR_STATE_KEY = 'kat-wallet-addr-state-v1';
// RTW-07: no more fixed fee — the fee is estimated per send from the
// node's fee rate and the transaction's size (see getFeeSatForSend).
const FEE_RATE_FALLBACK_SAT_VB = 2;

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
// RTW-05: last-used receive index + next change index per chain, restored
// from plaintext localStorage state (usage indices only — no keys).
function loadAddrState() {
  try { return JSON.parse(localStorage.getItem(ADDR_STATE_KEY) || '{}'); } catch { return {}; }
}
function saveAddrState(state) {
  try { localStorage.setItem(ADDR_STATE_KEY, JSON.stringify(state)); } catch { /* storage unavailable — indices stay in memory */ }
}
let addrState = loadAddrState();
let recvIndex = { kat: addrState.kat?.recv ?? 0, btc: addrState.btc?.recv ?? 0 };
let nextChangeIndex = { kat: addrState.kat?.nextChange ?? 0, btc: addrState.btc?.nextChange ?? 0 };
function persistAddrState() {
  addrState = {
    kat: { recv: recvIndex.kat, nextChange: nextChangeIndex.kat },
    btc: { recv: recvIndex.btc, nextChange: nextChangeIndex.btc },
  };
  saveAddrState(addrState);
}
let pendingSend = null;

// RTW-04: per-launch bridge token. Prompted once per session, kept in
// memory only — never written to localStorage or disk. The test harness
// injects it via window.__BRIDGE_TOKEN__ (dev/test only).
let bridgeToken = null;
function getBridgeToken() {
  if (bridgeToken) return bridgeToken;
  if (typeof window !== 'undefined' && window.__BRIDGE_TOKEN__) {
    bridgeToken = String(window.__BRIDGE_TOKEN__);
    return bridgeToken;
  }
  return null;
}
function promptBridgeToken() {
  try {
    const t = window.prompt('Bridge token (printed in the bridge console when it started):');
    if (t && t.trim()) bridgeToken = t.trim();
  } catch { /* prompt unavailable (e.g. jsdom) — the test hook above is the way in */ }
  return bridgeToken;
}

async function bridge(path, body) {
  if (!getBridgeToken()) promptBridgeToken();
  const headers = { 'Content-Type': 'application/json' };
  if (bridgeToken) headers['X-Bridge-Token'] = bridgeToken;
  const res = await fetch(BRIDGE + path, { method: 'POST', headers, body: JSON.stringify(body) });
  if (res.status === 401) {
    bridgeToken = null; // rejected token is dropped — the next call re-prompts
    throw new Error('Bridge token rejected — restart the bridge and paste the new token from its console.');
  }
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

// RTW-01: clear every trace of the recovery phrase and send state from the
// DOM and from memory. Called on lock, wipe, logout, and account
// transitions — hiding a panel is not clearing it: the words are removed
// from innerHTML, the inputs are emptied, and the seed Buffer's bytes are
// zeroed (fill(0)) before the reference is dropped. (JS strings such as
// the mnemonic itself are immutable and cannot be zeroed — the variable is
// dropped and the value becomes garbage-collectable; that limit is inherent
// to the language, not a gap in this function.)
function clearSensitiveUI() {
  draftMnemonic = null;
  if (seed) { try { seed.fill(0); } catch { /* non-Buffer seed — drop the reference */ } }
  mnemonic = null; seed = null; pendingSend = null;
  for (const id of ['words', 'seed-words']) { const el = $(id); if (el) el.innerHTML = ''; }
  for (const id of ['restore-phrase', 'create-pass', 'create-pass2', 'restore-pass', 'unlock-pass', 'send-to', 'send-amount']) {
    const el = $(id); if (el) el.value = '';
  }
  for (const id of ['words-box', 'seed-box', 'send-review', 'create-box', 'restore-box']) {
    const el = $(id); if (el) el.classList.add('hidden');
  }
  const sr = $('send-result'); if (sr) sr.innerHTML = '';
  const ss = $('send-summary'); if (ss) ss.textContent = '';
  const wd = $('wrote-down'); if (wd) wd.checked = false;
  const fb = $('btn-finish-create'); if (fb) fb.disabled = true;
  // Backup verification (onboarding): reset the check state and clear the
  // word grid — a stale "verified" must never survive a lock/wipe.
  backupPositions = []; backupPicks = []; backupVerified = false;
  const bcw = $('backup-check-words'); if (bcw) bcw.innerHTML = '';
  const bcs = $('backup-check-status'); if (bcs) bcs.textContent = '';
  const bcp = $('backup-check-prompt'); if (bcp) bcp.textContent = '';
  const bcb = $('backup-check-box'); if (bcb) bcb.classList.add('hidden');
}
function lock() {
  clearSensitiveUI();
  showScreen('unlock');
}

// ------------------------------------------------------------- setup
let draftMnemonic = null;
// Backup verification (onboarding): the user must PROVE they recorded
// the 12 words before the wallet opens — tap 3 words, in order, from a
// shuffled grid. `backupPositions` are 0-based indices into the draft
// phrase; `backupPicks` are the words tapped so far, in tap order.
let backupPositions = [];
let backupPicks = [];
let backupVerified = false;
function updateFinishButton() {
  $('btn-finish-create').disabled = !($('wrote-down').checked && backupVerified);
}
function startBackupCheck() {
  backupPositions = pickBackupCheckPositions();
  backupPicks = [];
  backupVerified = false;
  const words = draftMnemonic.split(' ');
  $('backup-check-prompt').textContent =
    `Tap word #${backupPositions[0] + 1}, then word #${backupPositions[1] + 1}, then word #${backupPositions[2] + 1}.`;
  $('backup-check-status').textContent = '';
  $('backup-check-words').innerHTML = shuffledCopy(words)
    .map((w) => `<button type="button" class="secondary word-pick" data-word="${escapeHtml(w)}">${escapeHtml(w)}</button>`).join('');
  $('backup-check-box').classList.remove('hidden');
  updateFinishButton();
}
$('backup-check-words').addEventListener('click', (e) => {
  const btn = e.target.closest('.word-pick');
  if (!btn || backupVerified || backupPicks.length >= 3) return;
  const word = btn.getAttribute('data-word');
  backupPicks.push(word);
  btn.disabled = true;
  btn.classList.add('picked');
  $('backup-check-status').textContent = `Picked ${backupPicks.length} of 3: ${backupPicks.join(' · ')}`;
  if (backupPicks.length < 3) return;
  if (checkBackupAnswers(draftMnemonic, backupPositions, backupPicks)) {
    backupVerified = true;
    $('backup-check-status').textContent = 'Correct — those are your words, in order.';
    updateFinishButton();
  } else {
    startBackupCheck(); // fresh positions + fresh shuffle; nothing verified carries over
    // NOTE: status is set AFTER startBackupCheck — it clears the status
    // line when it re-draws, so setting it first would wipe the message.
    $('backup-check-status').textContent = 'Those were not the right words in that order — try again with a fresh set.';
  }
});
$('btn-create').onclick = () => { $('create-box').classList.remove('hidden'); $('restore-box').classList.add('hidden'); };
$('btn-restore').onclick = () => { $('restore-box').classList.remove('hidden'); $('create-box').classList.add('hidden'); };
$('wrote-down').onchange = () => { updateFinishButton(); };

$('btn-gen').onclick = async () => {
  clearMsg();
  const p1 = $('create-pass').value, p2 = $('create-pass2').value;
  if (!p1 || p1.length < 8) return showErr('Choose a password of at least 8 characters.');
  if (p1 !== p2) return showErr('The two passwords do not match.');
  draftMnemonic = generateMnemonic();
  $('words').innerHTML = draftMnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
  $('words-box').classList.remove('hidden');
  // Backup verification: the finish button stays disabled until the user
  // proves they saved the words (tap 3 in order) AND ticks the checkbox.
  startBackupCheck();
};

$('btn-finish-create').onclick = async () => {
  clearMsg();
  if (!backupVerified) return showErr('Tap the 3 words in order first — that proves you saved them.');
  try {
    const pass = $('create-pass').value;
    // Vault the ENCRYPTED mnemonic (not the seed): the words must be
    // showable again after a later unlock, and the seed re-derives from them.
    const blob = await encryptSeed(new TextEncoder().encode(draftMnemonic), pass);
    localStorage.setItem(VAULT_KEY, blob);
    mnemonic = draftMnemonic; draftMnemonic = null; seed = mnemonicToSeed(mnemonic);
    $('create-pass').value = ''; $('create-pass2').value = '';
    // RTW-01: the words were shown once for write-down — once the wallet
    // exists they must not linger in the DOM behind the setup screen.
    $('words').innerHTML = ''; $('words-box').classList.add('hidden');
    $('wrote-down').checked = false; $('btn-finish-create').disabled = true;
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
  restoreContributorToggle(); // contributor preference (off by default) + status, if on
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

// RTW-05: gap-limit discovery (BIP44, 20 consecutive empty addresses).
// Finds funds at any index, not just the first few, and restores the
// last-used receive index after a reload. Results are cached per chain for
// the session; pass force to re-scan (balances refresh does). The last-used
// receive index is persisted (plaintext usage state — see ADDR_STATE_KEY).
let discoveredCache = { kat: null, btc: null };
let discoveredInflight = { kat: null, btc: null };
async function discoverAddresses(chain, { force = false } = {}) {
  // Serialise discoveries per chain. A force refresh must NEVER join an
  // in-flight discovery started before the event it wants to see (e.g. the
  // confirm handler's refresh, started before a block was mined): joining
  // it would display the pre-mining balance and the fresh refresh would
  // never run. So a force caller waits for the in-flight one to finish,
  // then runs its OWN fresh discovery. A non-force caller may join the
  // in-flight one (it only needs cached-ish data). This also stops
  // duplicate ~45-call bursts from hitting the node at once.
  for (;;) {
    if (discoveredCache[chain] && !force) return discoveredCache[chain];
    if (discoveredInflight[chain]) {
      try { await discoveredInflight[chain]; } catch { /* fall through to a fresh attempt */ }
      if (!force && discoveredCache[chain]) return discoveredCache[chain];
      continue; // force, or no cache after a failed flight: loop and start fresh
    }
    break;
  }
  const p = (async () => {
    const res = await findUsedAddresses({
      deriveAddress: ({ change, index }) => deriveTaproot(seed, net(chain), { account: 0, change, index }).address,
      checkBalance: async (address) => (await bridge('/api/balance', { chain, address })).confirmedSat,
    });
    if (res.lastReceiveIndex >= 0) {
      recvIndex[chain] = Math.max(recvIndex[chain], res.lastReceiveIndex);
      persistAddrState();
    }
    discoveredCache[chain] = res;
    return res;
  })();
  discoveredInflight[chain] = p;
  try { return await p; }
  finally { if (discoveredInflight[chain] === p) discoveredInflight[chain] = null; }
}

async function refreshBalances() {
  for (const chain of ['kat', 'btc']) {
    // One retry per chain: a single transient bridge/node stall (observed
    // after mining, while ord indexes the new block) must not leave a
    // stale balance on screen when the next attempt succeeds.
    let d = null;
    let lastErr = null;
    for (let attempt = 0; attempt < 2 && !d; attempt++) {
      try {
        d = await discoverAddresses(chain, { force: true });
      } catch (e) {
        lastErr = e;
        if (attempt === 0) await new Promise((r) => setTimeout(r, 2000));
      }
    }
    if (!d) {
      // Never display a partial sum: if discovery failed, keep the old
      // balance on screen and say so instead of showing a wrong number.
      $('sync-note').textContent = `Balance may be incomplete — ${chain.toUpperCase()} discovery failed (${lastErr.message}). Tap Refresh to retry.`;
      continue;
    }
    const total = d.entries.reduce((s, e) => s + e.balanceSat, 0);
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
$('btn-new-addr').onclick = () => { recvIndex[recvChain]++; persistAddrState(); showRecvAddr(); };

async function refreshHistory() {
  const list = $('history-list');
  list.innerHTML = '<p class="sub">Loading…</p>';
  try {
    const all = [];
    for (const chain of ['kat', 'btc']) {
      // Watch ALL discovered addresses (receive + change): a send's inputs
      // live at receive[1+]/change, and a single-address watch would miss it.
      const addrs = (await discoverAddresses(chain)).entries.map((a) => a.address);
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
    const addrs = (await discoverAddresses('kat')).entries.map((a) => a.address);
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
// RTW-07: fee from the node's rate + the transaction's size. The bridge
// falls back to a 2 sat/vB floor when estimatesmartfee has no data
// (normal on regtest); if the bridge itself is unreachable, use the floor
// rather than refusing a send on a dev chain. The feerate fetch is raced
// against a 5 s timeout: a stalled feerate must not block a send for tens
// of seconds (observed once at ~25 s) when the documented floor exists.
async function getFeeRateSatVb(chain) {
  try {
    const r = await Promise.race([
      bridge('/api/feerate', { chain }),
      new Promise((_, reject) => setTimeout(() => reject(new Error('feerate timeout')), 5000)),
    ]);
    if (typeof r.feerateSatVb === 'number' && r.feerateSatVb > 0) return r.feerateSatVb;
  } catch { /* fall through to the floor */ }
  return FEE_RATE_FALLBACK_SAT_VB;
}

$('btn-review-send').onclick = async () => {
  clearMsg(); $('send-result').innerHTML = '';
  const to = $('send-to').value.trim();
  const amount = parseFloat($('send-amount').value);
  if (!isValidAddress(to, net(sendChain))) return showErr('That address is not valid for ' + sendChain.toUpperCase() + ' regtest.');
  if (!amount || amount <= 0) return showErr('Enter an amount greater than 0.');
  try {
    const addrs = (await discoverAddresses(sendChain)).entries;
    const res = await bridge('/api/utxos', { chain: sendChain, addresses: addrs });
    // RTW-03: the fail-closed gate applies to BOTH chains now. If asset
    // status cannot be verified the send is blocked — BTC included, since
    // a BTC UTXO can hold an Ordinal or a Rune (e.g. BAW) that an ordinary
    // spend would move or burn. No warning-and-continue path exists.
    checkProtectionGate(sendChain, res.protectedKnown, res.protectedReason);
    const protectedSet = new Set(
      (res.utxos || []).filter((u) => u.protected || u.protectionUnknown).map((u) => outpointKey(u.txid, u.vout)),
    );
    const amountSat = Math.round(amount * 1e8);
    // RTW-07: size-based fee. Selection depends on the fee and the fee
    // depends on the input count, so iterate until they agree (≤3 rounds).
    const feeRateSatVb = await getFeeRateSatVb(sendChain);
    let feeSat = estimateFeeSat({ inputs: 1, outputs: 2, feeRateSatVb });
    let spendable = [];
    for (let i = 0; i < 3; i++) {
      spendable = selectSpendableUtxos(res.utxos, amountSat, feeSat, protectedSet);
      const nextFee = estimateFeeSat({ inputs: spendable.length, outputs: 2, feeRateSatVb });
      if (nextFee === feeSat) break;
      feeSat = nextFee;
    }
    const changeIndex = nextChangeIndex[sendChain];
    // No change output exists when the inputs cover amount + fee exactly —
    // verifying against a change address then would wrongly fail.
    const expectedChangeSat = spendable.reduce((s, u) => s + u.value, 0) - amountSat - feeSat;
    const changeAddress = expectedChangeSat > 0 ? getChangeAddress(seed, net(sendChain), changeIndex) : null;
    // PSBT (BIP174) send: build the unsigned PSBT, sign it on this device
    // (Taproot key-path — the tweaked keypair, see src/core.js), validate
    // the signed PSBT (structure + signatures + fee), then finalize it
    // into the broadcastable transaction. The PSBT is the auditable
    // artefact: a counterparty or the market can inspect it before anyone
    // signs, and nothing is broadcast until validation passes.
    const built = buildPsbt({ network: net(sendChain), seed, utxos: spendable, toAddress: to, amountSat, feeSat, changeIndex, protectedOutpoints: protectedSet });
    const signed = signPsbt({ psbt: built.psbt, network: net(sendChain), seed, utxos: spendable });
    const psbtReport = validatePsbt(signed.psbt, { network: net(sendChain), protectedOutpoints: protectedSet });
    if (psbtReport.feeSat !== feeSat) throw new Error(`PSBT fee ${psbtReport.feeSat} sats does not match the estimated fee ${feeSat} sats — refusing to send`);
    if (!psbtReport.fullySigned) throw new Error(`PSBT is not fully signed (${psbtReport.unsignedInputs.length} input(s) unsigned) — refusing to send`);
    const { hex } = finalizePsbt(signed.psbt, { network: net(sendChain), protectedOutpoints: protectedSet });
    // RTW-02: verify the SIGNED transaction against the approved intent
    // and render the DECODED outputs — never the form fields alone. Any
    // mismatch throws here, before anything is shown as sendable.
    const inputValues = spendable.map((u) => u.value);
    const decoded = verifyTxAgainstIntent(hex, {
      network: net(sendChain), toAddress: to, amountSat, feeSat,
      changeAddress, inputValues,
    });
    const intent = { toAddress: to, amountSat, feeSat, changeAddress, inputValues };
    pendingSend = { hex, chain: sendChain, intent };
    const lockedNote = protectedSet.size ? `\nProtected (locked, never spent): ${protectedSet.size} UTXO(s) holding a Rune or inscription` : '';
    const outLines = decoded.outputsDetail.map((o, i) => {
      const role = o.isOpReturn ? 'runestone' : o.address === to ? 'destination' : o.address === changeAddress ? 'change' : 'other';
      return `  ${i + 1}. ${o.address || '(OP_RETURN)'} — ${fmt(o.valueSat)} ${sendChain.toUpperCase()} (${role})`;
    }).join('\n');
    $('send-summary').textContent =
      `Send ${fmt(amountSat)} ${sendChain.toUpperCase()} to ${to}\n`
      + `Fee ${fmt(decoded.feeSat)} ${sendChain.toUpperCase()} (actual, from the signed transaction · ${feeRateSatVb} sat/vB)\n`
      + `Signed as PSBT (BIP174) on this device — ${psbtReport.signedInputs.length}/${psbtReport.inputs} input(s) signed, PSBT validated before finalizing\n`
      + `Decoded outputs of the signed transaction:\n${outLines}\n`
      + `Inputs: ${decoded.inputs} · Tx size: ${hex.length / 2} bytes (signed on this device)${lockedNote}`;
    $('send-review').classList.remove('hidden');
  } catch (e) { showErr('Cannot build this send: ' + e.message); }
};
$('btn-cancel-send').onclick = () => { pendingSend = null; $('send-review').classList.add('hidden'); };

$('btn-confirm-send').onclick = async () => {
  if (!pendingSend) return;
  clearMsg();
  try {
    // RTW-02: re-verify the exact signed bytes against the approved intent
    // immediately before broadcast — a review screen is not a promise that
    // the bytes are unchanged.
    verifyTxAgainstIntent(pendingSend.hex, { network: net(pendingSend.chain), ...pendingSend.intent });
    const r = await bridge('/api/broadcast', { chain: pendingSend.chain, hex: pendingSend.hex });
    $('send-result').innerHTML = `<div class="ok">Sent. Transaction ID:<br><span class="mono">${escapeHtml(r.txid)}</span><br><span class="sub">It confirms when the next regtest block is mined.</span></div>`;
    $('send-review').classList.add('hidden');
    $('send-to').value = ''; $('send-amount').value = '';
    // RTW-07: rotate the change address — the next send uses a fresh one.
    nextChangeIndex[pendingSend.chain]++;
    persistAddrState();
    pendingSend = null;
    await refreshBalances();
  } catch (e) {
    pendingSend = null;
    $('send-review').classList.add('hidden');
    showErr('Broadcast failed: ' + e.message);
  }
};

$('btn-refresh').onclick = () => refreshAll();
$('btn-refresh-history').onclick = () => refreshHistory();
$('btn-refresh-runes').onclick = () => refreshRunes();
$('btn-kat-details').onclick = () => { $('kat-details').classList.toggle('hidden'); };
async function refreshAll() { await refreshBalances(); await refreshNodeStatus(); await refreshRunes(); showRecvAddr(); }

// ------------------------------------------------------------- contributor mode
// Wired to the rewards design (decisions.md Q21–Q24 + rewards Phase A):
// Tier 1 phone light wallet = perks only, never KAT rewards; Tier 2
// desktop contributor node = reward-eligible; rewards in KAT; watched
// bond 1,000 KAT (spend it, lose eligibility, NO slashing); monthly
// epochs capped at 1,000 KAT/month. The toggle records the preference and
// shows status from the bridge (/api/contributor). It NEVER claims a
// reward the wallet cannot verify: live bond/epoch status appears only
// when the rewards service has published state; until then the panel
// shows the decided rules and says plainly the rewards node is not
// connected. No keys, no signing, no spending — read-only status.
const CONTRIBUTOR_KEY = 'kat-wallet-contributor-v1';
function isPhoneDevice() {
  try {
    if (/Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)) return true;
    if (window.matchMedia && matchMedia('(pointer: coarse)').matches && Math.min(screen.width, screen.height) < 800) return true;
  } catch { /* unknown — treat as desktop */ }
  return false;
}
function renderContributorStatus(status) {
  const el = $('contributor-status');
  if (!el) return;
  const r = status.rules || {};
  const lines = [];
  lines.push('<p><b>Contributor rules (decided):</b></p>');
  lines.push(`<p>Phone wallet: <b>${escapeHtml(r.tier1 || 'perks only')}</b> — never KAT rewards.<br>Desktop contributor node: <b>${escapeHtml(r.tier2 || 'reward-eligible')}</b>.<br>Bond: <b>${Number(r.bondKat ?? 1000).toLocaleString('en-US')} KAT</b> (watched — spend it, lose eligibility, no slashing).<br>Epochs: <b>${escapeHtml(r.epoch || 'monthly')}</b> · cap <b>${Number(r.monthlyCapKat ?? 1000).toLocaleString('en-US')} KAT/month</b> · paid in <b>${escapeHtml(r.rewardCurrency || 'KAT')}</b>.</p>`);
  if (isPhoneDevice()) {
    lines.push('<p><b>This device is a phone.</b> It can show contributor status, but it cannot itself be a contributor node — rewards need a desktop node with the bond.</p>');
  }
  if (status.available && status.live) {
    lines.push('<p><b>Live status (rewards node):</b></p>');
    lines.push(`<p class="mono">${escapeHtml(JSON.stringify(status.live, null, 1))}</p>`);
  } else {
    lines.push(`<p><b>Rewards node not connected.</b> ${escapeHtml(status.reason || 'No live state published yet.')} Showing the decided rules only — no live status is invented.</p>`);
  }
  el.innerHTML = lines.join('\n');
  el.classList.remove('hidden');
}
async function refreshContributorStatus() {
  const el = $('contributor-status');
  if (!el) return;
  el.innerHTML = '<p class="sub">Loading contributor status…</p>';
  el.classList.remove('hidden');
  try {
    const status = await bridge('/api/contributor', {});
    renderContributorStatus(status);
  } catch (e) {
    el.innerHTML = `<p><b>Contributor status unavailable.</b> ${escapeHtml(e.message)}</p>`;
  }
}
function restoreContributorToggle() {
  let on = false;
  try { on = localStorage.getItem(CONTRIBUTOR_KEY) === 'on'; } catch { on = false; }
  const t = $('contributor-toggle');
  if (!t) return;
  t.checked = on;
  if (on) refreshContributorStatus();
  else { const el = $('contributor-status'); if (el) { el.innerHTML = ''; el.classList.add('hidden'); } }
}
$('contributor-toggle').onchange = (e) => {
  const on = e.target.checked;
  try { localStorage.setItem(CONTRIBUTOR_KEY, on ? 'on' : 'off'); } catch { /* storage unavailable — preference stays in memory */ }
  if (on) refreshContributorStatus();
  else { const el = $('contributor-status'); if (el) { el.innerHTML = ''; el.classList.add('hidden'); } }
};
$('btn-show-seed').onclick = () => {
  $('seed-words').innerHTML = mnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
  $('seed-box').classList.remove('hidden');
};
$('btn-hide-seed').onclick = () => { $('seed-box').classList.add('hidden'); $('seed-words').innerHTML = ''; };

// ------------------------------------------------------------- boot
if (hasVault()) showScreen('unlock');
else showScreen('setup');
