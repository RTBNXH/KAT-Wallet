// KAT Wallet web app v1 — REGTEST ONLY.
// Non-custodial: the mnemonic is generated here, encrypted with the user's
// password (PBKDF2 600k + AES-256-GCM, see src/core.js) and stored in
// localStorage as ciphertext. It is NEVER sent anywhere, NEVER logged, and
// the seed only exists in memory while unlocked. All chain reads go through
// the local dev bridge (127.0.0.1:8787) — no server, no analytics, no tracking.
import { Buffer } from 'buffer';
globalThis.Buffer = Buffer; // bitcoinjs-lib needs Buffer in the browser
import {
  NETWORKS, generateMnemonic, validImportWordCount, normalizeMnemonic,
  mnemonicToSeed, derivationPath, passwordStrength,
  deriveTaproot, getChangeAddress, isValidAddress, encryptVault, decryptVault,
  previewAccounts, previewKatAddressTypes, truncateAddress,
  verifyTxAgainstIntent, estimateFeeSat,
  buildPsbt, signPsbt, validatePsbt, finalizePsbt,
  pickBackupCheckPositions, checkBackupAnswers, shuffledCopy,
  checkProtectionGate, findUsedAddresses,
  selectSpendableUtxos, outpointKey,
} from '../src/core.js';
import {
  fetchInscriptions, fetchInscriptionContent,
  previewKind, previewContentType,
} from '../src/inscriptions.js';
import { VaultSession } from '../src/vault-lifecycle.js';

// M-1: frame-buster. `frame-ancestors 'none'` in a <meta> CSP tag is
// ignored by browsers — it only works as an HTTP header, which a file
// opened from disk cannot have. So the app refuses to run framed: this
// runs before any UI renders (and before any key or seed exists in
// memory). When the bridge serves the app it ALSO sends the CSP as a real
// header (see src/bridge.js) — belt and braces. In the jsdom harness
// window.top === window.self, so this is a no-op there.
if (typeof window !== 'undefined' && window.top !== window.self) {
  document.body.innerHTML = '';
  throw new Error('KAT Wallet refuses to run inside a frame');
}

const BRIDGE = 'http://127.0.0.1:8787';
// Hosted/file standalone copies are address-only: never prompt for a bridge
// token that cannot exist there. The local bridge UI is served from loopback.
const BRIDGE_AVAILABLE = typeof location !== 'undefined' && ['127.0.0.1', 'localhost'].includes(location.hostname);
const VAULT_KEY = 'kat-wallet-vault-v1';
// Vault lifecycle/session (src/vault-lifecycle.js): auto-lock setting
// (0/1/5/15/60/never, default 15) + last-activity timestamp persist as
// NON-SECRET localStorage settings. They can only force a lock sooner —
// a fresh boot always starts locked because the seed is memory-only.
// The lock callback is lockVault below (function declaration, hoisted).
function safeStorage() { try { return localStorage; } catch { return null; } }
const vaultSession = new VaultSession({
  storage: safeStorage(),
  isUnlocked: () => !!seed,
  onLock: (reason) => lockVault(reason),
});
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
let bip39Passphrase = ''; // in-memory only; stored solely inside the encrypted vault
let sendChain = 'kat';
let recvChain = 'kat';
// Active KAT account + display network. Regtest is the only network the
// local bridge can read/send; testnet/mainnet switch derivation/preview
// only (balances UNKNOWN, sending unavailable) — never faked.
let currentAccount = 0;
let katNetworkKey = 'katRegtest';
const KAT_NETWORKS = {
  katRegtest: { label: 'KAT Regtest', hrp: 'bcrt' },
  katTest: { label: 'KAT Testnet', hrp: 'tkat' },
  katMain: { label: 'KAT Mainnet', hrp: 'kat' },
};
// RTW-05: last-used receive index + next change index per chain, restored
// from plaintext localStorage state (usage indices only — no keys).
function loadAddrState() {
  try { return JSON.parse(localStorage.getItem(ADDR_STATE_KEY) || '{}'); } catch { return {}; }
}
function saveAddrState(state) {
  try { localStorage.setItem(ADDR_STATE_KEY, JSON.stringify(state)); } catch { /* storage unavailable — indices stay in memory */ }
}
let addrState = loadAddrState();
if (Number.isInteger(addrState.account) && addrState.account >= 0) currentAccount = addrState.account;
if (KAT_NETWORKS[addrState.network]) katNetworkKey = addrState.network;
// Per-account receive/change indices. Legacy state ({kat,btc} only) is
// Account 1's indices and keeps working untouched.
let accountIndices = (addrState.accounts && typeof addrState.accounts === 'object') ? addrState.accounts : {};
if (!accountIndices[currentAccount]) {
  accountIndices[currentAccount] = {
    kat: { recv: addrState.kat?.recv ?? 0, nextChange: addrState.kat?.nextChange ?? 0 },
    btc: { recv: addrState.btc?.recv ?? 0, nextChange: addrState.btc?.nextChange ?? 0 },
  };
}
let recvIndex = { kat: accountIndices[currentAccount].kat?.recv ?? 0, btc: accountIndices[currentAccount].btc?.recv ?? 0 };
let nextChangeIndex = { kat: accountIndices[currentAccount].kat?.nextChange ?? 0, btc: accountIndices[currentAccount].btc?.nextChange ?? 0 };
function persistAddrState() {
  accountIndices[currentAccount] = {
    kat: { recv: recvIndex.kat, nextChange: nextChangeIndex.kat },
    btc: { recv: recvIndex.btc, nextChange: nextChangeIndex.btc },
  };
  addrState = {
    // Top-level kat/btc mirror the active account (legacy readers/tests).
    kat: accountIndices[currentAccount].kat,
    btc: accountIndices[currentAccount].btc,
    account: currentAccount,
    network: katNetworkKey,
    accounts: accountIndices,
  };
  saveAddrState(addrState);
}
function loadAccountIndices(account) {
  const saved = accountIndices[account];
  recvIndex = { kat: saved?.kat?.recv ?? 0, btc: saved?.btc?.recv ?? 0 };
  nextChangeIndex = { kat: saved?.kat?.nextChange ?? 0, btc: saved?.btc?.nextChange ?? 0 };
}
let pendingSend = null;

// L-8: password strength at creation. The vault is PBKDF2-600k, so a weak
// password is the weakest link if localStorage is ever exfiltrated. The
// 8-character floor stays (restores must keep opening old wallets); at
// CREATION, passwords on the well-known weak list are refused outright and
// anything under 12 characters gets a plain-language warning. The list is
// a small curated set of the most commonly used passwords — it is not a
// blocklist of everything weak, and it deliberately does not include the
// test password ('correct-horse-battery-staple').
const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'passw0rd', '123456', '12345678', '123456789',
  '1234567890', '12345', '1234567', '123123', '123321', '1234', '111111',
  '11111111', '000000', '00000000', '654321', '666666', '121212', '112233',
  '555555', 'qwerty', 'qwerty123', 'qwertyuiop', 'abc123', '1q2w3e4r',
  '1qaz2wsx', 'admin', 'letmein', 'welcome', 'welcome1', 'monkey', 'dragon',
  'football', 'iloveyou', 'sunshine', 'master', '123qwe', 'aa123456',
  'donald', 'freedom', 'whatever', 'trustno1', 'starwars', 'superman',
  'michael', 'jordan', 'hunter', 'buster', 'soccer', 'harley', 'batman',
  'andrew', 'tigger', 'george', 'shadow', 'cheese', 'pepper', 'killer',
  'jessica', 'asdfgh', 'qazwsx', '123123123', 'charlie', 'thomas',
]);
function isCommonPassword(pass) {
  return typeof pass === 'string' && COMMON_PASSWORDS.has(pass.trim().toLowerCase());
}

// RTW-04: per-launch bridge token. Prompted once per session, kept in
// memory only — never written to localStorage or disk. L-12: there is NO
// test hook for the token in this file — the jsdom harness answers the
// prompt (window.prompt stub) instead, so no test wiring ships in the
// production bundle.
let bridgeToken = null;
function getBridgeToken() {
  if (bridgeToken) return bridgeToken;
  return null;
}
function promptBridgeToken() {
  try {
    const t = window.prompt('Bridge token (printed in the bridge console when it started):');
    if (t && t.trim()) bridgeToken = t.trim();
  } catch { /* prompt unavailable (e.g. jsdom without a stub) — the caller throws a clear error */ }
  return bridgeToken;
}

async function bridge(path, body) {
  if (!BRIDGE_AVAILABLE) throw new Error('Bridge offline — standalone address mode. Balances and sends need the local bridge.');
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
  // Header Lock Now exists only while the wallet is unlocked (main).
  const lockBtn = $('btn-lock-now-header');
  if (lockBtn) lockBtn.classList.toggle('hidden', name !== 'main');
  clearMsg();
}

// Auto-lock settings UI: selector mirrors the persisted setting; the
// Never warning banner shows exactly when 'never' is in effect.
function syncAutoLockControls() {
  const sel = $('settings-autolock');
  if (sel) sel.value = String(vaultSession.autoLockMinutes);
  const warn = $('autolock-never-warning');
  if (warn) warn.classList.toggle('hidden', vaultSession.autoLockMinutes !== 'never');
}
function guardSession() {
  // Sensitive-action gate: an expired session locks BEFORE the action,
  // even if the 5s heartbeat has not fired yet.
  return !vaultSession.checkExpiry('expired');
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
// Sensitive-clipboard timer: copying the recovery phrase schedules a
// best-effort clipboard clear after 60s. Locking cancels the timer and
// attempts the clear immediately instead of leaving the phrase sitting
// on the clipboard behind a lock screen. (Clipboard writes can be
// refused by the browser — best-effort, never claimed as guaranteed.)
let clipboardClearTimer = null;
let sensitiveClipboardPending = false;
function scheduleSensitiveClipboardClear() {
  if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
  sensitiveClipboardPending = true;
  clipboardClearTimer = setTimeout(() => {
    clipboardClearTimer = null;
    sensitiveClipboardPending = false;
    try { navigator.clipboard?.writeText(''); } catch { /* refused — nothing more we can do */ }
  }, 60000);
}
function clearSensitiveClipboard() {
  if (clipboardClearTimer) { clearTimeout(clipboardClearTimer); clipboardClearTimer = null; }
  if (sensitiveClipboardPending) {
    sensitiveClipboardPending = false;
    try { navigator.clipboard?.writeText(''); } catch { /* best-effort */ }
  }
}

function clearSensitiveUI() {
  clearSensitiveClipboard();
  bridgeToken = null; // per-session bridge token does not survive a lock
  draftMnemonic = null;
  if (seed) { try { seed.fill(0); } catch { /* non-Buffer seed — drop the reference */ } }
  mnemonic = null; seed = null; bip39Passphrase = ''; pendingSend = null;
  for (const id of ['words', 'seed-words', 'create-address-preview', 'restore-accounts', 'settings-accounts', 'settings-address-types', 'receive-address-types']) { const el = $(id); if (el) el.innerHTML = ''; }
  for (const id of ['restore-phrase', 'create-pass', 'create-pass2', 'restore-pass', 'restore-pass2', 'restore-bip39-pass', 'unlock-pass', 'seed-pass', 'send-to', 'send-amount']) {
    const el = $(id); if (el) el.value = '';
  }
  for (const id of ['local-only-check', 'safety-check']) { const el = $(id); if (el) el.checked = false; }
  const wordsEl = $('words'); if (wordsEl) wordsEl.classList.add('blurred');
  const revealBtn = $('btn-reveal-words'); if (revealBtn) revealBtn.textContent = 'Reveal words';
  const spn = $('seed-passphrase-note'); if (spn) spn.textContent = '';
  for (const id of ['dash-addr', 'recv-addr', 'kat-main-addr']) { const el = $(id); if (el) { el.textContent = '…'; delete el.dataset.full; } }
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
  // Account data rendered while unlocked must not sit in the DOM behind
  // the lock screen either (balances, history, tokens, collectibles,
  // UTXOs, node/contributor status, pills, derivation path).
  for (const id of ['history-list', 'runes-list', 'inscriptions-list', 'utxo-list', 'inscription-detail', 'contributor-status']) {
    const el = $(id); if (el) el.innerHTML = '';
  }
  for (const id of ['inscription-detail', 'contributor-status']) { const el = $(id); if (el) el.classList.add('hidden'); }
  for (const id of ['bal-kat', 'bal-btc']) { const el = $(id); if (el) el.textContent = '…'; }
  const sn = $('sync-note'); if (sn) sn.textContent = '';
  const ns = $('node-status'); if (ns) ns.textContent = '…';
  const dp = $('dash-path'); if (dp) dp.textContent = '';
  const sp = $('settings-path'); if (sp) sp.textContent = '';
  const ap = $('account-pill'); if (ap) ap.textContent = 'Account 1';
  const np = $('network-pill'); if (np) np.textContent = 'KAT Regtest · bcrt';
  discoveredCache = {}; discoveredInflight = {};
}

// lockVault: the one lock path (Lock Now, auto-lock expiry, unmount,
// wipe). Nullifies mnemonic/seed (seed bytes zeroed in
// clearSensitiveUI), clears sensitive DOM inputs + clipboard timer,
// stops the heartbeat + drops the session marker, routes to unlock,
// and emits vaultLocked so any listener can drop its own state.
function lockVault(reason = 'manual') {
  vaultSession.markLocked();
  clearSensitiveUI();
  showScreen('unlock');
  try { window.dispatchEvent(new CustomEvent('vaultLocked', { detail: { reason } })); } catch { /* event dispatch unavailable */ }
}
function lock() { lockVault('manual'); }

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
  $('btn-finish-create').disabled = !($('wrote-down').checked && backupVerified && $('safety-check').checked && $('local-only-check').checked);
}
// Strength meter + match hint, shared by create/import password fields.
function wireStrength(passId, barId, labelId) {
  const update = () => {
    const { score, label } = passwordStrength($(passId).value);
    $(barId).className = 'strength-bar' + (score ? ' s' + score : '');
    $(labelId).textContent = $(passId).value ? `Password strength: ${label}` : 'Enter a password';
  };
  $(passId).addEventListener('input', update);
  update();
}
wireStrength('create-pass', 'create-strength-bar', 'create-strength');
wireStrength('restore-pass', 'restore-strength-bar', 'restore-strength');
function wireMatch(passId, pass2Id, hintId) {
  const update = () => {
    const a = $(passId).value, b = $(pass2Id).value, hint = $(hintId);
    if (!hint) return;
    if (!b) { hint.classList.add('hidden'); hint.textContent = ''; return; }
    hint.classList.remove('hidden');
    hint.textContent = a === b ? 'Passwords match.' : 'Passwords do not match yet.';
  };
  $(passId).addEventListener('input', update);
  $(pass2Id).addEventListener('input', update);
}
wireMatch('create-pass', 'create-pass2', 'create-pass-match');
// Address-type preview rows (Taproot live per KAT network; Native /
// Nested / Legacy honestly unavailable — never a faked address).
function addressTypeRows(seedBytes, account) {
  return previewKatAddressTypes(seedBytes, account).map((r) => r.available
    ? `<div class="preview-row"><div class="meta"><b>${escapeHtml(r.type)}</b><span>${escapeHtml(r.network)} · ${escapeHtml(r.hrp)}1…</span></div><div class="addr-line mono">${escapeHtml(r.address)}</div></div>`
    : `<div class="preview-row"><div class="meta"><b>${escapeHtml(r.type)}</b><span>KAT</span></div><div class="addr-line unavailable">${escapeHtml(r.reason)}</div></div>`).join('');
}
function accountRows(seedBytes, network, startAccount, count) {
  return previewAccounts(seedBytes, network, { startAccount, count }).map((a) =>
    `<div class="preview-row"><div class="meta"><b>${escapeHtml(a.label)}</b><span class="mono">${escapeHtml(a.path)}</span></div><div class="addr-line"><div class="mono">${escapeHtml(a.address)}</div><div class="bal">Balance: UNKNOWN</div></div></div>`).join('');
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
  // F-1: the button is marked picked but NOT disabled — a mnemonic can
  // contain the same word twice, and the backup check can ask for it
  // twice. Disabling the button made that check unpassable (and flaked
  // the lock-clear test whenever a random phrase had a duplicate word).
  // Re-tapping the same button just picks the same word again, which the
  // by-value check handles correctly; the picks-length guard below still
  // stops a fourth pick.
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
$('btn-restore').onclick = () => { $('restore-box').classList.remove('hidden'); $('create-box').classList.add('hidden'); updateRestorePreview(); };
$('wrote-down').onchange = () => { updateFinishButton(); };
$('safety-check').onchange = () => { updateFinishButton(); };
$('local-only-check').onchange = () => { updateFinishButton(); };
$('btn-reveal-words').onclick = () => {
  const blurred = $('words').classList.toggle('blurred');
  $('btn-reveal-words').textContent = blurred ? 'Reveal words' : 'Hide words';
};
$('btn-copy-words').onclick = async () => {
  if (!draftMnemonic) return showErr('Generate your words first.');
  try { await navigator.clipboard.writeText(draftMnemonic); scheduleSensitiveClipboardClear(); showOk('Words copied — the clipboard clear will be attempted in 60 seconds, and immediately if you lock. Paper is safer.'); }
  catch { showErr('Copy failed — reveal the words and write them down instead.'); }
};
// Import tabs: phrase is real; private-key import is honestly unavailable.
$('import-tab-phrase').onclick = () => {
  $('import-tab-phrase').classList.add('on'); $('import-tab-privkey').classList.remove('on');
  $('import-phrase-box').classList.remove('hidden'); $('import-privkey-box').classList.add('hidden');
};
$('import-tab-privkey').onclick = () => {
  $('import-tab-privkey').classList.add('on'); $('import-tab-phrase').classList.remove('on');
  $('import-privkey-box').classList.remove('hidden'); $('import-phrase-box').classList.add('hidden');
};

$('btn-gen').onclick = async () => {
  clearMsg();
  const p1 = $('create-pass').value, p2 = $('create-pass2').value;
  if (!p1 || p1.length < 8) return showErr('Choose a password of at least 8 characters.');
  if (p1 !== p2) return showErr('The two passwords do not match.');
  if (!$('local-only-check').checked) return showErr('Tick the local-only warning first — this password and seed exist only on this device.');
  // L-8: refuse a well-known weak password at creation (not at restore —
  // an old wallet must still open with the password it was created with).
  if (isCommonPassword(p1)) return showErr('That password is one of the most commonly used passwords — pick a stronger one that only you would know.');
  draftMnemonic = generateMnemonic();
  $('words').innerHTML = draftMnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
  $('words').classList.add('blurred'); // reveal is an explicit tap
  $('btn-reveal-words').textContent = 'Reveal words';
  $('words-box').classList.remove('hidden');
  // Live KAT Taproot previews from the draft seed (account 1, index 0).
  const draftSeed = mnemonicToSeed(draftMnemonic);
  try { $('create-address-preview').innerHTML = addressTypeRows(draftSeed, 0); }
  finally { try { draftSeed.fill(0); } catch { /* dropped */ } }
  // L-8: plain-language warning for a short password — 12+ characters is
  // much harder to guess. Warning only; the wallet still creates.
  if (p1.length < 12) showOk('Heads up: a password under 12 characters is much easier to guess. Use 12 or more if you can — you can still change it later by restoring with a new password.');
  // Backup verification: the finish button stays disabled until the user
  // proves they saved the words (tap 3 in order) AND ticks the checkbox.
  startBackupCheck();
};

$('btn-finish-create').onclick = async () => {
  clearMsg();
  if (!backupVerified) return showErr('Tap the 3 words in order first — that proves you saved them.');
  try {
    const pass = $('create-pass').value;
    // L-8: re-check here — the password field can change between
    // generation and finish. Same rule as btn-gen: creation only.
    if (isCommonPassword(pass)) return showErr('That password is one of the most commonly used passwords — pick a stronger one that only you would know.');
    if (!$('local-only-check').checked || !$('safety-check').checked) return showErr('Tick the local-only warning and the safety checklist first.');
    // Vault JSON inside the same AES-GCM envelope (legacy string vaults
    // still unlock — see parseVaultPlaintext). New wallets start at
    // Account 1 on regtest with no BIP39 passphrase.
    const blob = await encryptVault({ mnemonic: draftMnemonic, bip39Passphrase: '', account: 0, network: 'katRegtest' }, pass);
    localStorage.setItem(VAULT_KEY, blob);
    mnemonic = draftMnemonic; draftMnemonic = null; bip39Passphrase = '';
    currentAccount = 0; katNetworkKey = 'katRegtest'; loadAccountIndices(0); persistAddrState();
    seed = mnemonicToSeed(mnemonic);
    $('create-pass').value = ''; $('create-pass2').value = '';
    // RTW-01: the words were shown once for write-down — once the wallet
    // exists they must not linger in the DOM behind the setup screen.
    $('words').innerHTML = ''; $('words-box').classList.add('hidden');
    $('create-address-preview').innerHTML = '';
    $('wrote-down').checked = false; $('safety-check').checked = false; $('local-only-check').checked = false;
    $('btn-finish-create').disabled = true;
    enterMain();
    showOk('Wallet created. Your 12 words are locked on this device with your password.');
  } catch (e) { showErr('Could not create wallet: ' + e.message); }
};

// Import preview: live phrase validation + Account 1/2/3 discovery
// previews (UNKNOWN balances — no scan has run) from phrase + optional
// BIP39 passphrase. The draft seed is zeroed after deriving previews.
let restorePreviewCount = 3;
function updateRestorePreview() {
  const phrase = normalizeMnemonic($('restore-phrase').value);
  const count = phrase ? validImportWordCount(phrase) : 0;
  const words = phrase ? phrase.split(' ').length : 0;
  $('restore-phrase-status').textContent = !phrase
    ? 'Enter 12 or 24 words.'
    : count ? `Valid ${count}-word phrase.` : `${words} word(s) — not a valid 12- or 24-word phrase yet. Check spelling and order.`;
  const account = parseInt($('restore-account').value, 10) || 0;
  $('restore-path').textContent = derivationPath(account);
  if (!count) {
    $('restore-accounts').innerHTML = '<p class="sub">Enter a valid phrase to preview Account 1, 2 and 3.</p>';
    return;
  }
  const draftSeed = mnemonicToSeed(phrase, $('restore-bip39-pass').value);
  try { $('restore-accounts').innerHTML = accountRows(draftSeed, NETWORKS.katMain, 0, restorePreviewCount); }
  finally { try { draftSeed.fill(0); } catch { /* dropped */ } }
}
for (const id of ['restore-phrase', 'restore-bip39-pass']) $(id).addEventListener('input', updateRestorePreview);
$('restore-account').addEventListener('change', updateRestorePreview);
$('btn-scan-more-accounts').onclick = () => { restorePreviewCount += 3; updateRestorePreview(); };

$('btn-do-restore').onclick = async () => {
  clearMsg();
  const phrase = normalizeMnemonic($('restore-phrase').value);
  const pass = $('restore-pass').value;
  const pass2 = $('restore-pass2').value;
  const account = parseInt($('restore-account').value, 10) || 0;
  if (!validImportWordCount(phrase)) return showErr('Those words are not a valid 12- or 24-word phrase. Check the spelling and order.');
  if (!pass || pass.length < 8) return showErr('Choose a password of at least 8 characters.');
  if (pass !== pass2) return showErr('The two passwords do not match.');
  if (isCommonPassword(pass)) return showErr('That password is one of the most commonly used passwords — pick a stronger one that only you would know.');
  try {
    // The BIP39 passphrase (if any) is stored ONLY inside the encrypted
    // vault JSON — never in plaintext storage, never logged.
    const bip39Pass = $('restore-bip39-pass').value;
    const blob = await encryptVault({ mnemonic: phrase, bip39Passphrase: bip39Pass, account, network: 'katRegtest' }, pass);
    localStorage.setItem(VAULT_KEY, blob);
    mnemonic = phrase; bip39Passphrase = bip39Pass;
    currentAccount = account; katNetworkKey = 'katRegtest';
    loadAccountIndices(account); persistAddrState();
    seed = mnemonicToSeed(mnemonic, bip39Passphrase);
    $('restore-phrase').value = ''; $('restore-pass').value = ''; $('restore-pass2').value = ''; $('restore-bip39-pass').value = '';
    $('restore-accounts').innerHTML = '';
    enterMain();
    showOk(`Wallet imported — Account ${account + 1} (${derivationPath(account)}).`);
  } catch (e) { showErr('Could not restore wallet: ' + e.message); }
};

// ------------------------------------------------------------- unlock / wipe
$('btn-unlock').onclick = async () => {
  clearMsg();
  const pass = $('unlock-pass').value;
  try {
    // decryptVault accepts BOTH vault payloads: new JSON (mnemonic +
    // optional BIP39 passphrase + account/network) and the legacy raw
    // mnemonic string every existing user has. Nobody is wiped or
    // migrated without their password.
    const vault = await decryptVault(localStorage.getItem(VAULT_KEY), pass);
    mnemonic = vault.mnemonic;
    bip39Passphrase = vault.bip39Passphrase;
    // Plaintext address state (indices/account/network only) wins when
    // present — it tracks switches made after creation; otherwise the
    // vault's creation-time account/network apply.
    if (!Number.isInteger(addrState.account)) { currentAccount = vault.account; loadAccountIndices(currentAccount); }
    if (!KAT_NETWORKS[addrState.network]) katNetworkKey = vault.network;
    seed = mnemonicToSeed(mnemonic, bip39Passphrase);
    $('unlock-pass').value = '';
    enterMain();
  } catch (e) { showErr('Wrong password, or the vault is damaged. (' + e.message + ')'); }
};
$('unlock-pass').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('btn-unlock').click(); });

async function wipeWallet() {
  if (!confirm('Forget this wallet on THIS device? The encrypted vault is deleted. You can only get the wallet back with your 12 words.')) return;
  if (!confirm('Are you sure? Without the 12 words there is no way back.')) return;
  localStorage.removeItem(VAULT_KEY);
  // L-1: wipe also forgets the plaintext address-usage state — otherwise
  // a fresh wallet created after a wipe inherits the old wallet's
  // receive/change indices (the receive screen would start at a high
  // index) and its usage pattern leaks to anyone reading localStorage.
  localStorage.removeItem(ADDR_STATE_KEY);
  addrState = {};
  accountIndices = {};
  currentAccount = 0; katNetworkKey = 'katRegtest';
  recvIndex = { kat: 0, btc: 0 };
  nextChangeIndex = { kat: 0, btc: 0 };
  discoveredCache = {}; discoveredInflight = {};
  lock();
  showScreen('setup');
  showOk('Wallet forgotten on this device. Your 12 words still restore it anywhere.');
}
$('btn-wipe-from-lock').onclick = wipeWallet;
$('btn-wipe').onclick = wipeWallet;
$('btn-lock').onclick = () => { lock(); showOk('Wallet locked.'); };
$('btn-lock-now-header').onclick = () => { lock(); showOk('Wallet locked.'); };
$('btn-lock-now-settings').onclick = () => { lock(); showOk('Wallet locked.'); };
$('settings-autolock').onchange = () => {
  const value = vaultSession.setAutoLock($('settings-autolock').value);
  syncAutoLockControls();
  if (value === 'never') {
    showOk('Auto-lock off (Never). The wallet stays unlocked until you lock it or close it — see the warning in Settings.');
    return;
  }
  // Applying a shorter limit (incl. 0 = immediately) to an already-idle
  // session locks now, not at some later heartbeat.
  if (vaultSession.checkExpiry('expired')) { showOk('Wallet locked — the new auto-lock limit had already passed.'); return; }
  vaultSession.touchSession({ force: true });
  showOk(value === 0 ? 'Auto-lock set to lock immediately.' : `Auto-lock set to ${value} minute${value === 1 ? '' : 's'} of inactivity.`);
};

// ------------------------------------------------------------- main screen
function enterMain() {
  // Session starts on unlock/create/restore: fresh last-activity
  // timestamp + 5s heartbeat. Account data renders only after this.
  vaultSession.startSession();
  showScreen('main');
  syncSettingsControls();
  syncAutoLockControls();
  showRecvAddr(); // pure derivation — show it immediately, don't wait on the node
  restoreContributorToggle(); // contributor preference (off by default) + status, if on
  refreshAll();
}

// Dashboard pills + truncated copy address + settings previews. All
// derivations are live from the unlocked seed for the active account.
function renderDashboard() {
  if (!seed) return;
  const netInfo = KAT_NETWORKS[katNetworkKey];
  $('account-pill').textContent = `Account ${currentAccount + 1}`;
  $('network-pill').textContent = `${netInfo.label} · ${netInfo.hrp}`;
  const dashAddr = deriveTaproot(seed, NETWORKS[katNetworkKey], { account: currentAccount, change: 0, index: recvIndex.kat }).address;
  $('dash-addr').textContent = truncateAddress(dashAddr);
  $('dash-addr').dataset.full = dashAddr;
  $('dash-path').textContent = `${derivationPath(currentAccount, 0, recvIndex.kat)} · tap the address to copy it in full`;
  $('settings-path').textContent = derivationPath(currentAccount);
  $('settings-accounts').innerHTML = accountRows(seed, NETWORKS.katMain, 0, 3);
  $('settings-address-types').innerHTML = addressTypeRows(seed, currentAccount);
  $('receive-address-types').innerHTML = addressTypeRows(seed, currentAccount);
}
function syncSettingsControls() {
  $('settings-network').value = katNetworkKey;
  const sel = $('settings-account');
  if (![...sel.options].some((o) => Number(o.value) === currentAccount)) {
    const opt = document.createElement('option');
    opt.value = String(currentAccount); opt.textContent = `Account ${currentAccount + 1}`;
    sel.appendChild(opt);
  }
  sel.value = String(currentAccount);
}
$('dash-addr').onclick = async () => {
  const full = $('dash-addr').dataset.full;
  if (!full) return;
  try { await navigator.clipboard.writeText(full); showOk('Address copied.'); } catch { showErr('Copy failed — use the Receive tab to copy the full address.'); }
};
$('account-pill').onclick = () => { $('settings-panel').open = true; $('settings-account').focus(); };
$('network-pill').onclick = () => { $('settings-panel').open = true; $('settings-network').focus(); };
$('settings-account').onchange = () => {
  if (!guardSession()) return;
  vaultSession.touchSession();
  const next = parseInt($('settings-account').value, 10) || 0;
  if (next === currentAccount) return;
  persistAddrState(); // save the outgoing account's indices first
  currentAccount = next;
  loadAccountIndices(next);
  persistAddrState();
  discoveredCache = {}; // discovery is per account — never reuse another account's scan
  showRecvAddr();
  refreshAll();
  showOk(`Switched to Account ${next + 1} (${derivationPath(next)}). Balances re-scan through the bridge; standalone they stay UNKNOWN.`);
};
$('settings-network').onchange = () => {
  if (!guardSession()) return;
  vaultSession.touchSession();
  katNetworkKey = KAT_NETWORKS[$('settings-network').value] ? $('settings-network').value : 'katRegtest';
  persistAddrState();
  showRecvAddr();
  refreshAll();
  showOk(katNetworkKey === 'katRegtest'
    ? 'KAT Regtest — bridge balances and sends enabled (test coins).'
    : `${KAT_NETWORKS[katNetworkKey].label} — address preview only. Balances UNKNOWN, sending unavailable in this build.`);
};
$('btn-dash-receive').onclick = () => setTab('receive');
$('btn-dash-send').onclick = () => setTab('send');
$('btn-dash-utxos').onclick = () => setTab('utxos');

function setTab(name) {
  for (const t of ['receive', 'send', 'utxos', 'history', 'runes', 'inscriptions']) {
    $('tab-' + t).classList.toggle('on', t === name);
    $('pane-' + t).classList.toggle('hidden', t !== name);
  }
  // Bottom nav mirrors the same panes: Tokens=Runes, Collectibles=
  // Inscriptions, Activity=History, Home=Receive/Send/UTXOs.
  const navFor = { receive: 'nav-home', send: 'nav-home', utxos: 'nav-home', runes: 'nav-tokens', inscriptions: 'nav-collectibles', history: 'nav-activity' };
  for (const n of ['nav-home', 'nav-tokens', 'nav-collectibles', 'nav-activity', 'nav-settings']) {
    $(n).classList.toggle('on', n === navFor[name]);
  }
  if (name === 'history') refreshHistory();
  if (name === 'runes') refreshRunes();
  if (name === 'inscriptions') refreshInscriptions();
  if (name === 'utxos') refreshUtxos();
}
for (const t of ['receive', 'send', 'utxos', 'history', 'runes', 'inscriptions']) $('tab-' + t).onclick = () => setTab(t);
$('nav-home').onclick = () => setTab('receive');
$('nav-tokens').onclick = () => setTab('runes');
$('nav-collectibles').onclick = () => setTab('inscriptions');
$('nav-activity').onclick = () => setTab('history');
$('nav-settings').onclick = () => {
  for (const n of ['nav-home', 'nav-tokens', 'nav-collectibles', 'nav-activity', 'nav-settings']) $(n).classList.toggle('on', n === 'nav-settings');
  $('settings-panel').open = true;
  $('settings-panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
};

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
let discoveredCache = {};
let discoveredInflight = {};
async function discoverAddresses(chain, { force = false } = {}) {
  const accountAtStart = currentAccount; // a mid-scan account switch must not mix derivations
  const cacheKey = `${chain}:${accountAtStart}`;
  // Serialise discoveries per chain. A force refresh must NEVER join an
  // in-flight discovery started before the event it wants to see (e.g. the
  // confirm handler's refresh, started before a block was mined): joining
  // it would display the pre-mining balance and the fresh refresh would
  // never run. So a force caller waits for the in-flight one to finish,
  // then runs its OWN fresh discovery. A non-force caller may join the
  // in-flight one (it only needs cached-ish data). This also stops
  // duplicate ~45-call bursts from hitting the node at once.
  for (;;) {
    if (discoveredCache[cacheKey] && !force) return discoveredCache[cacheKey];
    if (discoveredInflight[cacheKey]) {
      try { await discoveredInflight[cacheKey]; } catch { /* fall through to a fresh attempt */ }
      if (!force && discoveredCache[cacheKey]) return discoveredCache[cacheKey];
      continue; // force, or no cache after a failed flight: loop and start fresh
    }
    break;
  }
  const p = (async () => {
    const res = await findUsedAddresses({
      account: accountAtStart,
      deriveAddress: ({ change, index }) => deriveTaproot(seed, net(chain), { account: accountAtStart, change, index }).address,
      checkBalance: async (address) => (await bridge('/api/balance', { chain, address })).confirmedSat,
    });
    if (res.lastReceiveIndex >= 0 && accountAtStart === currentAccount) {
      recvIndex[chain] = Math.max(recvIndex[chain], res.lastReceiveIndex);
      persistAddrState();
    }
    discoveredCache[cacheKey] = res;
    return res;
  })();
  discoveredInflight[cacheKey] = p;
  try { return await p; }
  finally { if (discoveredInflight[cacheKey] === p) discoveredInflight[cacheKey] = null; }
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
  // KAT receive follows the selected KAT network (regtest bcrt / testnet
  // tkat / mainnet kat); Bitcoin stays regtest-only and is labelled so.
  const recvNetwork = recvChain === 'kat' ? NETWORKS[katNetworkKey] : NETWORKS.btcRegtest;
  const addr = deriveTaproot(seed, recvNetwork, { account: currentAccount, change: 0, index: recvIndex[recvChain] }).address;
  $('recv-addr').textContent = addr;
  $('recv-note').textContent = recvChain === 'btc'
    ? 'Bitcoin regtest address (test coins only) — this is not a KAT address. A new address is used each time you receive.'
    : katNetworkKey === 'katRegtest'
      ? 'KAT regtest address — give this to whoever is sending you test coins. A new address is used each time you receive; this one is current.'
      : `${KAT_NETWORKS[katNetworkKey].label} address preview — balances UNKNOWN and sending unavailable in this build. Do not send regtest coins here.`;
  const mainAddr = deriveTaproot(seed, NETWORKS.katMain, { account: currentAccount, change: 0, index: recvIndex.kat }).address;
  $('kat-main-addr').textContent = mainAddr;
  renderDashboard();
}
$('btn-copy-addr').onclick = async () => {
  try { await navigator.clipboard.writeText($('recv-addr').textContent); showOk('Address copied.'); } catch { showErr('Copy failed — long-press the address to copy it.'); }
};
$('btn-new-addr').onclick = () => { recvIndex[recvChain]++; persistAddrState(); showRecvAddr(); };
$('btn-copy-main-addr').onclick = async () => {
  try { await navigator.clipboard.writeText($('kat-main-addr').textContent); showOk('KAT mainnet address copied.'); } catch { showErr('Copy failed — long-press the address to copy it.'); }
};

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

// ------------------------------------------------------------- inscriptions
// The wallet's own inscriptions, from the local ord index via the bridge
// (POST /api/inscriptions — the page never talks to ord directly).
// Every entry is a protected UTXO: the list marks it locked, tapping it
// shows details + a safe preview, and there is NO send path for an
// inscription here — ordinary sends never spend a protected output
// (core.js refuses protected inputs; the only sanctioned move is a Rune
// split). Previews are fetched via POST /api/inscription-content and
// rendered from a blob URL: images in an <img>, text as textContent in a
// <pre>, HTML/SVG in <iframe sandbox=""> (no scripts, no same-origin).
// Anything else shows metadata only. Inscription content is untrusted —
// it is never innerHTML'd, never eval'd, never loaded from an arbitrary URL.
async function refreshInscriptions() {
  const list = $('inscriptions-list');
  const detail = $('inscription-detail');
  detail.classList.add('hidden');
  detail.innerHTML = '';
  list.innerHTML = '<p class="sub">Loading…</p>';
  try {
    const addrs = (await discoverAddresses('kat')).entries.map((a) => a.address);
    const r = await fetchInscriptions(bridge, addrs);
    if (!r.connected) {
      list.innerHTML = `<div class="note"><b>Not connected yet.</b> ${escapeHtml(r.reason || 'ord index not connected.')} Inscriptions need the ord index — this tab shows nothing until it is live. No inscription here is real until then, and none is invented.</div>`;
      return;
    }
    if (!r.inscriptions.length) {
      list.innerHTML = '<p class="sub">No inscriptions in this wallet yet.</p>';
      return;
    }
    list.innerHTML = r.inscriptions.map((e) => `<div class="tx insc" data-insc="${escapeHtml(e.id)}" tabindex="0"><div class="mono">${escapeHtml(e.id)}</div><div class="sub">${escapeHtml(e.contentType)} · ${e.contentLength} bytes · block ${e.height} · at ${escapeHtml(e.address)}</div><div class="sub">🔒 Protected — locked, never spent as ordinary funds</div></div>`).join('');
    list.querySelectorAll('[data-insc]').forEach((el) => {
      el.onclick = () => showInscriptionDetail(r.inscriptions.find((x) => x.id === el.dataset.insc));
    });
  } catch (e) { list.innerHTML = `<p class="sub">Inscriptions unavailable: ${escapeHtml(e.message)}</p>`; }
}

async function showInscriptionDetail(e) {
  const detail = $('inscription-detail');
  detail.classList.remove('hidden');
  const kind = previewKind(previewContentType(e));
  detail.innerHTML = `<h3>Inscription</h3><div class="mono">${escapeHtml(e.id)}</div><div class="sub">Type: ${escapeHtml(e.contentType)} · ${e.contentLength} bytes · Block ${e.height} · Inscription #${e.number}</div><div class="sub">Owner: ${escapeHtml(e.address)}</div><div class="sub">Outpoint: ${escapeHtml(e.outpoint)} · Value: ${fmt(e.valueSat)} KAT${e.rune ? ' · Rune: ' + escapeHtml(e.rune) : ''}</div><div class="sub">🔒 Protected — this output is locked. Ordinary sends never spend it.</div><div id="insc-preview"><p class="sub">Loading preview…</p></div>`;
  const prev = $('insc-preview');
  if (kind === 'none') {
    prev.innerHTML = `<p class="sub">No preview for this content type (${escapeHtml(previewContentType(e))}).</p>`;
    return;
  }
  try {
    const c = await fetchInscriptionContent(bridge, e.id);
    const blob = new Blob([c.bytes], { type: c.contentType });
    const url = URL.createObjectURL(blob);
    prev.innerHTML = '';
    if (kind === 'image') {
      const img = document.createElement('img');
      img.src = url;
      img.alt = 'Inscription preview';
      img.style.maxWidth = '100%';
      prev.appendChild(img);
    } else if (kind === 'text') {
      const pre = document.createElement('pre');
      pre.textContent = new TextDecoder('utf-8', { fatal: true }).decode(c.bytes);
      prev.appendChild(pre);
    } else { // 'html' (incl. SVG): sandboxed iframe — no scripts, no same-origin.
      const f = document.createElement('iframe');
      f.setAttribute('sandbox', '');
      f.src = url;
      f.style.width = '100%';
      f.style.height = '300px';
      f.style.border = '1px solid #343448';
      prev.appendChild(f);
    }
  } catch (err) { prev.innerHTML = `<p class="sub">Preview unavailable: ${escapeHtml(err.message)}</p>`; }
}

// ------------------------------------------------------------- UTXOs
// Read-only management view: real outputs from the bridge, each marked
// spendable / protected / unknown. No freeze or manual selection exists
// in this build, and protected/unknown outputs can never be picked here
// or in Send — that is stated, not simulated.
async function refreshUtxos() {
  const list = $('utxo-list');
  if (!BRIDGE_AVAILABLE) {
    list.innerHTML = '<p class="sub">UNKNOWN — standalone mode has no bridge, so UTXOs cannot be listed. Nothing is guessed.</p>';
    return;
  }
  list.innerHTML = '<p class="sub">Loading…</p>';
  try {
    const addrs = (await discoverAddresses('kat')).entries;
    const res = await bridge('/api/utxos', { chain: 'kat', addresses: addrs });
    const utxos = res.utxos || [];
    if (!utxos.length) { list.innerHTML = '<p class="sub">No KAT regtest UTXOs for this account yet.</p>'; return; }
    const gate = res.protectedKnown
      ? 'Protection status verified against the ord index.'
      : `Protection status UNKNOWN${res.protectedReason ? ' — ' + escapeHtml(res.protectedReason) : ''}. Sends are blocked until it can be verified.`;
    list.innerHTML = `<p class="sub">${gate}</p>` + utxos.map((u) => {
      const state = u.protected ? '🔒 Protected — holds a Rune or inscription, never spent as ordinary funds'
        : u.protectionUnknown ? '⚠ Unknown status — excluded from sends until verified'
        : 'Spendable';
      const deriv = u.derivation ? ` · ${derivationPath(u.derivation.account ?? currentAccount, u.derivation.change, u.derivation.index)}` : '';
      return `<div class="tx"><div class="amt">${fmt(u.value)} KAT</div><div class="mono">${escapeHtml(u.txid)}:${u.vout}</div><div class="sub">${state}${deriv}</div></div>`;
    }).join('');
  } catch (e) { list.innerHTML = `<p class="sub">UTXOs unavailable: ${escapeHtml(e.message)}</p>`; }
}
$('btn-refresh-utxos').onclick = () => refreshUtxos();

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
  if (!guardSession()) return; // expired session locks before any signing
  vaultSession.touchSession({ force: true });
  clearMsg(); $('send-result').innerHTML = '';
  if (sendChain === 'kat' && katNetworkKey !== 'katRegtest') {
    return showErr(`${KAT_NETWORKS[katNetworkKey].label} sending is unavailable in this build — the bridge is regtest-only. Switch Settings → Network back to KAT Regtest to send test coins.`);
  }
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
    const changeAddress = expectedChangeSat > 0 ? getChangeAddress(seed, net(sendChain), changeIndex, currentAccount) : null;
    // PSBT (BIP174) send: build the unsigned PSBT, sign it on this device
    // (Taproot key-path — the tweaked keypair, see src/core.js), validate
    // the signed PSBT (structure + signatures + fee), then finalize it
    // into the broadcastable transaction. The PSBT is the auditable
    // artefact: a counterparty or the market can inspect it before anyone
    // signs, and nothing is broadcast until validation passes.
    const built = buildPsbt({ network: net(sendChain), seed, utxos: spendable, toAddress: to, amountSat, feeSat, changeIndex, account: currentAccount, protectedOutpoints: protectedSet });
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
  if (!guardSession()) return; // expired session locks before broadcast
  vaultSession.touchSession({ force: true });
  // L-7: disable both buttons while the broadcast is in flight — a second
  // click used to re-verify and re-broadcast the same hex (the node
  // rejects the duplicate, but the UI then showed "Broadcast failed" for
  // a transaction that already landed). Re-enabled in the finally below;
  // after a success pendingSend is null, so a later click is a no-op.
  $('btn-confirm-send').disabled = true;
  $('btn-cancel-send').disabled = true;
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
  } finally {
    $('btn-confirm-send').disabled = false;
    $('btn-cancel-send').disabled = false;
  }
};

$('btn-refresh').onclick = () => refreshAll();
$('btn-refresh-history').onclick = () => refreshHistory();
$('btn-refresh-runes').onclick = () => refreshRunes();
$('btn-refresh-inscriptions').onclick = () => refreshInscriptions();
$('btn-kat-details').onclick = () => { $('kat-details').classList.toggle('hidden'); };
async function refreshAll() {
  showRecvAddr();
  if (!BRIDGE_AVAILABLE) {
    $('bal-kat').textContent = '—';
    $('bal-btc').textContent = '—';
    $('sync-note').textContent = 'Balance UNKNOWN — standalone address mode. Balances and sends need the local bridge; addresses above are derived live on this device.';
    $('node-status').textContent = 'Bridge offline in standalone address mode.';
    return;
  }
  await refreshBalances(); await refreshNodeStatus(); await refreshRunes(); showRecvAddr();
  if (katNetworkKey !== 'katRegtest') {
    $('sync-note').textContent = `${KAT_NETWORKS[katNetworkKey].label} preview — the KAT balance shown is regtest (bridge); ${KAT_NETWORKS[katNetworkKey].label} balance is UNKNOWN and sending there is unavailable.`;
  }
}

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
$('btn-show-seed').onclick = async () => {
  if (!guardSession()) return;
  vaultSession.touchSession();
  clearMsg();
  const pass = $('seed-pass').value;
  if (!pass) return showErr('Enter your wallet password to reveal the phrase.');
  try {
    const vault = await decryptVault(localStorage.getItem(VAULT_KEY), pass);
    $('seed-pass').value = '';
    $('seed-words').innerHTML = vault.mnemonic.split(' ').map((w, i) => `<span><b>${i + 1}.</b>${escapeHtml(w)}</span>`).join('');
    $('seed-passphrase-note').textContent = vault.bip39Passphrase
      ? 'A BIP39 passphrase is also set on this wallet (not shown). The words alone will not recover these accounts — you need the passphrase too.'
      : 'No BIP39 passphrase is set on this wallet.';
    $('seed-box').classList.remove('hidden');
  } catch { showErr('Wrong password — phrase not shown.'); }
};
$('btn-hide-seed').onclick = () => { $('seed-box').classList.add('hidden'); $('seed-words').innerHTML = ''; $('seed-passphrase-note').textContent = ''; $('seed-pass').value = ''; };

// ------------------------------------------------- lifecycle hooks
// Activity touches (debounced 5s in VaultSession; ignored while
// locked): clicks anywhere, focus returning to the window/fields.
// Network switches and signing touch explicitly in their handlers.
document.addEventListener('click', () => vaultSession.touchSession());
document.addEventListener('focusin', () => vaultSession.touchSession());
window.addEventListener('focus', () => {
  // Focus is activity only if the session is still alive — validate
  // the timestamp first, exactly like a visibility return.
  if (!vaultSession.checkExpiry('expired')) vaultSession.touchSession();
});
// Dual-redundancy auto-lock: the 5s heartbeat (started on unlock) plus
// visibilitychange re-validation, so a throttled background interval
// cannot keep an expired session alive.
document.addEventListener('visibilitychange', () => {
  vaultSession.handleVisibilityChange(document.visibilityState);
});
// Unmount: leaving the page locks — the UI holds zero secrets after
// unmount, and a bfcache restore lands on the unlock screen.
window.addEventListener('pagehide', () => { if (seed) lockVault('unmount'); });
// Remount (bfcache restore): re-validate the timestamp before any
// account data is shown again.
window.addEventListener('pageshow', (e) => {
  if (e.persisted && vaultSession.checkExpiry('expired')) showOk('Wallet locked — the session had expired.');
});

// ------------------------------------------------------------- boot
// Timestamp validation FIRST, before any account data renders: an
// expired session marker is dropped and routing is no-vault -> setup,
// locked/expired -> unlock, unlocked+fresh -> main. On a fresh boot
// the seed is never in memory, so a vault always routes to unlock —
// the persisted timestamp can never unlock anything by itself.
syncAutoLockControls();
showScreen(vaultSession.validateOnBoot({ hasVault: hasVault(), unlocked: !!seed }));
