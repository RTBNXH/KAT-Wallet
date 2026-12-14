// RTW-01 lock/wipe phrase clearing + RTW-05 reload-restore regression tests.
// Drives the REAL bundled app (app/bundle.js) in jsdom with a STUBBED bridge
// (no nodes needed): balances are canned so discovery can be exercised
// offline. Uses the public test mnemonic (abandon x11 + about) — NEVER real
// funds. Run: node --test test/lock-clear.test.js   (or npm test)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';
import {
  NETWORKS, mnemonicToSeed, deriveTaproot, encryptSeed,
} from '../src/core.js';

const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const TEST_PASSWORD = 'lock-clear-password';
const VAULT_KEY = 'kat-wallet-vault-v1';
const ADDR_STATE_KEY = 'kat-wallet-addr-state-v1';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(100);
  }
}

const html = fs.readFileSync('app/index.html', 'utf8');
const bundle = fs.readFileSync('app/bundle.js', 'utf8');
const seed = mnemonicToSeed(TEST_MNEMONIC);
const katAddr = (change, index) => deriveTaproot(seed, NETWORKS.katRegtest, { account: 0, change, index }).address;
const btcAddr = (change, index) => deriveTaproot(seed, NETWORKS.btcRegtest, { account: 0, change, index }).address;

// Canned bridge: KAT funds live at receive[7] (past the old fixed scan of
// 5 — RTW-05); BTC funds at receive[0]. Everything else is empty.
const balances = new Map([
  [katAddr(0, 7), 500000000],
  [btcAddr(0, 0), 100000000],
]);
function stubFetch(url, opts) {
  const path = String(url).replace('http://127.0.0.1:8787', '');
  const body = opts?.body ? JSON.parse(opts.body) : {};
  let out;
  if (path === '/api/balance') {
    out = { chain: body.chain, address: body.address, confirmedSat: balances.get(body.address) || 0, unconfirmedSat: 0, utxoCount: balances.has(body.address) ? 1 : 0 };
  } else if (path === '/api/status') {
    out = { kat: { ok: true, height: 100, bestblockhash: 'a'.repeat(64), chain: 'regtest' }, btc: { ok: true, height: 100, bestblockhash: 'b'.repeat(64), chain: 'regtest' } };
  } else if (path === '/api/runes') {
    out = { chain: 'kat', connected: false, reason: 'stub — no ord index in this test', runes: [], inscriptions: [] };
  } else if (path === '/api/feerate') {
    out = { chain: body.chain, feerateSatVb: 2, source: 'fallback' };
  } else {
    out = { error: 'stub has no ' + path };
  }
  return Promise.resolve({ status: out.error ? 500 : 200, json: async () => out });
}

function bootDom({ beforeParse = null } = {}) {
  const opts = { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true };
  if (beforeParse) opts.beforeParse = beforeParse;
  const dom = new JSDOM(html, opts);
  const { window } = dom;
  const { document } = window;
  try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
  window.fetch = stubFetch;
  window.prompt = () => 'test-token'; // L-12: answer the token prompt instead of the removed test hook
  window.confirm = () => true; // jsdom has no confirm(); wipe needs two yeses
  window.eval(bundle);
  return { dom, window, document, $: (id) => document.getElementById(id) };
}

// Backup-check driver for the create flow: reads the prompted positions
// from #backup-check-prompt, reads the 12 words from #words, and clicks
// the matching word buttons in the prompted order.
function completeBackupCheck($) {
  const prompt = $('backup-check-prompt').textContent;
  const positions = [...prompt.matchAll(/#(\d+)/g)].map((m) => Number(m[1]) - 1);
  assert.equal(positions.length, 3, 'backup check should ask for 3 words, got: ' + prompt);
  const spans = [...$('words').querySelectorAll('span')];
  assert.equal(spans.length, 12);
  const words = spans.map((s) => s.textContent.replace(/^\d+\./, ''));
  for (const pos of positions) {
    const word = words[pos];
    const btn = [...$('backup-check-words').querySelectorAll('.word-pick')].find((b) => b.getAttribute('data-word') === word && !b.disabled);
    assert.ok(btn, 'backup grid should offer word: ' + word);
    btn.click();
  }
  assert.ok($('backup-check-status').textContent.includes('Correct'), 'backup check should pass with the right words in order, got: ' + $('backup-check-status').textContent);
}

test('backup verification: a wrong answer fails, re-picks, and the right answer then passes', async () => {
  const { window, document, $ } = bootDom();
  $('btn-create').click();
  $('create-pass').value = TEST_PASSWORD;
  $('create-pass2').value = TEST_PASSWORD;
  $('local-only-check').checked = true;
  $('btn-gen').click();
  const spans = [...$('words').querySelectorAll('span')];
  const words = spans.map((s) => s.textContent.replace(/^\d+\./, ''));
  const positions = [...$('backup-check-prompt').textContent.matchAll(/#(\d+)/g)].map((m) => Number(m[1]) - 1);
  // Wrong by construction: same first two taps, but the LAST tap is a
  // word that is definitely not the required one.
  const wrongLast = words.findIndex((w, i) => w !== words[positions[2]]);
  assert.ok(wrongLast >= 0, 'there must be a word different from the required last word');
  const pickWord = (word) => {
    const btn = [...$('backup-check-words').querySelectorAll('.word-pick')].find((b) => b.getAttribute('data-word') === word && !b.disabled);
    assert.ok(btn, 'backup grid should offer word: ' + word);
    btn.click();
  };
  pickWord(words[positions[0]]);
  pickWord(words[positions[1]]);
  pickWord(words[wrongLast]);
  assert.ok($('backup-check-status').textContent.includes('not the right words'), 'wrong answer must be refused, got: ' + $('backup-check-status').textContent);
  assert.equal($('btn-finish-create').disabled, true, 'finish must stay disabled after a failed check');
  // A fresh set is drawn — complete it correctly this time.
  completeBackupCheck($);
  $('safety-check').checked = true;
  $('safety-check').dispatchEvent(new window.Event('change', { bubbles: true }));
  $('wrote-down').checked = true;
  $('wrote-down').dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('btn-finish-create').disabled, false, 'finish enables after the check passes on retry');
  $('btn-finish-create').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after create');
  window.close();
});

test('RTW-01: lock clears every phrase trace from the DOM; unlock still works', async () => {
  const { window, document, $ } = bootDom();
  // Create path: generate words, PROVE they were saved (backup check),
  // finish, then show the seed panel too.
  $('btn-create').click();
  $('create-pass').value = TEST_PASSWORD;
  $('create-pass2').value = TEST_PASSWORD;
  $('local-only-check').checked = true;
  $('btn-gen').click();
  assert.equal($('words').textContent.trim().length > 0, true, 'creation words should render');
  assert.equal($('words').querySelectorAll('span').length, 12);
  // Backup verification gates the finish button: ticking the box alone
  // must NOT enable it.
  assert.equal($('backup-check-box').classList.contains('hidden'), false, 'backup check should appear after generating words');
  $('wrote-down').checked = true;
  $('wrote-down').dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('btn-finish-create').disabled, true, 'finish must stay disabled until the backup check passes');
  completeBackupCheck($);
  assert.equal($('btn-finish-create').disabled, true, 'finish still needs the safety checklist');
  $('safety-check').checked = true;
  $('safety-check').dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('btn-finish-create').disabled, false, 'finish enables after backup check + safety checklist');
  $('btn-finish-create').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after create');
  // Creation words must already be gone from the DOM after finish (RTW-01).
  assert.equal($('words').innerHTML, '', '#words must be cleared after wallet creation');
  $('seed-pass').value = TEST_PASSWORD;
  $('btn-show-seed').click();
  await waitFor(() => $('seed-words').querySelectorAll('span').length === 12, 'password-gated seed panel shows the 12 words');
  // Simulate a typed-but-unsubmitted restore phrase + send fields.
  $('restore-phrase').value = TEST_MNEMONIC;
  $('send-to').value = katAddr(0, 1);
  $('send-amount').value = '1';
  // Lock.
  $('btn-lock').click();
  await waitFor(() => !$('screen-unlock').classList.contains('hidden'), 'lock screen');
  assert.equal($('words').innerHTML, '');
  assert.equal($('seed-words').innerHTML, '');
  assert.equal(document.body.textContent.includes(TEST_MNEMONIC), false, 'no phrase text may remain anywhere in the DOM after lock');
  assert.equal($('restore-phrase').value, '');
  assert.equal($('create-pass').value, '');
  assert.equal($('create-pass2').value, '');
  assert.equal($('send-to').value, '');
  assert.equal($('send-amount').value, '');
  assert.equal($('words-box').classList.contains('hidden'), true);
  assert.equal($('seed-box').classList.contains('hidden'), true);
  assert.equal($('send-review').classList.contains('hidden'), true);
  // Unlock again with the same password — the vault is intact, the seed
  // re-derives, and the wallet works (lock cleared memory, not the vault).
  $('unlock-pass').value = TEST_PASSWORD;
  $('btn-unlock').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'unlock back to main');
  assert.ok($('recv-addr').textContent.startsWith('bcrt1p'));
  window.close();
});

test('RTW-01: wipe clears phrase traces and deletes the vault', async () => {
  const { window, document, $ } = bootDom();
  $('btn-restore').click();
  $('restore-phrase').value = TEST_MNEMONIC;
  $('restore-pass').value = TEST_PASSWORD;
  $('restore-pass2').value = TEST_PASSWORD;
  $('btn-do-restore').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after restore');
  $('seed-pass').value = TEST_PASSWORD;
  $('btn-show-seed').click();
  await waitFor(() => $('seed-words').textContent.includes('abandon'), 'password-gated seed panel shows the words');
  // L-1: advance the receive index first, so there IS address-usage state
  // to forget — a wipe must not leave it behind for the next wallet.
  $('btn-new-addr').click();
  $('btn-new-addr').click();
  assert.ok(window.localStorage.getItem('kat-wallet-addr-state-v1'), 'address state should be persisted before wipe');
  $('btn-wipe').click(); // confirm stubbed to true, twice
  await waitFor(() => !$('screen-setup').classList.contains('hidden'), 'setup screen after wipe');
  assert.equal(window.localStorage.getItem(VAULT_KEY), null, 'vault must be deleted');
  assert.equal(window.localStorage.getItem('kat-wallet-addr-state-v1'), null, 'L-1: address-usage state must be deleted by wipe');
  assert.equal($('seed-words').innerHTML, '');
  assert.equal($('words').innerHTML, '');
  assert.equal(document.body.textContent.includes(TEST_MNEMONIC), false, 'no phrase text may remain anywhere in the DOM after wipe');
  window.close();
});

test('RTW-05: reload restores the last-used address and discovery finds funds at index 7', async () => {
  // Simulate a reload: a fresh window whose localStorage already holds the
  // vault + the persisted address state (recv 7 on KAT).
  const blob = await encryptSeed(new TextEncoder().encode(TEST_MNEMONIC), TEST_PASSWORD);
  const { window, document, $ } = bootDom({
    beforeParse(w) {
      w.localStorage.setItem(VAULT_KEY, blob);
      w.localStorage.setItem(ADDR_STATE_KEY, JSON.stringify({ kat: { recv: 7, nextChange: 2 }, btc: { recv: 0, nextChange: 0 } }));
    },
  });
  assert.equal($('screen-unlock').classList.contains('hidden'), false, 'vault present → unlock screen');
  $('unlock-pass').value = TEST_PASSWORD;
  $('btn-unlock').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after unlock');
  // Discovery must find the 5 KAT at receive[7] (past the old fixed scan)
  // and the receive screen must show that last-used address, not index 0.
  await waitFor(() => $('bal-kat').textContent === '5' ? '5' : null, 'KAT balance 5 from receive[7]', 30000);
  await waitFor(() => $('recv-addr').textContent === katAddr(0, 7) ? katAddr(0, 7) : null, 'receive address is index 7', 30000);
  assert.equal($('recv-addr').textContent, katAddr(0, 7));
  assert.equal($('bal-btc').textContent, '1');
  const saved = JSON.parse(window.localStorage.getItem(ADDR_STATE_KEY));
  assert.equal(saved.kat.recv, 7, 'last-used receive index persisted');
  window.close();
});
