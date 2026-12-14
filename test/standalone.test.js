// Standalone single-file build tests — app/kat-wallet-standalone.html.
// (1) Structural: the file is self-contained (emblem + wordmark inlined as
// base64, no local/external file references), and its hash-based CSP
// matches the exact inlined script/style bytes (recomputed here).
// (2) Browser: the file loads in jsdom, a wallet can be created, and the
// contributor toggle renders the decided rules + the honest "not
// connected" state against a stubbed bridge. Run:
//   node --test test/standalone.test.js   (or npm test)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';

const STANDALONE = 'app/kat-wallet-standalone.html';
const html = fs.readFileSync(STANDALONE, 'utf8');

const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
const cspMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/);

test('standalone: one inline script and one inline style, no external files', () => {
  assert.ok(scriptMatch, 'expected exactly one inline <script>');
  assert.ok(styleMatch, 'expected exactly one inline <style>');
  assert.equal((html.match(/<script/g) || []).length, 1, 'only one <script> tag');
  assert.equal((html.match(/<style/g) || []).length, 1, 'only one <style> tag');
  assert.ok(!html.includes('./bundle.js'), 'no bundle.js reference may survive');
  assert.ok(!html.includes('./styles.css'), 'no styles.css reference may survive');
  assert.ok(!html.includes('../assets/'), 'no local asset reference may survive');
  assert.ok(html.includes('<title>KAT Wallet — standalone single file (regtest)</title>'));
});

test('standalone: emblem (main logo) inlined x7, wordmark inlined x1', () => {
  const emblems = (html.match(/data:image\/png;base64,/g) || []).length;
  const wordmarks = (html.match(/data:image\/jpeg;base64,/g) || []).length;
  assert.equal(emblems, 7, 'emblem: header, balance, 2 tabs, detail + 2 bundle template strings');
  assert.equal(wordmarks, 1, 'wordmark: token details panel only');
  // The inlined emblem bytes must be the decided logo (same base64 head as the asset).
  const assetB64 = fs.readFileSync('assets/kat-emblem.png').toString('base64');
  assert.ok(html.includes('data:image/png;base64,' + assetB64.slice(0, 60)), 'inlined emblem matches assets/kat-emblem.png');
  const wmB64 = fs.readFileSync('assets/kat-wordmark.jpg').toString('base64');
  assert.ok(html.includes('data:image/jpeg;base64,' + wmB64.slice(0, 60)), 'inlined wordmark matches assets/kat-wordmark.jpg');
});

test('standalone: hash-based CSP matches the exact inlined bytes', () => {
  assert.ok(cspMatch, 'CSP meta tag must be present');
  const csp = cspMatch[1];
  const scriptHash = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');
  const styleHash = crypto.createHash('sha256').update(styleMatch[1], 'utf8').digest('base64');
  assert.ok(csp.includes(`script-src 'sha256-${scriptHash}'`), 'CSP script hash must match the inlined bundle');
  assert.ok(csp.includes(`style-src 'sha256-${styleHash}'`), 'CSP style hash must match the inlined CSS');
  assert.ok(csp.includes("img-src 'self' data:"), 'CSP must allow data: images (inlined logos)');
  assert.ok(csp.includes("default-src 'none'"), 'CSP default must stay none');
  assert.ok(!csp.includes('unsafe-inline'), 'CSP must not use unsafe-inline');
  assert.ok(!csp.includes('*'), 'CSP must not contain a wildcard');
});

test('standalone: corrected subsidy (12.375 KAT) and contributor markup present', () => {
  assert.ok(html.includes('12.375 KAT'), 'token facts must state the Q29 subsidy 12.375 KAT');
  assert.ok(!html.includes('12.5 KAT'), 'stale 12.5 KAT text must be gone');
  assert.ok(html.includes('id="contributor-toggle"'), 'contributor toggle must exist');
  assert.ok(html.includes('id="contributor-status"'), 'contributor status panel must exist');
  assert.ok(!html.includes('This switch does nothing yet'), 'stale "does nothing yet" note must be gone');
});

// --- jsdom browser check (stubbed bridge: no nodes needed) ---
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(250);
  }
}

test('standalone: loads in jsdom, wallet creates, contributor toggle renders rules honestly', async () => {
  const dom = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
  const { window } = dom;
  const { document } = window;
  try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
  window.prompt = () => 'stub-token'; // L-12: answer the token prompt instead of the removed test hook
  window.fetch = async (url, opts) => {
    const path = String(url).split('8787')[1] || '';
    const body = opts?.body ? JSON.parse(opts.body) : {};
    let payload;
    if (path === '/api/contributor') {
      payload = { available: false, reason: 'test: no live state published yet', rules: { bondKat: 1000, monthlyCapKat: 1000, epoch: 'monthly', rewardCurrency: 'KAT', tier1: 'perks only', tier2: 'reward-eligible (desktop contributor node)' }, live: null };
    } else if (path === '/api/balance') payload = { chain: body.chain, address: body.address, confirmedSat: 0, unconfirmedSat: 0, utxoCount: 0 };
    else if (path === '/api/status') payload = { kat: { ok: true, height: 1, chain: 'regtest', bestblockhash: '00' }, btc: { ok: true, height: 1, chain: 'regtest', bestblockhash: '00' } };
    else if (path === '/api/utxos') payload = { chain: body.chain, utxos: [], protectedKnown: true, protectedReason: null };
    else if (path === '/api/runes') payload = { chain: 'kat', connected: false, reason: 'stub: ord not connected', runes: [], inscriptions: [] };
    else if (path === '/api/history') payload = { chain: body.chain, transactions: [] };
    else if (path === '/api/feerate') payload = { chain: body.chain, feerateSatVb: 2, source: 'fallback', confTarget: 6 };
    else payload = { error: 'stubbed: ' + path };
    return { status: 200, json: async () => payload };
  };
  window.eval(scriptMatch[1]);

  const $ = (id) => document.getElementById(id);
  if ($('screen-setup').classList.contains('hidden')) throw new Error('setup screen should be visible');

  // Create a fresh wallet through the UI (throwaway jsdom vault).
  // The onboarding backup check (PSBT agent's area — drive it, don't
  // change it) gates the finish button: answer its 3 prompted words.
  $('btn-create').click();
  $('create-pass').value = 'test-password-123';
  $('create-pass2').value = 'test-password-123';
  $('local-only-check').checked = true;
  $('btn-gen').click();
  await waitFor(() => !$('words-box').classList.contains('hidden'), 'words shown after generate');
  if ($('backup-check-box').classList.contains('hidden')) throw new Error('backup check box must appear after generating words');
  $('wrote-down').checked = true;
  $('wrote-down').dispatchEvent(new window.Event('change', { bubbles: true }));
  if (!$('btn-finish-create').disabled) throw new Error('finish must stay disabled until the backup check passes');
  const readPrompt = () => [...$('backup-check-prompt').textContent.matchAll(/#(\d+)/g)].map((m) => Number(m[1]) - 1);
  const words = [...document.querySelectorAll('#words span')].map((s) => s.textContent.replace(/^\d+\./, ''));
  const pick = (word) => {
    const btn = [...document.querySelectorAll('#backup-check-words .word-pick')].find((b) => b.getAttribute('data-word') === word && !b.disabled);
    if (!btn) throw new Error('backup grid missing word: ' + word);
    btn.click();
  };
  for (const p of readPrompt()) pick(words[p]);
  if (!$('backup-check-status').textContent.includes('Correct')) throw new Error('correct backup answer must pass, got: ' + $('backup-check-status').textContent);
  if (!$('btn-finish-create').disabled) throw new Error('finish must still need the safety checklist');
  $('safety-check').checked = true;
  $('safety-check').dispatchEvent(new window.Event('change', { bubbles: true }));
  if ($('btn-finish-create').disabled) throw new Error('finish must enable after backup check + safety checklist');
  $('btn-finish-create').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after create', 30000);

  // Token details panel: wordmark + corrected subsidy.
  $('btn-kat-details').click();
  if ($('kat-details').classList.contains('hidden')) throw new Error('KAT details panel should open');
  const wm = document.querySelector('#kat-details img.logo-wordmark');
  assert.ok(wm, 'wordmark image must exist in the details panel');
  assert.ok(wm.src.startsWith('data:image/jpeg;base64,'), 'wordmark must be an inlined data: URL');
  assert.ok($('kat-details').textContent.includes('12.375 KAT'), 'details must state 12.375 KAT');

  // Contributor toggle: off by default, renders decided rules honestly when on.
  const toggle = $('contributor-toggle');
  assert.equal(toggle.checked, false, 'contributor toggle must be off by default');
  toggle.checked = true;
  toggle.dispatchEvent(new window.Event('change', { bubbles: true }));
  await waitFor(() => !$('contributor-status').classList.contains('hidden') && $('contributor-status').textContent.includes('Rewards node not connected'), 'contributor status renders');
  const panelText = $('contributor-status').textContent;
  assert.ok(panelText.includes('1,000 KAT'), 'panel must state the 1,000 KAT bond');
  assert.ok(panelText.includes('perks only'), 'panel must state phones earn perks only');
  assert.ok(panelText.includes('1,000 KAT/month'), 'panel must state the monthly cap');
  assert.ok(!panelText.includes('not built yet'), 'panel must not claim the feature is unbuilt');
  assert.equal(window.localStorage.getItem('kat-wallet-contributor-v1'), 'on', 'preference must persist');
  toggle.checked = false;
  toggle.dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.ok($('contributor-status').classList.contains('hidden'), 'panel hides when toggled off');
  assert.equal(window.localStorage.getItem('kat-wallet-contributor-v1'), 'off');
  window.close();
});

test('M-1: the standalone refuses to run framed (frame-buster inlined)', () => {
  // Regression: on the old code the standalone had no framing defence
  // at all — its frame-ancestors 'none' lives in a <meta> tag, which
  // browsers ignore, and a file opened from disk gets no HTTP header.
  // The frame-buster in the inlined bundle is the protection here.
  assert.match(html, /window\.top !== window\.self/, 'frame-buster must be inlined');
  assert.match(html, /refuses to run inside a frame/, 'frame-buster must refuse with a clear error');
  // The hash CSP must still match the inlined bytes AFTER the
  // frame-buster changed the bundle (the builder re-hashes on rebuild).
  const scriptHash = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');
  assert.ok(cspMatch[1].includes(`script-src 'sha256-${scriptHash}'`), 'script hash must match the inlined script incl. frame-buster');
});
