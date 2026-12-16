// Vault lifecycle / session / auto-lock tests (2026-12-16 brief).
// Pure logic from src/vault-lifecycle.js + jsdom integration driving
// the REAL bundled app (app/bundle.js — rebuild with `npm run build`).
// Uses the public test mnemonic (abandon x11 + about) — NEVER real funds.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';
import { encryptSeed } from '../src/core.js';
import {
  AUTO_LOCK_OPTIONS, DEFAULT_AUTO_LOCK_MINUTES, SETTINGS_KEY, SESSION_KEY,
  normalizeAutoLock, loadSettings, saveSettings,
  isSessionExpired, sessionExpiresAt, routeForState, VaultSession,
} from '../src/vault-lifecycle.js';

const MIN = 60_000;
function fakeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    map,
  };
}

// ---------------------------------------------------------- pure logic
test('auto-lock options are exactly [0,1,5,15,60,never], default 15', () => {
  assert.deepEqual(AUTO_LOCK_OPTIONS, [0, 1, 5, 15, 60, 'never']);
  assert.equal(DEFAULT_AUTO_LOCK_MINUTES, 15);
  assert.equal(normalizeAutoLock('never'), 'never');
  assert.equal(normalizeAutoLock('5'), 5);
  assert.equal(normalizeAutoLock(0), 0);
  // Corrupt/hand-edited values fail safe to 15 — never silently 'never'.
  for (const bad of [undefined, null, '', 'banana', 7, -1, NaN, {}, []]) {
    assert.equal(normalizeAutoLock(bad), 15, `bad value ${String(bad)} must default to 15`);
  }
});

test('expiry logic: boundary, 0 immediate, never, missing/future fail closed', () => {
  const t0 = 1_700_000_000_000;
  assert.equal(isSessionExpired({ autoLockMinutes: 15, lastActiveTimestamp: t0, now: t0 + 15 * MIN - 1 }), false);
  assert.equal(isSessionExpired({ autoLockMinutes: 15, lastActiveTimestamp: t0, now: t0 + 15 * MIN }), true, 'at the limit = expired');
  assert.equal(isSessionExpired({ autoLockMinutes: 1, lastActiveTimestamp: t0, now: t0 + MIN }), true);
  assert.equal(isSessionExpired({ autoLockMinutes: 60, lastActiveTimestamp: t0, now: t0 + 59 * MIN }), false);
  assert.equal(isSessionExpired({ autoLockMinutes: 0, lastActiveTimestamp: t0, now: t0 }), true, '0 locks immediately');
  assert.equal(isSessionExpired({ autoLockMinutes: 'never', lastActiveTimestamp: t0, now: t0 + 365 * 24 * 60 * MIN }), false);
  assert.equal(isSessionExpired({ autoLockMinutes: 15, lastActiveTimestamp: null, now: t0 }), true, 'no timestamp = no session');
  assert.equal(isSessionExpired({ autoLockMinutes: 15, lastActiveTimestamp: NaN, now: t0 }), true);
  assert.equal(isSessionExpired({ autoLockMinutes: 15, lastActiveTimestamp: t0 + MIN, now: t0 }), true, 'future timestamp (clock moved back) fails closed');
  assert.equal(sessionExpiresAt({ autoLockMinutes: 5, lastActiveTimestamp: t0 }), t0 + 5 * MIN);
  assert.equal(sessionExpiresAt({ autoLockMinutes: 'never', lastActiveTimestamp: t0 }), null);
});

test('routing: no-vault->setup, locked/expired->unlock, unlocked+fresh->main', () => {
  assert.equal(routeForState({ hasVault: false, unlocked: false, expired: false }), 'setup');
  assert.equal(routeForState({ hasVault: false, unlocked: true, expired: true }), 'setup');
  assert.equal(routeForState({ hasVault: true, unlocked: false, expired: false }), 'unlock');
  assert.equal(routeForState({ hasVault: true, unlocked: true, expired: true }), 'unlock', 'expired overrides unlocked');
  assert.equal(routeForState({ hasVault: true, unlocked: true, expired: false }), 'main');
});

test('settings persistence: round-trip, corrupt blob defaults, non-secret only', () => {
  const storage = fakeStorage();
  assert.deepEqual(loadSettings(storage), { autoLockMinutes: 15 }, 'unset -> default 15');
  saveSettings(storage, { autoLockMinutes: 'never', mnemonic: 'must not persist' });
  assert.deepEqual(loadSettings(storage), { autoLockMinutes: 'never' });
  assert.ok(!storage.getItem(SETTINGS_KEY).includes('must not persist'), 'only the setting is stored');
  saveSettings(storage, { autoLockMinutes: 5 });
  assert.deepEqual(loadSettings(storage), { autoLockMinutes: 5 });
  storage.setItem(SETTINGS_KEY, '{corrupt json');
  assert.deepEqual(loadSettings(storage), { autoLockMinutes: 15 });
  storage.setItem(SETTINGS_KEY, JSON.stringify({ autoLockMinutes: 'banana' }));
  assert.deepEqual(loadSettings(storage), { autoLockMinutes: 15 });
});

test('VaultSession: debounced touch, heartbeat expiry, visibility, lock clearing', () => {
  let now = 1_700_000_000_000;
  let unlocked = true;
  const locks = [];
  const storage = fakeStorage();
  let heartbeatFn = null;
  const session = new VaultSession({
    storage,
    now: () => now,
    isUnlocked: () => unlocked,
    onLock: (reason) => { locks.push(reason); unlocked = false; },
    setIntervalFn: (fn) => { heartbeatFn = fn; return 42; },
    clearIntervalFn: () => { heartbeatFn = null; },
  });
  session.setAutoLock(5);
  session.startSession();
  assert.equal(JSON.parse(storage.getItem(SESSION_KEY)).lastActiveTimestamp, now);
  assert.ok(heartbeatFn, 'heartbeat armed on session start');

  // Debounce: touches inside 5s move in-memory activity but do not
  // rewrite the persisted marker; after 5s they persist again.
  now += 1000; session.touchSession();
  assert.equal(session.lastActiveTimestamp, now);
  assert.equal(JSON.parse(storage.getItem(SESSION_KEY)).lastActiveTimestamp, now - 1000, 'persist debounced');
  now += 5000; session.touchSession();
  assert.equal(JSON.parse(storage.getItem(SESSION_KEY)).lastActiveTimestamp, now, 'persist after debounce window');

  // Heartbeat before the limit: no lock. At the limit: lock + clear.
  now += 5 * MIN - 1; heartbeatFn();
  assert.deepEqual(locks, []);
  now += 1; heartbeatFn();
  assert.deepEqual(locks, ['expired']);
  assert.equal(storage.getItem(SESSION_KEY), null, 'lock drops the session marker');
  assert.equal(session.lastActiveTimestamp, null);
  assert.equal(heartbeatFn, null, 'lock stops the heartbeat');

  // Touches while locked manufacture no session.
  assert.equal(session.touchSession(), false);
  assert.equal(storage.getItem(SESSION_KEY), null);

  // Visibility: hidden flushes, visible validates BEFORE touching —
  // returning after the limit locks instead of extending.
  unlocked = true;
  session.startSession();
  const tVisible = now;
  session.handleVisibilityChange('hidden');
  assert.equal(JSON.parse(storage.getItem(SESSION_KEY)).lastActiveTimestamp, tVisible, 'hidden flushes last-active');
  now += 5 * MIN;
  assert.equal(session.handleVisibilityChange('visible'), true, 'expired on return');
  assert.deepEqual(locks, ['expired', 'expired']);
  assert.equal(unlocked, false);

  // Never: no expiry however long.
  unlocked = true;
  session.setAutoLock('never');
  session.startSession();
  now += 365 * 24 * 60 * MIN;
  assert.equal(session.checkExpiry(), false);
  assert.equal(session.handleVisibilityChange('visible'), false);
});

test('VaultSession.validateOnBoot: expired marker dropped, fresh marker never unlocks', () => {
  const now = 1_700_000_000_000;
  const expiredStorage = fakeStorage({
    [SETTINGS_KEY]: JSON.stringify({ autoLockMinutes: 15 }),
    [SESSION_KEY]: JSON.stringify({ lastActiveTimestamp: now - 16 * MIN }),
  });
  const s1 = new VaultSession({ storage: expiredStorage, now: () => now, isUnlocked: () => false });
  assert.equal(s1.validateOnBoot({ hasVault: true, unlocked: false }), 'unlock');
  assert.equal(expiredStorage.getItem(SESSION_KEY), null, 'expired marker cleared on boot');
  assert.equal(s1.validateOnBoot({ hasVault: false, unlocked: false }), 'setup');

  const freshStorage = fakeStorage({
    [SETTINGS_KEY]: JSON.stringify({ autoLockMinutes: 15 }),
    [SESSION_KEY]: JSON.stringify({ lastActiveTimestamp: now }),
  });
  const s2 = new VaultSession({ storage: freshStorage, now: () => now, isUnlocked: () => false });
  assert.equal(s2.validateOnBoot({ hasVault: true, unlocked: false }), 'unlock',
    'a fresh timestamp alone must NOT unlock — the seed is memory-only');
  assert.equal(s2.validateOnBoot({ hasVault: true, unlocked: true }), 'main');
});

// ------------------------------------------------------- jsdom app
const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const TEST_PASSWORD = 'vault-lifecycle-password';
const VAULT_KEY = 'kat-wallet-vault-v1';
const html = fs.readFileSync('app/index.html', 'utf8');
const bundle = fs.readFileSync('app/bundle.js', 'utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(100);
  }
}
function bootDom({ beforeParse = null } = {}) {
  const opts = { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true };
  if (beforeParse) opts.beforeParse = beforeParse;
  const dom = new JSDOM(html, opts);
  const { window } = dom;
  const { document } = window;
  try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
  window.fetch = async (url) => {
    const path = String(url).replace('http://127.0.0.1:8787', '');
    const out = path === '/api/balance' ? { confirmedSat: 0 }
      : path === '/api/status' ? { kat: { ok: true, height: 1, chain: 'regtest', bestblockhash: 'a'.repeat(64) }, btc: { ok: true, height: 1, chain: 'regtest', bestblockhash: 'b'.repeat(64) } }
      : path === '/api/runes' ? { connected: false, reason: 'stub', runes: [], inscriptions: [] }
      : { error: 'stub has no ' + path };
    return { status: out.error ? 500 : 200, json: async () => out };
  };
  window.prompt = () => 'test-token';
  window.confirm = () => true;
  window.eval(bundle);
  return { dom, window, document, $: (id) => document.getElementById(id) };
}
async function restoreAndUnlock($) {
  $('btn-restore').click();
  $('restore-phrase').value = TEST_MNEMONIC;
  $('restore-pass').value = TEST_PASSWORD;
  $('restore-pass2').value = TEST_PASSWORD;
  $('btn-do-restore').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after restore');
}

test('app routing: no vault -> setup; vault + expired session -> unlock, no account data', async () => {
  const fresh = bootDom();
  assert.equal(fresh.$('screen-setup').classList.contains('hidden'), false, 'no vault -> setup');
  assert.equal(fresh.$('btn-lock-now-header').classList.contains('hidden'), true, 'no Lock Now while locked/setup');
  fresh.window.close();

  const blob = await encryptSeed(new TextEncoder().encode(TEST_MNEMONIC), TEST_PASSWORD);
  const { window, $ } = bootDom({
    beforeParse(w) {
      w.localStorage.setItem(VAULT_KEY, blob);
      w.localStorage.setItem(SETTINGS_KEY, JSON.stringify({ autoLockMinutes: 15 }));
      w.localStorage.setItem(SESSION_KEY, JSON.stringify({ lastActiveTimestamp: Date.now() - 16 * MIN }));
    },
  });
  assert.equal($('screen-unlock').classList.contains('hidden'), false, 'expired session -> unlock before account data');
  assert.equal($('screen-main').classList.contains('hidden'), true);
  assert.equal(window.localStorage.getItem(SESSION_KEY), null, 'expired marker dropped at boot');
  assert.equal($('recv-addr').textContent, '…', 'no address rendered while locked');
  // Existing (legacy) vault still unlocks — no format breakage.
  $('unlock-pass').value = TEST_PASSWORD;
  $('btn-unlock').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'legacy vault unlocks to main');
  assert.ok($('recv-addr').textContent.startsWith('bcrt1p'));
  assert.equal($('btn-lock-now-header').classList.contains('hidden'), false, 'header Lock Now while unlocked');
  assert.ok(window.localStorage.getItem(SESSION_KEY), 'unlock starts a session marker');
  window.close();
});

test('app settings: selector persists, Never warning shows, no fake connected sites', async () => {
  const { window, $ } = bootDom();
  await restoreAndUnlock($);
  assert.equal($('settings-autolock').value, '15', 'default 15 selected');
  assert.equal($('autolock-never-warning').classList.contains('hidden'), true);
  assert.ok($('connected-sites-note').textContent.includes('no dApp connection feature'),
    'standalone honestly states there are no connected sites');

  const sel = $('settings-autolock');
  sel.value = 'never';
  sel.dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('autolock-never-warning').classList.contains('hidden'), false, 'Never warning banner visible');
  assert.ok($('autolock-never-warning').textContent.includes('auto-lock is set to Never'));
  assert.deepEqual(JSON.parse(window.localStorage.getItem(SETTINGS_KEY)), { autoLockMinutes: 'never' });
  assert.equal($('screen-main').classList.contains('hidden'), false, 'Never does not lock');

  sel.value = '5';
  sel.dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('autolock-never-warning').classList.contains('hidden'), true, 'warning hides again');
  assert.deepEqual(JSON.parse(window.localStorage.getItem(SETTINGS_KEY)), { autoLockMinutes: 5 });
  window.close();
});

test('app lock: Lock Now clears secrets/DOM/session, emits vaultLocked, routes to unlock', async () => {
  const { window, document, $ } = bootDom();
  await restoreAndUnlock($);
  $('seed-pass').value = TEST_PASSWORD;
  $('btn-show-seed').click();
  await waitFor(() => $('seed-words').querySelectorAll('span').length === 12, 'seed panel shown');
  $('send-to').value = 'bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
  const events = [];
  window.addEventListener('vaultLocked', (e) => events.push(e.detail.reason));
  $('btn-lock-now-header').click();
  assert.equal($('screen-unlock').classList.contains('hidden'), false, 'routed to unlock');
  assert.equal($('screen-main').classList.contains('hidden'), true);
  assert.equal($('btn-lock-now-header').classList.contains('hidden'), true);
  assert.deepEqual(events, ['manual'], 'vaultLocked emitted once with reason');
  assert.equal($('seed-words').innerHTML, '');
  assert.equal(document.body.textContent.includes(TEST_MNEMONIC), false, 'zero phrase traces in DOM after lock');
  assert.equal($('send-to').value, '');
  assert.equal($('recv-addr').textContent, '…');
  assert.equal($('bal-kat').textContent, '…');
  assert.equal(window.localStorage.getItem(SESSION_KEY), null, 'session marker dropped on lock');
  // And it unlocks again with the same password.
  $('unlock-pass').value = TEST_PASSWORD;
  $('btn-unlock').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'unlock after Lock Now');
  window.close();
});

test('app auto-lock: choosing 0 minutes locks immediately with vaultLocked(expired)', async () => {
  const { window, $ } = bootDom();
  await restoreAndUnlock($);
  const events = [];
  window.addEventListener('vaultLocked', (e) => events.push(e.detail.reason));
  const sel = $('settings-autolock');
  sel.value = '0';
  sel.dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('screen-unlock').classList.contains('hidden'), false, '0 = immediate lock');
  assert.deepEqual(events, ['expired']);
  assert.deepEqual(JSON.parse(window.localStorage.getItem(SETTINGS_KEY)), { autoLockMinutes: 0 });
  assert.equal(window.localStorage.getItem(SESSION_KEY), null);
  window.close();
});
