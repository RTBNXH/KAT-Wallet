// UniSat-style setup redesign tests: vault JSON migration (legacy string
// vaults keep unlocking), real BIP39 passphrase, 12/24-word import,
// live KAT Taproot previews with honestly-unavailable address types,
// account/network switching, password-gated phrase reveal, and the
// obsidian/amber theme. Public test mnemonic only — never real funds.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';
import {
  NETWORKS, mnemonicToSeed, deriveTaproot, encryptSeed, encryptVault, decryptVault,
  parseVaultPlaintext, validImportWordCount, passwordStrength, derivationPath,
  previewAccounts, previewKatAddressTypes, truncateAddress, buildPsbt, getChangeAddress,
} from '../src/core.js';

const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const TEST_24 = 'abandon '.repeat(23) + 'art';
const PASS = 'redesign-test-password';

test('vault: legacy encrypted-mnemonic string still unlocks (no wipe, no migration needed)', async () => {
  const blob = await encryptSeed(new TextEncoder().encode(TEST_MNEMONIC), PASS);
  const vault = await decryptVault(blob, PASS);
  assert.equal(vault.mnemonic, TEST_MNEMONIC);
  assert.equal(vault.bip39Passphrase, '');
  assert.equal(vault.account, 0);
  assert.equal(vault.legacy, true);
  await assert.rejects(() => decryptVault(blob, 'wrong password'));
});

test('vault: JSON payload carries BIP39 passphrase/account/network inside the encryption', async () => {
  const blob = await encryptVault({ mnemonic: TEST_MNEMONIC, bip39Passphrase: 'extra-word', account: 2, network: 'katTest' }, PASS);
  assert.ok(!blob.includes('extra-word') && !blob.includes('abandon'), 'secrets must not appear in the stored blob');
  const vault = await decryptVault(blob, PASS);
  assert.deepEqual(
    { m: vault.mnemonic, p: vault.bip39Passphrase, a: vault.account, n: vault.network, legacy: vault.legacy },
    { m: TEST_MNEMONIC, p: 'extra-word', a: 2, n: 'katTest', legacy: false },
  );
  assert.throws(() => parseVaultPlaintext('{"kind":"other"}'), /not recognised/);
});

test('BIP39 passphrase derives a different wallet; empty passphrase is legacy-identical', () => {
  const plain = mnemonicToSeed(TEST_MNEMONIC);
  const empty = mnemonicToSeed(TEST_MNEMONIC, '');
  const withPass = mnemonicToSeed(TEST_MNEMONIC, 'extra-word');
  assert.deepEqual(Buffer.from(empty), Buffer.from(plain));
  const a = deriveTaproot(plain, NETWORKS.katMain, { account: 0 }).address;
  const b = deriveTaproot(withPass, NETWORKS.katMain, { account: 0 }).address;
  assert.ok(a.startsWith('kat1p') && b.startsWith('kat1p'));
  assert.notEqual(a, b);
});

test('import word counts: 12 and 24 valid, others refused', () => {
  assert.equal(validImportWordCount(TEST_MNEMONIC), 12);
  assert.equal(validImportWordCount(TEST_24), 24);
  assert.equal(validImportWordCount('abandon abandon'), 0);
  assert.equal(validImportWordCount(TEST_MNEMONIC + ' abandon'), 0);
});

test('previews: kat1/tkat/bcrt Taproot live, other types unavailable, no private keys', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const rows = previewKatAddressTypes(seed, 0);
  assert.ok(rows[0].address.startsWith('kat1p'));
  assert.ok(rows[1].address.startsWith('tkat1p'));
  assert.ok(rows[2].address.startsWith('bcrt1p'));
  for (const r of rows.slice(3)) {
    assert.equal(r.available, false);
    assert.equal(r.address, null);
    assert.match(r.reason, /Unavailable/);
  }
  const accts = previewAccounts(seed, NETWORKS.katMain, { count: 3 });
  assert.deepEqual(accts.map((a) => a.label), ['Account 1', 'Account 2', 'Account 3']);
  assert.deepEqual(accts.map((a) => a.path), [derivationPath(0), derivationPath(1), derivationPath(2)]);
  assert.ok(accts.every((a) => a.balance === 'UNKNOWN' && a.address.startsWith('kat1p')));
  assert.equal(new Set(accts.map((a) => a.address)).size, 3);
  assert.ok(!JSON.stringify({ rows, accts }).includes('privateKey'));
  assert.equal(truncateAddress(accts[0].address).includes('…'), true);
});

test('password strength + account-aware change address', () => {
  assert.equal(passwordStrength('').score, 0);
  assert.ok(passwordStrength('correct-horse-battery-staple-99!').score >= 3);
  assert.ok(passwordStrength('short').score < passwordStrength('a-much-longer-password-123').score);
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const utxo = { txid: '11'.repeat(32), vout: 0, value: 100000, derivation: { account: 1, change: 0, index: 0 } };
  const dest = deriveTaproot(seed, NETWORKS.katRegtest, { account: 1, change: 0, index: 5 }).address;
  const built = buildPsbt({ network: NETWORKS.katRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 50000, feeSat: 1000, changeIndex: 0, account: 1 });
  assert.equal(built.changeAddress, getChangeAddress(seed, NETWORKS.katRegtest, 0, 1));
  assert.notEqual(built.changeAddress, getChangeAddress(seed, NETWORKS.katRegtest, 0, 0));
});

test('theme: obsidian/amber tokens present in styles.css', () => {
  const css = fs.readFileSync('app/styles.css', 'utf8');
  for (const token of ['#0F0F0F', '#1A1A1A', '#2A2A2A', '#F59E0B', 'max-width: 600px', 'repeat(3, 1fr)', 'blur(6px)']) {
    assert.ok(css.includes(token), 'styles.css must contain ' + token);
  }
});

// --- UI flow in jsdom with a stubbed bridge ---
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(100);
  }
}
function bootDom() {
  const html = fs.readFileSync('app/index.html', 'utf8');
  const bundle = fs.readFileSync('app/bundle.js', 'utf8');
  const dom = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
  const { window } = dom;
  try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
  window.prompt = () => 'test-token';
  window.confirm = () => true;
  window.fetch = async (url, opts) => {
    const path = String(url).replace('http://127.0.0.1:8787', '');
    const body = opts?.body ? JSON.parse(opts.body) : {};
    let out;
    if (path === '/api/balance') out = { chain: body.chain, address: body.address, confirmedSat: 0, unconfirmedSat: 0, utxoCount: 0 };
    else if (path === '/api/status') out = { kat: { ok: true, height: 1, chain: 'regtest', bestblockhash: 'a'.repeat(64) }, btc: { ok: true, height: 1, chain: 'regtest', bestblockhash: 'b'.repeat(64) } };
    else if (path === '/api/runes') out = { chain: 'kat', connected: false, reason: 'stub', runes: [], inscriptions: [] };
    else if (path === '/api/utxos') out = { chain: body.chain, utxos: [], protectedKnown: true, protectedReason: null };
    else if (path === '/api/history') out = { chain: body.chain, transactions: [] };
    else if (path === '/api/feerate') out = { chain: body.chain, feerateSatVb: 2, source: 'fallback' };
    else out = { error: 'stub has no ' + path };
    return { status: out.error ? 500 : 200, json: async () => out };
  };
  window.eval(bundle);
  return { window, document: window.document, $: (id) => window.document.getElementById(id) };
}

test('UI: welcome, import preview + passphrase, dashboard, settings switching, gated phrase', async () => {
  const { window, document, $ } = bootDom();
  assert.equal($('btn-create').textContent, 'Create new wallet');
  assert.equal($('btn-restore').textContent, 'I already have a wallet');

  // Private-key tab: honestly unavailable, no key input offered.
  $('btn-restore').click();
  $('import-tab-privkey').click();
  assert.ok($('import-privkey-box').textContent.includes('unavailable'));
  assert.equal($('import-privkey-box').querySelector('input,textarea'), null);
  $('import-tab-phrase').click();

  // Live account discovery preview with UNKNOWN balances + scan more.
  $('restore-phrase').value = TEST_MNEMONIC;
  $('restore-phrase').dispatchEvent(new window.Event('input', { bubbles: true }));
  assert.ok($('restore-phrase-status').textContent.includes('Valid 12-word'));
  assert.ok($('restore-accounts').textContent.includes('Account 3'));
  assert.ok($('restore-accounts').textContent.includes('UNKNOWN'));
  assert.ok($('restore-accounts').textContent.includes('kat1p'));
  $('btn-scan-more-accounts').click();
  assert.ok($('restore-accounts').textContent.includes('Account 6'));

  // Import Account 2 with a BIP39 passphrase.
  $('restore-account').value = '1';
  $('restore-bip39-pass').value = 'extra-word';
  $('restore-pass').value = PASS;
  $('restore-pass2').value = PASS;
  $('btn-do-restore').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main after import');
  const expectedSeed = mnemonicToSeed(TEST_MNEMONIC, 'extra-word');
  const expectedBcrt = deriveTaproot(expectedSeed, NETWORKS.katRegtest, { account: 1, change: 0, index: 0 }).address;
  assert.equal($('recv-addr').textContent, expectedBcrt);
  assert.equal($('account-pill').textContent, 'Account 2');
  assert.ok($('network-pill').textContent.includes('bcrt'));
  assert.ok($('dash-addr').textContent.includes('…'), 'dashboard address is truncated');
  assert.ok($('qr-box').textContent.includes('QR unavailable'));
  assert.ok($('receive-address-types').textContent.includes('Native SegWit'));
  assert.ok($('receive-address-types').textContent.includes('Unavailable'));
  const vault = await decryptVault(window.localStorage.getItem('kat-wallet-vault-v1'), PASS);
  assert.equal(vault.bip39Passphrase, 'extra-word');
  assert.equal(vault.account, 1);

  // Bottom nav maps Tokens/Collectibles/Activity to the existing panes.
  $('nav-tokens').click();
  assert.equal($('pane-runes').classList.contains('hidden'), false);
  $('nav-activity').click();
  assert.equal($('pane-history').classList.contains('hidden'), false);
  $('nav-home').click();
  assert.equal($('pane-receive').classList.contains('hidden'), false);

  // Network switch: real tkat derivation, preview-only note.
  $('settings-network').value = 'katTest';
  $('settings-network').dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.ok($('recv-addr').textContent.startsWith('tkat1p'));
  assert.ok($('recv-note').textContent.includes('UNKNOWN'));
  $('settings-network').value = 'katRegtest';
  $('settings-network').dispatchEvent(new window.Event('change', { bubbles: true }));
  assert.equal($('recv-addr').textContent, expectedBcrt);

  // Account switch: real Account 1 derivation for the same passphrase seed.
  $('settings-account').value = '0';
  $('settings-account').dispatchEvent(new window.Event('change', { bubbles: true }));
  const acct1 = deriveTaproot(expectedSeed, NETWORKS.katRegtest, { account: 0, change: 0, index: 0 }).address;
  assert.equal($('recv-addr').textContent, acct1);
  assert.equal($('settings-path').textContent, derivationPath(0));

  // Export private key stays disabled/unavailable.
  assert.equal($('btn-export-privkey').disabled, true);

  // Password-gated phrase: wrong password reveals nothing, right one does.
  $('seed-pass').value = 'wrong-password';
  $('btn-show-seed').click();
  await waitFor(() => $('msg').textContent.includes('Wrong password'), 'wrong-password refusal');
  assert.equal($('seed-words').innerHTML, '');
  $('seed-pass').value = PASS;
  $('btn-show-seed').click();
  await waitFor(() => $('seed-words').querySelectorAll('span').length === 12, 'phrase after correct password');
  assert.ok($('seed-passphrase-note').textContent.includes('BIP39 passphrase is also set'));

  // Lock clears the phrase and the passphrase field traces.
  $('btn-lock').click();
  await waitFor(() => !$('screen-unlock').classList.contains('hidden'), 'lock screen');
  assert.equal($('seed-words').innerHTML, '');
  assert.equal(document.body.textContent.includes(TEST_MNEMONIC), false);
  window.close();
});

test('UI: create flow previews kat/tkat/bcrt and gates on local-only + safety', async () => {
  const { window, $ } = bootDom();
  $('btn-create').click();
  $('create-pass').value = PASS;
  $('create-pass2').value = PASS;
  $('create-pass').dispatchEvent(new window.Event('input', { bubbles: true }));
  assert.ok($('create-strength').textContent.includes('Password strength'));
  $('btn-gen').click(); // local-only unchecked: refused, no words
  assert.ok($('msg').textContent.includes('local-only'));
  assert.equal($('words').querySelectorAll('span').length, 0);
  $('local-only-check').checked = true;
  $('btn-gen').click();
  assert.equal($('words').querySelectorAll('span').length, 12);
  assert.equal($('words').classList.contains('blurred'), true, 'words start blurred');
  $('btn-reveal-words').click();
  assert.equal($('words').classList.contains('blurred'), false);
  const preview = $('create-address-preview').textContent;
  assert.ok(preview.includes('kat1p') && preview.includes('tkat1p') && preview.includes('bcrt1p'));
  assert.ok(preview.includes('Legacy') && preview.includes('Unavailable'));
  assert.equal($('btn-finish-create').disabled, true);
  window.close();
});
