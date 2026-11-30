// KAT Wallet browser smoke test — drives the REAL bundled app (app/bundle.js)
// inside jsdom against the live regtest bridge + nodes. Proves the browser
// build works end to end: WASM shim instantiates, vault encrypt/decrypt
// works, balances come from the node, and a send signs through the browser
// WASM and broadcasts. Uses the public test mnemonic (abandon x11 + about)
// — NEVER real funds. Run: node test/app-smoke.mjs  (nodes + bridge running)
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';

const HOME = process.env.HOME || '/home/hatch';
const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const TEST_PASSWORD = 'smoke-test-password';
const KAT_CLI = `${HOME}/workspace/rtbnxh-chain/build/core/build/bin/bitcoin-cli`;
const KAT_DIR = `${HOME}/workspace/rtbnxh-chain/build/regtest-wallet-kat`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(250);
  }
}

const html = fs.readFileSync('app/index.html', 'utf8');
const bundle = fs.readFileSync('app/bundle.js', 'utf8');
const dom = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
const { window } = dom;
const { document } = window;
// jsdom ships crypto.getRandomValues but NOT crypto.subtle (real browsers
// have both). Bridge Node's WebCrypto subtle in so the vault can work here.
// jsdom also has no fetch — bridge Node's fetch in the same way.
try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
window.fetch = fetch;

// The bundle is an IIFE that boots on load; eval it inside the jsdom window.
window.eval(bundle);
console.log('bundle evaluated in jsdom');

const $ = (id) => document.getElementById(id);

// 1. Setup screen visible, unlock hidden (fresh jsdom localStorage).
if ($('screen-setup').classList.contains('hidden')) throw new Error('setup screen should be visible');
console.log('setup screen visible');

// 2. Restore the test mnemonic.
$('btn-restore').click();
$('restore-phrase').value = TEST_MNEMONIC;
$('restore-pass').value = TEST_PASSWORD;
$('btn-do-restore').click();
await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after restore', 30000);
console.log('restored test wallet, main screen visible');

// 3b. KAT token logo is wired through the UI (header, balance, both KAT
// tabs, detail panel) — local asset, relative path from app/.
const logos = [...document.querySelectorAll('img[src*="kat-emblem.png"]')];
console.log('KAT logo images in UI:', logos.length);
if (logos.length < 5) throw new Error('expected at least 5 KAT logo images (header, balance, 2 tabs, detail), found ' + logos.length);
$('btn-kat-details').click();
if ($('kat-details').classList.contains('hidden')) throw new Error('KAT details panel should open');
if (!$('kat-details').textContent.includes('Killah•Audio•Tools')) throw new Error('KAT details should name the token');
console.log('KAT details panel opens with token facts');

// 3c. Balances load from the real regtest nodes via the bridge.
await waitFor(() => $('bal-kat').textContent !== '…' && $('bal-btc').textContent !== '…', 'balances', 60000);
const katBal = parseFloat($('bal-kat').textContent);
const btcBal = parseFloat($('bal-btc').textContent);
console.log('KAT balance in UI:', katBal, '| BTC balance in UI:', btcBal);
if (!(katBal > 0)) throw new Error('KAT balance should be > 0 (funded by integration runs)');
if (!(btcBal >= 0)) throw new Error('BTC balance should be a number >= 0');

// 4. Receive address is a valid KAT regtest Taproot address.
await waitFor(() => $('recv-addr').textContent !== '…' ? $('recv-addr').textContent : null, 'receive address', 30000);
const recvAddr = $('recv-addr').textContent.trim();
console.log('receive address in UI:', recvAddr);
if (!recvAddr.startsWith('bcrt1p')) throw new Error('receive address should be bcrt1p…');

// 5. Node status shows both chains.
await waitFor(() => $('node-status').textContent.includes('KAT: height') && $('node-status').textContent.includes('BTC: height'), 'node status', 30000);
console.log('node status:', $('node-status').textContent.replace(/\n/g, ' | '));

// 6. Send 1 KAT from the UI to its own receive[1] — signs through the
//    browser WASM shim, broadcasts via the bridge.
const recv1 = document.createElement('div'); // derive receive[1] via the UI's next-address button
$('btn-new-addr').click(); // receive index 1
const destAddr = $('recv-addr').textContent.trim();
if (!destAddr.startsWith('bcrt1p')) throw new Error('second receive address should be bcrt1p…');
$('tab-send').click();
$('send-to').value = destAddr;
$('send-amount').value = '1';
$('btn-review-send').click();
await waitFor(() => !$('send-review').classList.contains('hidden'), 'send review', 30000);
console.log('send review:', $('send-summary').textContent.replace(/\n/g, ' | '));
$('btn-confirm-send').click();
const txid = await waitFor(() => {
  const m = $('send-result').textContent.match(/([0-9a-f]{64})/);
  return m ? m[1] : null;
}, 'send txid', 30000);
console.log('UI send txid:', txid);

// 7. Mine 1 block (paced, DigiShield) and confirm the UI balance moved.
const tip = JSON.parse(execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'getblockheader', JSON.parse(execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'getblockchaininfo']).toString()).bestblockhash]).toString()).time;
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'setmocktime', String(tip + 150)]);
const miner = execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', '-rpcwallet=miner', 'getnewaddress']).toString().trim();
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'generatetoaddress', '1', miner]);
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'setmocktime', '0']);
$('btn-refresh').click();
// Expect exactly the pre-send balance minus the 1,000-sat fee (the 1 KAT
// moved to another of our own addresses, so the total only drops by the fee).
const expectedSat = Math.round(katBal * 1e8) - 1000;
const expectedText = (expectedSat / 1e8).toFixed(8).replace(/0+$/, '').replace(/\.$/, '');
await waitFor(() => $('bal-kat').textContent === expectedText ? expectedText : null, 'balance ' + expectedText + ' after confirm', 60000);
console.log('KAT balance after send+confirm:', $('bal-kat').textContent, '(expect ' + expectedText + ')');

// 8. History shows the send.
$('tab-history').click();
await waitFor(() => $('history-list').textContent.includes(txid.slice(0, 16)) || $('history-list').textContent.includes(txid), 'history contains send', 60000);
console.log('history contains the UI send txid');

// 8b. Runes tab shows REAL balances from the ord index (not the stub).
$('tab-runes').click();
await waitFor(() => $('runes-list').textContent.includes('RTBNXH•GENESIS') && $('runes-list').textContent.includes('KILLAH•AUDIO•TOOLS'), 'runes tab shows both runes', 60000);
const runesText = $('runes-list').textContent;
console.log('runes tab:', runesText.replace(/\n/g, ' | ').slice(0, 500));
if (!runesText.includes('2000')) throw new Error('runes tab should show the real KILLAH•AUDIO•TOOLS wallet total (2000 = 1000 moved by the pre-fix send + 1000 re-minted; see WALLET-NOTES.md)');
if (!runesText.includes('653e3c1848b41988cb15e68fde4eee859576843c3ec4b46c365059341444be02i0')) throw new Error('runes tab should list the inscription');
if (!runesText.includes('7c1bec497d140b4698a5b5818cc9e096596652c7cb8b4266092eb3790aa76e43i0')) throw new Error('runes tab should list the first inscription (moved to receive[1] by the pre-fix send)');
if (runesText.includes('Not connected yet')) throw new Error('runes tab must not show the disconnected stub when ord is live');
console.log('Runes tab shows real ord data (GENESIS + KILLAH + inscription)');

// 9. Lock + unlock round-trip with the same password.
$('btn-lock').click();
await waitFor(() => !$('screen-unlock').classList.contains('hidden'), 'lock screen', 10000);
$('unlock-pass').value = TEST_PASSWORD;
$('btn-unlock').click();
await waitFor(() => !$('screen-main').classList.contains('hidden'), 'unlock back to main', 30000);
console.log('lock/unlock round-trip OK');

console.log('\n=== APP SMOKE PASSED ===');
console.log('KAT send txid (UI, browser WASM):', txid);
window.close();
