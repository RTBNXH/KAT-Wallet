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
// RTW-04: the bridge requires the per-launch token. Start it with a fixed
// token for this run, e.g. BRIDGE_TOKEN=<token> node src/bridge.js, and pass
// the same value here via BRIDGE_TOKEN.
if (!process.env.BRIDGE_TOKEN) {
  console.error('app-smoke needs BRIDGE_TOKEN set to the token the bridge was started with.');
  process.exit(2);
}
const dom = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
const { window } = dom;
const { document } = window;
// jsdom ships crypto.getRandomValues but NOT crypto.subtle (real browsers
// have both). Bridge Node's WebCrypto subtle in so the vault can work here.
// jsdom also has no fetch — bridge Node's fetch in the same way.
try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
window.fetch = fetch;
window.prompt = () => process.env.BRIDGE_TOKEN; // L-12: no test hook in the app — the harness answers the token prompt instead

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
$('restore-pass2').value = TEST_PASSWORD;
$('btn-do-restore').click();
await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after restore', 30000);
console.log('restored test wallet, main screen visible');

// 3b. RTW-06: restrictive CSP meta tag is present and styles are external
// (no inline <style>). Note jsdom does not ENFORCE the CSP — this asserts
// presence only; real-browser enforcement is DeWayn's playthrough.
const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
if (!cspMeta) throw new Error('RTW-06: CSP meta tag missing from app/index.html');
const csp = cspMeta.getAttribute('content');
console.log('CSP:', csp);
for (const need of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "object-src 'none'", "frame-ancestors 'none'"]) {
  if (!csp.includes(need)) throw new Error('RTW-06: CSP missing directive: ' + need);
}
if (csp.includes('*')) throw new Error('RTW-06: CSP must not contain a wildcard');
if (document.querySelector('style')) throw new Error('RTW-06: inline <style> must be moved to styles.css');
if (!document.querySelector('link[href*="styles.css"]')) throw new Error('RTW-06: external styles.css link missing');
if (document.querySelector('script:not([src])')) throw new Error('RTW-06: inline <script> must not exist');
console.log('CSP present and restrictive; styles external');

// 3b (was 3b). KAT token logo is wired through the UI (header, balance, both KAT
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

// 5b. RTW-03: a BTC send is BLOCKED while BTC asset status is unverified
// (no BTC ord index on regtest — protectedKnown is false). The app must
// refuse with the fail-closed gate, not warn-and-continue.
$('tab-send').click();
$('send-btc').click();
$('send-to').value = recvAddr; // a real bcrt1p address — valid for BTC regtest too; the gate fires before selection, so funding is irrelevant
$('send-amount').value = '0.01';
$('btn-review-send').click();
await waitFor(() => $('msg').textContent.includes('Send blocked') ? $('msg').textContent : null, 'BTC send blocked by the protection gate', 30000);
console.log('BTC send blocked as required:', $('msg').textContent.trim().slice(0, 160));
$('send-kat').click();
$('send-to').value = '';
$('send-amount').value = '';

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
// RTW-02: the review must render the DECODED outputs + the actual fee —
// the destination line, the change line, and a fee that matches the tx.
const summary = $('send-summary').textContent;
if (!summary.includes('Decoded outputs of the signed transaction')) throw new Error('RTW-02: review must render the decoded outputs');
if (!summary.includes(destAddr)) throw new Error('RTW-02: review must show the decoded destination address');
if (!summary.includes('(destination)')) throw new Error('RTW-02: review must label the destination output');
if (!summary.includes('(change)')) throw new Error('RTW-02: review must label the change output');
const feeMatch = summary.match(/Fee ([\d.]+) KAT \(actual/);
if (!feeMatch) throw new Error('RTW-02: review must show the actual fee from the signed transaction');
const feeSat = Math.round(parseFloat(feeMatch[1]) * 1e8);
console.log('RTW-02 review verified; actual fee:', feeSat, 'sats');
// PSBT: the review must state the send was signed as a PSBT (BIP174) on
// this device — the review screen is the user's proof of the signing path.
if (!summary.includes('Signed as PSBT (BIP174)')) throw new Error('review must state the send was signed as PSBT (BIP174)');
console.log('PSBT review line verified');
$('btn-confirm-send').click();
const txid = await waitFor(() => {
  const m = $('send-result').textContent.match(/([0-9a-f]{64})/);
  return m ? m[1] : null;
}, 'send txid', 60000); // 60s, like the other waits: the node can take seconds per RPC under discovery load (utxos ~2s, broadcast ~4s measured)
console.log('UI send txid:', txid);

// 7. Mine 1 block (paced, DigiShield) and confirm the UI balance moved.
const tip = JSON.parse(execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'getblockheader', JSON.parse(execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'getblockchaininfo']).toString()).bestblockhash]).toString()).time;
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'setmocktime', String(tip + 150)]);
const miner = execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', '-rpcwallet=miner', 'getnewaddress']).toString().trim();
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'generatetoaddress', '1', miner]);
execFileSync(KAT_CLI, ['-datadir=' + KAT_DIR, '-chain=regtest', '-rpcport=19446', 'setmocktime', '0']);
$('btn-refresh').click();
// Expect exactly the pre-send balance minus the ACTUAL fee from the review
// screen (RTW-07: the fee is estimated per send, no longer a fixed 1,000
// sats — the 1 KAT moved to another of our own addresses, so the total
// only drops by the fee).
const expectedSat = Math.round(katBal * 1e8) - feeSat;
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
// RTW-01: show the seed first, then lock — no phrase text may remain in
// the DOM after locking.
$('seed-pass').value = TEST_PASSWORD;
$('btn-show-seed').click();
await waitFor(() => $('seed-words').textContent.includes('abandon'), 'password-gated seed panel', 30000);
$('btn-lock').click();
await waitFor(() => !$('screen-unlock').classList.contains('hidden'), 'lock screen', 10000);
if ($('seed-words').innerHTML !== '') throw new Error('RTW-01: #seed-words must be cleared on lock');
if (document.body.textContent.includes(TEST_MNEMONIC)) throw new Error('RTW-01: phrase text remains in the DOM after lock');
console.log('RTW-01: lock cleared the seed panel from the DOM');
$('unlock-pass').value = TEST_PASSWORD;
$('btn-unlock').click();
await waitFor(() => !$('screen-main').classList.contains('hidden'), 'unlock back to main', 30000);
console.log('lock/unlock round-trip OK');

// 10. Backup verification in the CREATE flow, in a FRESH jsdom instance
// (fresh localStorage, no vault): the wallet must not open until the user
// proves they saved the words — ticking the checkbox alone is not enough,
// a wrong answer re-picks, and the right answer + checkbox opens the wallet.
{
  const dom2 = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
  const w2 = dom2.window;
  const d2 = w2.document;
  try { w2.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(w2.crypto, 'subtle', { value: webcrypto.subtle }); }
  w2.fetch = fetch;
  w2.prompt = () => process.env.BRIDGE_TOKEN; // L-12: answer the token prompt instead of the removed test hook
  w2.eval(bundle);
  const $2 = (id) => d2.getElementById(id);
  $2('btn-create').click();
  $2('create-pass').value = TEST_PASSWORD;
  $2('create-pass2').value = TEST_PASSWORD;
  $2('local-only-check').checked = true;
  $2('btn-gen').click();
  if ([...d2.querySelectorAll('#words span')].length !== 12) throw new Error('create flow must render 12 words');
  if ($2('backup-check-box').classList.contains('hidden')) throw new Error('backup check box must appear after generating words');
  $2('wrote-down').checked = true;
  $2('wrote-down').dispatchEvent(new w2.Event('change', { bubbles: true }));
  if (!$2('btn-finish-create').disabled) throw new Error('finish must stay disabled until the backup check passes');
  const readPrompt = () => [...$2('backup-check-prompt').textContent.matchAll(/#(\d+)/g)].map((m) => Number(m[1]) - 1);
  const words2 = [...d2.querySelectorAll('#words span')].map((s) => s.textContent.replace(/^\d+\./, ''));
  const pick2 = (word) => {
    const btn = [...d2.querySelectorAll('#backup-check-words .word-pick')].find((b) => b.getAttribute('data-word') === word && !b.disabled);
    if (!btn) throw new Error('backup grid missing word: ' + word);
    btn.click();
  };
  // Wrong answer first (last tap is a different word) — must be refused.
  const pos2 = readPrompt();
  const wrongIdx = words2.findIndex((w) => w !== words2[pos2[2]]);
  pick2(words2[pos2[0]]);
  pick2(words2[pos2[1]]);
  pick2(words2[wrongIdx]);
  if (!$2('backup-check-status').textContent.includes('not the right words')) throw new Error('wrong backup answer must be refused, got: ' + $2('backup-check-status').textContent);
  if (!$2('btn-finish-create').disabled) throw new Error('finish must stay disabled after a failed backup check');
  // Fresh set — answer it correctly.
  const pos3 = readPrompt();
  for (const p of pos3) pick2(words2[p]);
  if (!$2('backup-check-status').textContent.includes('Correct')) throw new Error('correct backup answer must pass, got: ' + $2('backup-check-status').textContent);
  $2('safety-check').checked = true;
  $2('safety-check').dispatchEvent(new w2.Event('change', { bubbles: true }));
  if ($2('btn-finish-create').disabled) throw new Error('finish must enable after backup check + safety checklist');
  $2('btn-finish-create').click();
  await waitFor(() => !$2('screen-main').classList.contains('hidden'), 'main screen after create with backup verification', 30000);
  console.log('Backup verification in create flow OK (fresh jsdom): wrong answer refused, right answer + checkbox opened the wallet');
  w2.close();
}

console.log('\n=== APP SMOKE PASSED ===');
console.log('KAT send txid (UI, browser WASM):', txid);
window.close();
