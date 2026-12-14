// Inscriptions tab UI test — drives the REAL bundled app (app/bundle.js)
// inside jsdom against the live regtest bridge + ord index. Restores the
// test wallet (abandon x11 + about), opens the Inscriptions tab, and
// asserts the two REAL inscriptions render with their protected badge,
// then opens one and asserts the detail + text preview render.
// Skips unless BRIDGE_TOKEN is set to the token the bridge was started
// with (same hook as test/app-smoke.mjs). Run:
//   BRIDGE_TOKEN=<token> node --test test/inscriptions-ui.test.js
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { webcrypto } from 'node:crypto';
import { JSDOM } from 'jsdom';

const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const TEST_PASSWORD = 'test-password-123';
const ID0 = '7c1bec497d140b4698a5b5818cc9e096596652c7cb8b4266092eb3790aa76e43i0';
const ID1 = '653e3c1848b41988cb15e68fde4eee859576843c3ec4b46c365059341444be02i0';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, label, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { const v = fn(); if (v) return v; } catch { /* keep waiting */ }
    if (Date.now() > deadline) throw new Error('Timed out waiting for: ' + label);
    await sleep(250);
  }
}

test('inscriptions tab lists the real inscriptions and previews one', { skip: !process.env.BRIDGE_TOKEN }, async () => {
  const html = fs.readFileSync('app/index.html', 'utf8');
  const bundle = fs.readFileSync('app/bundle.js', 'utf8');
  const dom = new JSDOM(html, { url: 'http://127.0.0.1:8787/', runScripts: 'outside-only', pretendToBeVisual: true });
  const { window } = dom;
  const { document } = window;
  try { window.crypto.subtle = webcrypto.subtle; } catch { Object.defineProperty(window.crypto, 'subtle', { value: webcrypto.subtle }); }
  window.fetch = fetch;
  window.prompt = () => process.env.BRIDGE_TOKEN; // L-12: answer the token prompt instead of the removed test hook
  // jsdom has no URL.createObjectURL — the app renders previews from blob
  // URLs, so stub it (the blob itself is still built from real bytes).
  window.URL.createObjectURL = () => 'blob:jsdom-test-preview';
  window.eval(bundle);

  const $ = (id) => document.getElementById(id);

  // CSP carries the preview directives (img-src/frame-src blob:).
  const csp = document.querySelector('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  assert.match(csp, /img-src 'self' blob:/);
  assert.match(csp, /frame-src 'self' blob:/);

  $('btn-restore').click();
  $('restore-phrase').value = TEST_MNEMONIC;
  $('restore-pass').value = TEST_PASSWORD;
  $('restore-pass2').value = TEST_PASSWORD;
  $('btn-do-restore').click();
  await waitFor(() => !$('screen-main').classList.contains('hidden'), 'main screen after restore', 120000);

  $('tab-inscriptions').click();
  await waitFor(() => !$('pane-inscriptions').classList.contains('hidden'), 'inscriptions pane visible', 10000);
  await waitFor(() => $('inscriptions-list').textContent.includes(ID0), 'first inscription id renders', 60000);
  const listText = $('inscriptions-list').textContent;
  assert.ok(listText.includes(ID1), 'second inscription id renders');
  assert.ok(listText.includes('Protected'), 'protected badge renders on the list');
  assert.ok(listText.includes('block 227'), 'genesis height renders');
  assert.ok(listText.includes('text/plain'), 'content type renders');

  const row = document.querySelector(`[data-insc="${ID1}"]`);
  assert.ok(row, 'inscription row is clickable');
  row.click();
  await waitFor(() => !$('inscription-detail').classList.contains('hidden'), 'detail opens', 10000);
  await waitFor(() => $('insc-preview').textContent.includes('FUNCTION > FLUFF'), 'text preview renders the real inscription content', 30000);
  const detailText = $('inscription-detail').textContent;
  assert.ok(detailText.includes(ID1), 'detail shows the inscription id');
  assert.ok(detailText.includes('Block 227'), 'detail shows the block height');
  assert.ok(detailText.includes('bcrt1pm7fae3wd8j6xw2jrsz0ql6nnaz5s0cevlyyrkldzl2f6sl3gwm4q2098h4'), 'detail shows the owner address');
  assert.ok(detailText.includes('653e3c1848b41988cb15e68fde4eee859576843c3ec4b46c365059341444be02:0'), 'detail shows the outpoint');
  assert.ok(detailText.includes('Protected'), 'detail marks the inscription protected');
  assert.ok(!detailText.includes('Send it'), 'detail offers no send path for the inscription');
  assert.ok(document.querySelector('#insc-preview pre'), 'text preview renders in a <pre> (textContent, not innerHTML)');
});
