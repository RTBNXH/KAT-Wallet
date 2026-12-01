// KAT Wallet bridge security tests (RTW-04) — no nodes needed: the
// auth/origin/validation checks run before any RPC call. The bridge is
// spawned as a subprocess on a private port with a fixed test token.
// Run: node --test test/bridge.test.js   (or npm test)
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';

const PORT = 18787;
const TOKEN = 'bridge-test-token-do-not-use-in-production';
const BASE = `http://127.0.0.1:${PORT}`;

let child = null;

async function startBridge() {
  child = spawn(process.execPath, ['src/bridge.js'], {
    cwd: new URL('..', import.meta.url).pathname,
    env: { ...process.env, BRIDGE_PORT: String(PORT), BRIDGE_TOKEN: TOKEN },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  const deadline = Date.now() + 15000;
  for (;;) {
    if (out.includes('listening on')) return;
    if (child.exitCode !== null) throw new Error('bridge exited early: ' + out);
    if (Date.now() > deadline) throw new Error('bridge did not start: ' + out);
    await new Promise((r) => setTimeout(r, 100));
  }
}

function rawRequest({ method = 'POST', path = '/api/status', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, path, method, headers, agent: false }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

const authHeaders = (extra = {}) => ({ 'Content-Type': 'application/json', 'X-Bridge-Token': TOKEN, ...extra });

test.before(async () => { await startBridge(); });
test.after(() => { child?.kill(); });

test('RTW-04: requests without the per-launch token are rejected (401)', async () => {
  const r = await rawRequest({ body: '{}' });
  assert.equal(r.status, 401);
  assert.match(r.body, /bridge token/);
});

test('RTW-04: a wrong token is rejected (401)', async () => {
  const r = await rawRequest({ headers: { 'Content-Type': 'application/json', 'X-Bridge-Token': 'wrong' }, body: '{}' });
  assert.equal(r.status, 401);
});

test('RTW-04: cross-origin requests are rejected (403) and the wildcard CORS is gone', async () => {
  const r = await rawRequest({ headers: authHeaders({ Origin: 'https://evil.example' }), body: '{}' });
  assert.equal(r.status, 403);
  assert.match(r.body, /forbidden origin/);
  const ok = await rawRequest({ headers: authHeaders({ Origin: 'http://127.0.0.1:8000' }), body: '{}' });
  assert.equal(ok.status, 200);
  assert.notEqual(ok.headers['access-control-allow-origin'], '*');
  assert.equal(ok.headers['access-control-allow-origin'], 'http://127.0.0.1:8000');
});

test('RTW-04: a spoofed Host header is rejected (403)', async () => {
  const r = await rawRequest({ headers: { ...authHeaders(), Host: 'evil.example' }, body: '{}' });
  assert.equal(r.status, 403);
  assert.match(r.body, /forbidden host/);
});

test('RTW-04: non-JSON content types are refused (415)', async () => {
  const r = await rawRequest({ headers: { 'Content-Type': 'text/plain', 'X-Bridge-Token': TOKEN }, body: '{}' });
  assert.equal(r.status, 415);
});

test('RTW-04: malformed JSON bodies are refused (400)', async () => {
  const r = await rawRequest({ headers: authHeaders(), body: '{not json' });
  assert.equal(r.status, 400);
  assert.match(r.body, /malformed JSON/);
});

test('RTW-04: oversized bodies are refused (413)', async () => {
  const big = JSON.stringify({ pad: 'x'.repeat(300 * 1024) });
  const r = await rawRequest({ headers: authHeaders(), body: big });
  assert.equal(r.status, 413);
});

test('RTW-04: oversized addresses arrays are refused', async () => {
  const addrs = Array.from({ length: 501 }, (_, i) => ({ address: 'bcrt1p' + 'q'.repeat(58), derivation: { account: 0, change: 0, index: i } }));
  const r = await rawRequest({ path: '/api/utxos', headers: authHeaders(), body: JSON.stringify({ chain: 'kat', addresses: addrs }) });
  assert.equal(r.status, 500);
  assert.match(r.body, /too large/);
});

test('RTW-04: invalid chain / address / hex are rejected before any RPC call', async () => {
  const badChain = await rawRequest({ path: '/api/balance', headers: authHeaders(), body: JSON.stringify({ chain: 'doge', address: 'bcrt1p' + 'q'.repeat(58) }) });
  assert.equal(badChain.status, 500);
  assert.match(badChain.body, /Invalid chain/);
  const badAddr = await rawRequest({ path: '/api/balance', headers: authHeaders(), body: JSON.stringify({ chain: 'kat', address: 'not-an-address' }) });
  assert.equal(badAddr.status, 500);
  assert.match(badAddr.body, /Invalid.*address/);
  const badHex = await rawRequest({ path: '/api/broadcast', headers: authHeaders(), body: JSON.stringify({ chain: 'kat', hex: 'zz' }) });
  assert.equal(badHex.status, 500);
  assert.match(badHex.body, /Invalid transaction hex/);
});

test('RTW-04: a valid token + loopback origin reaches the API (status, no nodes needed)', async () => {
  const r = await rawRequest({ headers: authHeaders({ Origin: 'http://localhost:8000' }), body: '{}' });
  assert.equal(r.status, 200);
  const j = JSON.parse(r.body);
  assert.equal(typeof j.kat.ok, 'boolean');
  assert.equal(typeof j.btc.ok, 'boolean');
});
