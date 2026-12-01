// Contributor endpoint tests — /api/contributor (decisions Q21–Q24).
// No nodes needed: the endpoint only reads the rewards config/state
// files. The bridge is spawned on a private port with a fixed test token
// and REWARDS_DIR pointed at a temp fixture dir (never the real rewards
// dir). Run: node --test test/contributor.test.js   (or npm test)
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PORT = 18788;
const TOKEN = 'contributor-test-token-do-not-use-in-production';
const BASE = `http://127.0.0.1:${PORT}`;

let child = null;
const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kat-contributor-'));

async function startBridge() {
  child = spawn(process.execPath, ['src/bridge.js'], {
    cwd: new URL('..', import.meta.url).pathname,
    env: { ...process.env, BRIDGE_PORT: String(PORT), BRIDGE_TOKEN: TOKEN, REWARDS_DIR: fixtureDir },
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

function post(path, body, token = TOKEN) {
  return new Promise((resolve, reject) => {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers['X-Bridge-Token'] = token;
    const req = http.request({ host: '127.0.0.1', port: PORT, path, method: 'POST', headers, agent: false }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(data) }));
    });
    req.on('error', reject);
    req.write(JSON.stringify(body));
    req.end();
  });
}

test.before(async () => { await startBridge(); });
test.after(() => { child?.kill(); fs.rmSync(fixtureDir, { recursive: true, force: true }); });

test('contributor: requests without the token are rejected (401)', async () => {
  const r = await post('/api/contributor', {}, null);
  assert.equal(r.status, 401);
});

test('contributor: no config/state published — decided defaults, available false, nothing invented', async () => {
  const r = await post('/api/contributor', {});
  assert.equal(r.status, 200);
  assert.equal(r.json.available, false);
  assert.match(r.json.reason, /not connected/i);
  assert.equal(r.json.rules.bondKat, 1000);
  assert.equal(r.json.rules.monthlyCapKat, 1000);
  assert.equal(r.json.rules.epoch, 'monthly');
  assert.equal(r.json.rules.rewardCurrency, 'KAT');
  assert.equal(r.json.rules.tier1, 'perks only');
  assert.equal(r.json.live, null);
});

test('contributor: fixture config.json is read (rules follow the file)', async () => {
  fs.writeFileSync(path.join(fixtureDir, 'config.json'), JSON.stringify({
    bond_kat: 500, monthly_budget_kat: 250, blocks_per_month: 1000,
  }));
  const r = await post('/api/contributor', {});
  assert.equal(r.status, 200);
  assert.equal(r.json.rules.bondKat, 500);
  assert.equal(r.json.rules.monthlyCapKat, 250);
  assert.equal(r.json.rules.blocksPerMonth, 1000);
  assert.equal(r.json.available, false); // config alone is not live state
  fs.unlinkSync(path.join(fixtureDir, 'config.json'));
});

test('contributor: fixture state.json is echoed as live status', async () => {
  const live = { epoch: 3, bond: { unspent: true, amount: 1000 }, payouts: { node1: 12.5 } };
  fs.writeFileSync(path.join(fixtureDir, 'state.json'), JSON.stringify(live));
  const r = await post('/api/contributor', {});
  assert.equal(r.status, 200);
  assert.equal(r.json.available, true);
  assert.equal(r.json.reason, null);
  assert.deepEqual(r.json.live, live);
  fs.unlinkSync(path.join(fixtureDir, 'state.json'));
});

test('contributor: malformed config.json falls back to decided defaults (no 500)', async () => {
  fs.writeFileSync(path.join(fixtureDir, 'config.json'), '{not json');
  const r = await post('/api/contributor', {});
  assert.equal(r.status, 200);
  assert.equal(r.json.rules.bondKat, 1000);
  assert.equal(r.json.available, false);
  fs.unlinkSync(path.join(fixtureDir, 'config.json'));
});
