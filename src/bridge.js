// KAT Wallet bridge — DEV ONLY (regtest). A tiny localhost HTTP server that
// proxies the wallet app's public-chain reads to the local regtest nodes and
// broadcasts already-signed transactions.
//
// SECURITY: this bridge NEVER sees a private key, a seed, or a mnemonic. It
// only receives addresses (public), UTXO queries, and signed raw transactions.
// It binds 127.0.0.1 only. Loopback alone is NOT treated as authentication:
// every request must carry the random per-launch token printed at startup
// (X-Bridge-Token header), the Origin must be a loopback origin when one is
// sent, and the Host header must name this bridge — so a malicious website
// cannot drive the bridge from the user's browser. In production the bridge
// is replaced by a Neutrino (BIP 157/158) light client inside the app
// (DESIGN.md §7.3) — there is no server in the production path at all.
//
// Usage: node src/bridge.js   (nodes must already be running — see tools/start-regtest.sh)
//   The startup log prints the per-launch token; paste it into the wallet
//   app when prompted (once per session, kept in memory only). For automated
//   tests, set BRIDGE_TOKEN to a fixed value instead of a random one.
// Endpoints (POST JSON): /api/status /api/balance /api/utxos /api/broadcast
//                        /api/history /api/runes /api/peers /api/feerate
//                        /api/psbt-validate /api/contributor
import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { isValidAddress, NETWORKS, validatePsbt } from './core.js';

const PORT = process.env.BRIDGE_PORT || 8787;

// RTW-04: random per-launch auth token. Generated at startup, printed to
// the console, required as the X-Bridge-Token header on every /api call.
// BRIDGE_TOKEN pins it for automated tests only — never set it in a shared
// environment, and never ship a bridge with a fixed token to a user.
const BRIDGE_TOKEN = process.env.BRIDGE_TOKEN || crypto.randomBytes(32).toString('hex');
const TOKEN_FROM_ENV = !!process.env.BRIDGE_TOKEN;

// RTW-04: strict Origin allow-list. Default: loopback origins only
// (http(s)://127.0.0.1[:port] or localhost[:port]) plus the serialized
// `null` origin a file:// page sends — the wallet is often opened straight
// from disk during dev. A missing Origin (curl, Node, the test harness) is
// allowed through the Origin check but must still present the token.
// BRIDGE_ALLOWED_ORIGINS (comma-separated exact origins) overrides this.
const ALLOWED_ORIGINS = process.env.BRIDGE_ALLOWED_ORIGINS
  ? process.env.BRIDGE_ALLOWED_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean)
  : null;
function originAllowed(origin) {
  if (!origin) return true; // non-browser client — token is the gate
  if (origin === 'null') return true; // file:// wallet page
  if (ALLOWED_ORIGINS) return ALLOWED_ORIGINS.includes(origin);
  return /^(https?):\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin);
}

const MAX_BODY_BYTES = 256 * 1024; // RTW-04: 256 KB request-body cap
const MAX_ADDRESSES = 500; // RTW-04: cap on addresses arrays. Gap-limit discovery
// returns last-used + 40 entries per chain, so the cap must clear that for
// well-used wallets; 500 keeps a malicious page from forcing thousands of
// scantxoutset RPCs while the token already gates who may call at all.
const MAX_HEX_CHARS = 200_000; // ~100 KB raw tx, far above any wallet tx
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 600; // per IP per minute. Deliberately generous:
// the wallet's own gap-limit discovery (RTW-05) bursts ~90 balance calls
// per refresh across both chains, and two refreshes in a minute is normal
// use — 120/min (the first value tried) 429'd the app's own post-send
// refresh and left a stale balance on screen (caught by test/app-smoke.mjs).
// 600 still bounds a malicious page's hammering to 10 req/s; the token is
// the real gate, the rate limit is defence in depth.
const rateBuckets = new Map(); // ip -> [timestamps]
function rateLimited(ip) {
  const now = Date.now();
  const bucket = (rateBuckets.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  bucket.push(now);
  rateBuckets.set(ip, bucket);
  return bucket.length > RATE_MAX_REQUESTS;
}

// RTW-04: parameter validation, before any RPC call.
function validateChain(chain) {
  if (chain !== 'kat' && chain !== 'btc') throw new Error('Invalid chain: ' + String(chain));
  return chain;
}
function networkFor(chain) {
  return chain === 'kat' ? NETWORKS.katRegtest : NETWORKS.btcRegtest;
}
function validateAddress(chain, address) {
  if (typeof address !== 'string' || address.length < 8 || address.length > 128) {
    throw new Error('Invalid address');
  }
  if (!isValidAddress(address, networkFor(chain))) {
    throw new Error(`Invalid ${chain.toUpperCase()} address: ${address}`);
  }
  return address;
}
function validateAddressList(chain, list) {
  if (!Array.isArray(list)) throw new Error('addresses must be an array');
  if (list.length === 0) throw new Error('addresses must not be empty');
  if (list.length > MAX_ADDRESSES) throw new Error(`addresses array too large (max ${MAX_ADDRESSES})`);
  return list.map((a) => {
    const address = typeof a === 'string' ? a : a?.address;
    validateAddress(chain, address);
    const d = typeof a === 'object' && a !== null ? a.derivation : undefined;
    if (d !== undefined) {
      for (const k of ['account', 'change', 'index']) {
        if (!Number.isInteger(d[k]) || d[k] < 0 || d[k] > 100000) throw new Error(`Invalid derivation ${k}`);
      }
    }
    return a;
  });
}
function validateHex(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error('Invalid transaction hex');
  }
  if (hex.length > MAX_HEX_CHARS) throw new Error('Transaction hex too large');
  return hex;
}

const HOME = process.env.HOME || '/home/hatch';
export const NODES = {
  kat: {
    label: 'KAT', rpcPort: 19446,
    datadir: process.env.KAT_DATADIR || `${HOME}/workspace/rtbnxh-chain/build/regtest-wallet-kat`,
  },
  btc: {
    label: 'BTC', rpcPort: 18443,
    datadir: process.env.BTC_DATADIR || `${HOME}/workspace/kat-wallet/tools/btc-regtest`,
  },
};

function rpc(chain, method, params = [], wallet = null) {
  const node = NODES[chain];
  if (!node) throw new Error('Unknown chain: ' + chain);
  const cookie = fs.readFileSync(`${node.datadir}/regtest/.cookie`, 'utf8').trim();
  // Wallet RPCs (importdescriptors, listtransactions) must name the wallet
  // in the URL path once more than one wallet is loaded — otherwise Core
  // refuses with "Multiple wallets are loaded".
  const path = wallet ? `/wallet/${encodeURIComponent(wallet)}` : '/';
  return fetch(`http://127.0.0.1:${node.rpcPort}${path}`, {
    method: 'POST',
    signal: AbortSignal.timeout(60_000), // RTW-04: no unbounded RPC wait.
    // 60 s (not 25 s): on this 1.5-CPU VM a slow-but-working node call
    // (e.g. right after mining, while ord indexes the new block) can take
    // tens of seconds; aborting it turns a completed send into a false
    // 'Broadcast failed' even though the tx landed. 60 s still bounds it.
    headers: {
      'Content-Type': 'application/json',
      // Fresh connection per RPC: reusing a pooled keep-alive socket to the
      // node's HTTP server intermittently hung for ~25s (until the abort
      // fired) while the node itself answered in milliseconds via a fresh
      // connection (bitcoin-cli). Localhost connection setup is ~1ms, so
      // closing each time costs nothing and removes the stall.
      Connection: 'close',
      Authorization: 'Basic ' + Buffer.from(cookie).toString('base64'),
    },
    body: JSON.stringify({ jsonrpc: '1.0', id: 'kat-wallet', method, params }),
  }).then(async (res) => {
    const j = await res.json();
    if (j.error) throw new Error(`${chain} ${method}: ${j.error.message} (code ${j.error.code})`);
    return j.result;
  });
}

const toSats = (coins) => Math.round(coins * 1e8);

// --- ord index (KAT Runes + inscriptions). Dev-only: the bridge queries the
// local ord server (Step 3 fork) over its HTTP JSON API. If ord is down, the
// /api/runes endpoint says so honestly — never an invented balance.
const ORD = {
  httpUrl: process.env.ORD_HTTP_URL || 'http://127.0.0.1:18081',
};

async function ordJson(path) {
  const res = await fetch(`${ORD.httpUrl}${path}`, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`ord ${path}: HTTP ${res.status}`);
  return res.json();
}

// Sum two rune amounts (divisibility-0 integers via BigInt; decimal fallback).
function sumRuneAmount(a, b) {
  if (/^\d+$/.test(a) && /^\d+$/.test(b)) return (BigInt(a) + BigInt(b)).toString();
  const n = Number(a) + Number(b);
  return Number.isInteger(n) ? String(n) : String(n);
}

// Watch-only wallet for history (created once per chain, on demand).
const watchReady = new Set();
async function ensureWatchWallet(chain) {
  if (watchReady.has(chain)) return;
  try {
    await rpc(chain, 'createwallet', ['watch', true, true]); // disable_private_keys, blank
  } catch (e) {
    if (!/already exists/i.test(e.message)) throw e;
  }
  try { await rpc(chain, 'loadwallet', ['watch']); } catch { /* already loaded */ }
  watchReady.add(chain);
}

async function importAddress(chain, address) {
  await importAddresses(chain, [address]);
}

// Import any not-yet-watched addresses in ONE importdescriptors call (one
// rescan), then wait for the rescan to finish. The bridge process outlives
// chain resets (fresh datadirs wipe the watch wallet), so an in-memory
// "already imported" flag would go stale — the wallet itself is checked.
async function importAddresses(chain, addresses) {
  await ensureWatchWallet(chain);
  const list = await rpc(chain, 'listdescriptors', [], 'watch');
  const have = new Set((list.descriptors || []).map((d) => d.desc));
  const missing = addresses.filter((a) => ![...have].some((d) => d.includes(`addr(${a})`)));
  if (missing.length) {
    // importdescriptors requires the descriptor checksum — compute it with
    // getdescriptorinfo first. NOTE: importdescriptors returns per-descriptor
    // {success:false} entries WITHOUT a top-level JSON-RPC error, so the
    // result MUST be checked explicitly (a bare addr() without checksum
    // fails with "Missing checksum" and silently imports nothing).
    const descs = [];
    for (const a of missing) {
      const info = await rpc(chain, 'getdescriptorinfo', [`addr(${a})`]);
      descs.push({ desc: info.descriptor, timestamp: 0 });
    }
    const res = await rpc(chain, 'importdescriptors', [descs], 'watch');
    for (const r of res) {
      if (!r.success) throw new Error(`${chain} importdescriptors failed: ${r.error?.message || 'unknown'}`);
    }
  }
  // importdescriptors with timestamp 0 triggers a rescan from genesis.
  // listtransactions only sees the imported txs AFTER the rescan finishes,
  // so wait for it (getwalletinfo.scanning goes false) before returning.
  const deadline = Date.now() + 120_000;
  for (;;) {
    const info = await rpc(chain, 'getwalletinfo', [], 'watch');
    if (!info.scanning) return;
    if (Date.now() > deadline) throw new Error(`${chain} watch-wallet rescan timed out`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

const routes = {
  '/api/status': async () => {
    const out = {};
    for (const chain of Object.keys(NODES)) {
      try {
        const info = await rpc(chain, 'getblockchaininfo');
        out[chain] = { ok: true, height: info.blocks, bestblockhash: info.bestblockhash, chain: info.chain };
      } catch (e) { out[chain] = { ok: false, error: e.message }; }
    }
    return out;
  },

  '/api/balance': async ({ chain, address }) => {
    validateChain(chain);
    validateAddress(chain, address);
    // Core's scantxoutset returns { txouts: <count>, unspents: [...],
    // total_amount: <coins> } — NOT total_amt / txouts-array.
    const scan = await rpc(chain, 'scantxoutset', ['start', [`addr(${address})`]]);
    return { chain, address, confirmedSat: toSats(scan.total_amount), unconfirmedSat: 0, utxoCount: scan.txouts };
  },

  '/api/utxos': async ({ chain, addresses }) => {
    validateChain(chain);
    const list = validateAddressList(chain, addresses);
    // addresses: [{ address, derivation: { account, change, index } }]
    const utxos = [];
    for (const a of list) {
      const one = await rpc(chain, 'scantxoutset', ['start', [`addr(${a.address})`]]);
      for (const t of one.unspents) {
        utxos.push({ txid: t.txid, vout: t.vout, value: toSats(t.amount), scriptPubKey: t.scriptPubKey, derivation: a.derivation });
      }
    }
    // Coin control (KAT only): ask the local ord index what each of THESE
    // outpoints holds. An outpoint with an inscription or a Rune is
    // PROTECTED — the app/signer must never spend it as an ordinary input
    // (spending it that way burns the Rune and loses the inscription).
    // Protection is computed fresh from the index on every call: no manual
    // freeze list to go stale. An outpoint the index cannot answer for is
    // locked too (fail closed). If the index itself is unreachable the
    // protection state is UNKNOWN (protectedKnown: false) and the app blocks
    // sends rather than spending blind. BTC has no ord index on regtest, so
    // its UTXOs carry protectionUnknown: true with protectedKnown: false
    // (RTW-03) — BTC sends are blocked until a BTC ord index exists.
    // RTW-03: protection is KNOWN only when the ord index actually answered
    // for this chain. BTC has no ord index, so its status is UNKNOWN
    // (protectedKnown: false) — the previous code initialised this flag to
    // `chain !== 'kat'`, which claimed BTC protection was "known" while the
    // reason string said there was no index. The flag now starts false and
    // is set true only by a successful KAT index probe below.
    let protectedKnown = false;
    let protectedReason = chain !== 'kat' ? 'no ord index for this chain on regtest' : null;
    if (chain === 'kat') {
      try {
        await ordJson('/rune/1:0'); // liveness probe
        for (const u of utxos) {
          let info = null;
          try { info = await ordJson(`/output/${u.txid}:${u.vout}`); } catch { info = null; }
          const ins = info?.inscriptions || [];
          const runes = info?.runes || {};
          const runeNames = Array.isArray(runes) ? runes.map((r) => r.spaced_rune || r.name) : Object.keys(runes);
          u.inscriptions = ins;
          u.runes = runes;
          u.protected = ins.length > 0 || runeNames.length > 0 || info === null;
          if (info === null) u.protectionUnknown = true;
        }
        protectedKnown = true;
      } catch (e) {
        protectedKnown = false;
        protectedReason = 'ord index unreachable: ' + e.message;
        // RTW-03: the index cannot answer — lock every UTXO rather than
        // stamping it safe. protectionUnknown + protected keeps both the
        // app gate and coin selection fail-closed.
        for (const u of utxos) { u.protected = true; u.protectionUnknown = true; u.inscriptions = []; u.runes = {}; }
      }
    } else {
      // RTW-03: BTC has no ord index on regtest, so the status of every BTC
      // UTXO is UNKNOWN — never stamp `protected: false` (that claims "safe
      // to spend" from an absence of data). The app blocks BTC sends while
      // protectedKnown is false, and selection excludes protectionUnknown
      // UTXOs even if the gate is ever bypassed.
      for (const u of utxos) { u.protectionUnknown = true; u.inscriptions = []; u.runes = {}; }
    }
    return { chain, utxos, protectedKnown, protectedReason };
  },

  '/api/feerate': async ({ chain }) => {
    // RTW-07: fee estimation for the app's size-based fee. estimatesmartfee
    // returns BTC/kvB; convert to sats/vB. On regtest there is usually no
    // fee history, so the node answers -1 — fall back to a sane floor
    // (2 sat/vB) and say so honestly instead of inventing a rate.
    validateChain(chain);
    try {
      const est = await rpc(chain, 'estimatesmartfee', [6]);
      const btcPerKvB = est?.feerate;
      if (typeof btcPerKvB === 'number' && btcPerKvB > 0) {
        return { chain, feerateSatVb: Math.max(1, Math.ceil(btcPerKvB * 1e8 / 1000)), source: 'estimatesmartfee', confTarget: 6 };
      }
    } catch { /* fall through to the floor */ }
    return { chain, feerateSatVb: 2, source: 'fallback', confTarget: 6, note: 'estimatesmartfee unavailable on this regtest node — using the 2 sat/vB floor' };
  },

  '/api/psbt-validate': async ({ chain, psbt }) => {
    // Validate a PSBT against the LOCAL node, not just in-process:
    // structure + signatures via core.validatePsbt (bitcoinjs-lib), then
    // Core's decodepsbt as a cross-check, and — when the PSBT is fully
    // signed — finalizepsbt + testmempoolaccept on the extracted
    // transaction, so the node itself says whether it would accept it.
    // The bridge NEVER signs: it only reads. A PSBT carries no private
    // keys (BIP174 has no key fields), so accepting one leaks nothing
    // spendable. A structurally unsafe PSBT (bad signature, protected
    // input, dust, negative fee) is refused with an error, never a
    // "valid: false" shrug — the caller must not proceed on it.
    validateChain(chain);
    if (typeof psbt !== 'string' || !psbt) throw new Error('psbt (base64) is required');
    if (psbt.length > MAX_HEX_CHARS) throw new Error('PSBT too large');
    if (!/^[A-Za-z0-9+/=_-]+$/.test(psbt)) throw new Error('psbt must be base64');
    const net = networkFor(chain);
    const report = validatePsbt(psbt, { network: net });
    const out = { chain, valid: true, ...report };
    // Node cross-check: decodepsbt must agree on the shape.
    const nodeDecoded = await rpc(chain, 'decodepsbt', [psbt]);
    out.node = {
      decodepsbt: {
        txid: nodeDecoded.txid,
        inputs: (nodeDecoded.inputs || []).length,
        outputs: (nodeDecoded.outputs || []).length,
        fee: nodeDecoded.fee ?? null,
      },
    };
    if (report.fullySigned) {
      const fin = await rpc(chain, 'finalizepsbt', [psbt]);
      out.node.finalized = !!fin.complete;
      if (fin.complete && fin.hex) {
        const acc = await rpc(chain, 'testmempoolaccept', [[fin.hex]]);
        const first = (acc || [])[0] || {};
        out.node.testmempoolaccept = {
          txid: first.txid || null,
          allowed: first.allowed === true,
          rejectReason: first['reject-reason'] || null,
        };
        out.hex = fin.hex;
        out.txid = first.txid || null;
      }
    }
    return out;
  },

  '/api/broadcast': async ({ chain, hex }) => {
    validateChain(chain);
    validateHex(hex);
    const txid = await rpc(chain, 'sendrawtransaction', [hex]);
    return { chain, txid };
  },

  '/api/history': async ({ chain, address, addresses }) => {
    // Accepts one address or an array (the app passes all scanned addresses
    // so sends FROM change/receive[1+] show up too — a single-address watch
    // would miss them). Imports all of them in one call, one rescan.
    validateChain(chain);
    const list = addresses && addresses.length ? validateAddressList(chain, addresses).map((a) => (typeof a === 'string' ? a : a.address)) : [validateAddress(chain, address)];
    await importAddresses(chain, list);
    const txs = await rpc(chain, 'listtransactions', ['*', 50, 0, true], 'watch');
    // Wallet-wide history (a wallet UI shows the whole wallet, not one
    // address): listtransactions entries for a send carry the DESTINATION
    // address, so filtering by `address` here would drop sends FROM it.
    // The app filters for display; the bridge returns everything the watch
    // wallet knows about.
    return { chain, address, transactions: txs.map((t) => ({ txid: t.txid, address: t.address, amountSat: toSats(t.amount), confirmations: t.confirmations, category: t.category, time: t.time })) };
  },

  '/api/runes': async ({ chain, addresses, address }) => {
    // Real Rune data from the local ord index (Step 3 fork). The ord server
    // must be running with --index-runes --index-addresses against the same
    // KAT regtest node. If ord is down, this says so honestly — never an
    // invented balance. Only KAT has an ord index on regtest.
    validateChain(chain);
    if (chain !== 'kat') {
      return { chain, connected: false, reason: 'no ord index for this chain on regtest', runes: [], inscriptions: [] };
    }
    const rawList = (addresses && addresses.length ? addresses : address ? [address] : []);
    if (rawList.length > MAX_ADDRESSES) throw new Error(`addresses array too large (max ${MAX_ADDRESSES})`);
    const list = rawList
      .map((a) => (typeof a === 'string' ? a : a.address)).filter(Boolean);
    for (const a of list) validateAddress(chain, a);
    try {
      // Liveness probe: the genesis rune is seeded when the index is created.
      await ordJson('/rune/1:0');
      const byName = new Map();
      const inscriptions = [];
      for (const addr of list) {
        const info = await ordJson(`/address/${encodeURIComponent(addr)}`);
        for (const entry of info.runes_balances || []) {
          const [spaced, amount, symbol] = Array.isArray(entry)
            ? entry : [entry.spaced_rune ?? entry.name, entry.amount, entry.symbol];
          const cur = byName.get(spaced);
          if (cur) cur.amount = sumRuneAmount(cur.amount, String(amount));
          else byName.set(spaced, { name: spaced, amount: String(amount), symbol: symbol ?? null });
        }
        for (const id of info.inscriptions || []) inscriptions.push({ id, address: addr });
      }
      return { chain, connected: true, runes: [...byName.values()], inscriptions };
    } catch (e) {
      return { chain, connected: false, reason: 'ord index unreachable: ' + e.message, runes: [], inscriptions: [] };
    }
  },

  '/api/peers': async ({ chain }) => {
    validateChain(chain);
    const peers = await rpc(chain, 'getpeerinfo');
    const info = await rpc(chain, 'getblockchaininfo');
    return { chain, peerCount: peers.length, height: info.blocks, bestblockhash: info.bestblockhash };
  },

  '/api/contributor': async () => {
    // Contributor status for the wallet toggle (decisions.md Q21–Q24 +
    // rewards Phase A). Read-only: no keys, no signing, no spending.
    // Reads the rewards Phase A config (locked parameters, published by
    // the rewards agent) and live state.json when the rewards agent
    // publishes it. Until state exists, live is null and the wallet shows
    // the decided rules with "not connected" — no live status invented.
    // REWARDS_DIR overrides the state location (tests only).
    const rewardsDir = process.env.REWARDS_DIR || `${HOME}/workspace/rtbnxh-chain/build/rewards`;
    let rules = {
      bondKat: 1000, monthlyCapKat: 1000, epoch: 'monthly',
      rewardCurrency: 'KAT', tier1: 'perks only',
      tier2: 'reward-eligible (desktop contributor node)',
      blocksPerMonth: 17280,
    };
    let live = null;
    let available = false;
    let reason = 'rewards node not connected — no live state published yet';
    try {
      const cfg = JSON.parse(fs.readFileSync(`${rewardsDir}/config.json`, 'utf8'));
      rules = {
        bondKat: cfg.bond_kat ?? 1000,
        monthlyCapKat: cfg.monthly_budget_kat ?? 1000,
        epoch: 'monthly',
        rewardCurrency: 'KAT',
        tier1: 'perks only',
        tier2: 'reward-eligible (desktop contributor node)',
        blocksPerMonth: cfg.blocks_per_month ?? 17280,
      };
    } catch { /* config not published yet — the decided defaults above stand */ }
    try {
      live = JSON.parse(fs.readFileSync(`${rewardsDir}/state.json`, 'utf8'));
      available = true;
      reason = null;
    } catch { /* no live state yet — available stays false */ }
    return { available, reason, rules, live };
  },
};

// RTW-04: hardened server. Loopback bind is the last line of defence,
// not the only one:
//  - Host header must name this bridge (127.0.0.1:<port> / localhost:<port>)
//  - Origin, when sent, must be an allowed loopback origin (no wildcard CORS)
//  - every /api call needs the per-launch X-Bridge-Token header
//  - Content-Type must be application/json; other types are refused
//  - request bodies are capped at 256 KB (oversize connections destroyed)
//  - per-IP rate limit (600/min) + request/server timeouts
const server = http.createServer(async (req, res) => {
  const sendJson = (status, obj) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
  };
  // Host check first: DNS-rebinding / Host-spoofed requests are rejected
  // before any routing or CORS handling.
  const host = String(req.headers.host || '');
  if (host !== `127.0.0.1:${PORT}` && host !== `localhost:${PORT}`) {
    sendJson(403, { error: 'forbidden host' });
    return;
  }
  const origin = req.headers.origin;
  if (origin && !originAllowed(origin)) {
    sendJson(403, { error: 'forbidden origin' });
    return;
  }
  // CORS: reflect the (validated) origin, never '*'. Preflights carry no
  // auth token by design, so they are answered here, before the token check.
  if (origin && origin !== 'null') {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Bridge-Token');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
  if (req.method !== 'POST' || !routes[req.url]) { sendJson(404, { error: 'not found' }); return; }
  // Per-launch token: required on every API route, no exceptions.
  if (req.headers['x-bridge-token'] !== BRIDGE_TOKEN) {
    sendJson(401, { error: 'missing or invalid bridge token' });
    return;
  }
  const ip = req.socket.remoteAddress || 'unknown';
  if (rateLimited(ip)) {
    res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
    res.end(JSON.stringify({ error: 'rate limited — try again in a minute' }));
    return;
  }
  const contentType = String(req.headers['content-type'] || '');
  if (!contentType.startsWith('application/json')) {
    sendJson(415, { error: 'Content-Type must be application/json' });
    return;
  }
  let body = '';
  let bodyBytes = 0;
  let oversize = false;
  req.on('data', (c) => {
    if (oversize) return;
    bodyBytes += c.length;
    if (bodyBytes > MAX_BODY_BYTES) {
      oversize = true;
      sendJson(413, { error: 'request body too large (max 256 KB)' });
      req.destroy(); // oversize connections are destroyed, not drained
      return;
    }
    body += c;
  });
  req.on('end', async () => {
    if (oversize) return;
    let parsed = {};
    try {
      parsed = body ? JSON.parse(body) : {};
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('request body must be a JSON object');
      }
    } catch (e) {
      sendJson(400, { error: 'malformed JSON: ' + e.message });
      return;
    }
    try {
      const out = await routes[req.url](parsed);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
  });
});

server.timeout = 90_000; // RTW-04: request + server timeouts. 90 s (not
server.requestTimeout = 90_000; // 30 s): a slow-but-working RPC on this
server.headersTimeout = 10_000; // 1.5-CPU VM can take tens of seconds
// right after mining; destroying the response at 30 s turned completed
// work into false failures. 90 s still bounds every request.

server.listen(PORT, '127.0.0.1', () => {
  console.log(`KAT Wallet bridge listening on http://127.0.0.1:${PORT} (dev only, regtest)`);
  console.log(`Bridge token${TOKEN_FROM_ENV ? ' (from BRIDGE_TOKEN env)' : ' (random per launch)'}: ${BRIDGE_TOKEN}`);
  console.log('Paste the token into the wallet app when prompted — it is kept in memory only, never written to disk.');
});
