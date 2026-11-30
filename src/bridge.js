// KAT Wallet bridge — DEV ONLY (regtest). A tiny localhost HTTP server that
// proxies the wallet app's public-chain reads to the local regtest nodes and
// broadcasts already-signed transactions.
//
// SECURITY: this bridge NEVER sees a private key, a seed, or a mnemonic. It
// only receives addresses (public), UTXO queries, and signed raw transactions.
// It binds 127.0.0.1 only. In production the bridge is replaced by a Neutrino
// (BIP 157/158) light client inside the app (DESIGN.md §7.3) — there is no
// server in the production path at all.
//
// Usage: node src/bridge.js   (nodes must already be running — see tools/start-regtest.sh)
// Endpoints (POST JSON): /api/status /api/balance /api/utxos /api/broadcast
//                        /api/history /api/runes /api/peers
import http from 'node:http';
import fs from 'node:fs';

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
    headers: {
      'Content-Type': 'application/json',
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
    // Core's scantxoutset returns { txouts: <count>, unspents: [...],
    // total_amount: <coins> } — NOT total_amt / txouts-array.
    const scan = await rpc(chain, 'scantxoutset', ['start', [`addr(${address})`]]);
    return { chain, address, confirmedSat: toSats(scan.total_amount), unconfirmedSat: 0, utxoCount: scan.txouts };
  },

  '/api/utxos': async ({ chain, addresses }) => {
    // addresses: [{ address, derivation: { account, change, index } }]
    const utxos = [];
    for (const a of addresses) {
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
    // KAT sends rather than spending blind. BTC has no ord index on regtest,
    // so its UTXOs carry protected: false with protectedKnown: false — a
    // known gap, recorded in WALLET-NOTES.md.
    let protectedKnown = chain !== 'kat';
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
        for (const u of utxos) { u.protected = false; u.inscriptions = []; u.runes = {}; }
      }
    } else {
      for (const u of utxos) { u.protected = false; u.inscriptions = []; u.runes = {}; }
    }
    return { chain, utxos, protectedKnown, protectedReason };
  },

  '/api/broadcast': async ({ chain, hex }) => {
    const txid = await rpc(chain, 'sendrawtransaction', [hex]);
    return { chain, txid };
  },

  '/api/history': async ({ chain, address, addresses }) => {
    // Accepts one address or an array (the app passes all scanned addresses
    // so sends FROM change/receive[1+] show up too — a single-address watch
    // would miss them). Imports all of them in one call, one rescan.
    const list = addresses && addresses.length ? addresses : [address];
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
    if (chain !== 'kat') {
      return { chain, connected: false, reason: 'no ord index for this chain on regtest', runes: [], inscriptions: [] };
    }
    const list = (addresses && addresses.length ? addresses : address ? [address] : [])
      .map((a) => (typeof a === 'string' ? a : a.address)).filter(Boolean);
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
    const peers = await rpc(chain, 'getpeerinfo');
    const info = await rpc(chain, 'getblockchaininfo');
    return { chain, peerCount: peers.length, height: info.blocks, bestblockhash: info.bestblockhash };
  },
};

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
  if (req.method !== 'POST' || !routes[req.url]) { res.writeHead(404); res.end(JSON.stringify({ error: 'not found' })); return; }
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', async () => {
    try {
      const out = await routes[req.url](body ? JSON.parse(body) : {});
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
  });
});

const PORT = process.env.BRIDGE_PORT || 8787;
server.listen(PORT, '127.0.0.1', () => {
  console.log(`KAT Wallet bridge listening on http://127.0.0.1:${PORT} (dev only, regtest)`);
});
