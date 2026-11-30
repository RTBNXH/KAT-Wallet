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
    return { chain, utxos };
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

  '/api/runes': async ({ chain }) => {
    // STUBBED — honest stub. The ord index (Step 3) is not built yet, so there
    // is no Rune data source. Never invent a balance.
    return { chain, connected: false, reason: 'ord index not connected (Step 3 ord fork still building)', runes: [] };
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
