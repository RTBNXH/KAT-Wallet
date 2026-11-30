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

function rpc(chain, method, params = []) {
  const node = NODES[chain];
  if (!node) throw new Error('Unknown chain: ' + chain);
  const cookie = fs.readFileSync(`${node.datadir}/regtest/.cookie`, 'utf8').trim();
  return fetch(`http://127.0.0.1:${node.rpcPort}/`, {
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
const imported = new Set();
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
  const key = chain + ':' + address;
  if (imported.has(key)) return;
  await ensureWatchWallet(chain);
  await rpc(chain, 'importdescriptors', [[{ desc: `addr(${address})`, timestamp: 0 }]]);
  imported.add(key);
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

  '/api/history': async ({ chain, address }) => {
    await importAddress(chain, address);
    const txs = await rpc(chain, 'listtransactions', ['*', 20, 0, true]);
    // listtransactions is wallet-wide; filter to txs involving this address.
    const mine = txs.filter((t) => t.address === address);
    return { chain, address, transactions: mine.map((t) => ({ txid: t.txid, amountSat: toSats(t.amount), confirmations: t.confirmations, category: t.category, time: t.time })) };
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
