// KAT Wallet integration harness — REGTEST ONLY, nothing live.
// Uses the SAME src/core.js code as the browser app. Creates a wallet from the
// well-known test mnemonic (abandon x11 + about — NEVER a real wallet), funds
// it from the local regtest nodes, and sends real regtest transactions from the
// wallet code through the bridge. Prints txids + balances as evidence.
// Run: node test/integration.mjs   (nodes + bridge must be running)
import fs from 'node:fs';
import { mnemonicToSeed, getReceiveAddress, buildSignedTx, NETWORKS } from '../src/core.js';

const HOME = process.env.HOME || '/home/hatch';
const BRIDGE = 'http://127.0.0.1:8787';
const MNEMONIC = 'abandon '.repeat(11) + 'about'; // TEST ONLY — public test vector

const NODES = {
  kat: { cli: `${HOME}/workspace/rtbnxh-chain/build/core/build/bin/bitcoin-cli`, dir: `${HOME}/workspace/rtbnxh-chain/build/regtest-wallet-kat`, rpcPort: 19446 },
  btc: { cli: `${HOME}/workspace/kat-wallet/tools/bitcoin-29.0/bin/bitcoin-cli`, dir: `${HOME}/workspace/kat-wallet/tools/btc-regtest`, rpcPort: 18443 },
};

async function rpc(chain, method, params = [], wallet = null) {
  const n = NODES[chain];
  const cookie = fs.readFileSync(`${n.dir}/regtest/.cookie`, 'utf8').trim();
  const url = wallet ? `http://127.0.0.1:${n.rpcPort}/wallet/${wallet}` : `http://127.0.0.1:${n.rpcPort}/`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(cookie).toString('base64') },
    body: JSON.stringify({ jsonrpc: '1.0', id: 'harness', method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`${chain} ${method}: ${j.error.message}`);
  return j.result;
}

async function bridge(path, body) {
  const res = await fetch(BRIDGE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const j = await res.json();
  if (j.error) throw new Error(`bridge ${path}: ${j.error}`);
  return j;
}

// Mine N blocks to `addr` with setmocktime pacing (+150s per block — DigiShield
// raises difficulty on instant blocks, so pacing keeps mining instant).
// Pacing starts from the TIP's block time: wall-clock mocktime fails on a fresh
// chain whose genesis is hours old ("time-too-new" past the 2h future limit).
// NOTE: mocktime puts block timestamps in the PAST relative to the miner
// wallet's creation time, so the wallet skips those coinbase txs (birth-time
// filter) — call rescanWallet() after mining, before funding.
async function minePaced(chain, addr, n) {
  const info = await rpc(chain, 'getblockchaininfo');
  const header = await rpc(chain, 'getblockheader', [info.bestblockhash]);
  let t = header.time;
  for (let k = 1; k <= n; k++) {
    t += 150;
    await rpc(chain, 'setmocktime', [t]);
    await rpc(chain, 'generatetoaddress', [1, addr]);
  }
  await rpc(chain, 'setmocktime', [0]);
}

async function rescanWallet(chain, wallet) {
  const info = await rpc(chain, 'getblockchaininfo');
  await rpc(chain, 'rescanblockchain', [0, info.blocks], wallet);
}

async function main() {
  console.log('=== KAT WALLET INTEGRATION (regtest, test mnemonic — NEVER real funds) ===');
  const seed = mnemonicToSeed(MNEMONIC);
  const katAddr0 = getReceiveAddress(seed, NETWORKS.katRegtest, 0);
  const katAddr1 = getReceiveAddress(seed, NETWORKS.katRegtest, 1);
  const btcAddr0 = getReceiveAddress(seed, NETWORKS.btcRegtest, 0);
  const btcAddr1 = getReceiveAddress(seed, NETWORKS.btcRegtest, 1);
  console.log('KAT receive[0]:', katAddr0);
  console.log('KAT receive[1]:', katAddr1);
  console.log('BTC receive[0]:', btcAddr0);
  console.log('BTC receive[1]:', btcAddr1);

  // ---- KAT: fund the wallet, then send from the wallet ----
  // Balances are asserted as DELTAS: the harness reuses the same test
  // addresses across runs, so earlier runs' funds are still there.
  const katBefore0 = (await bridge('/api/balance', { chain: 'kat', address: katAddr0 })).confirmedSat;
  const katBefore1 = (await bridge('/api/balance', { chain: 'kat', address: katAddr1 })).confirmedSat;
  const katMiner = await rpc('kat', 'getnewaddress', [], 'miner');
  console.log('\n--- KAT: mining 101 blocks to mature coinbase…');
  await minePaced('kat', katMiner, 101);
  await rescanWallet('kat', 'miner');
  console.log('KAT height:', (await rpc('kat', 'getblockchaininfo')).blocks);
  await rpc('kat', 'sendtoaddress', [katAddr0, 50], 'miner');
  await minePaced('kat', katMiner, 1);
  const katBal = await bridge('/api/balance', { chain: 'kat', address: katAddr0 });
  console.log('KAT balance via bridge:', katBal.confirmedSat / 1e8, 'KAT (expect before + 50 =', (katBefore0 + 50 * 1e8) / 1e8, ')');
  if (katBal.confirmedSat !== katBefore0 + 50 * 1e8) throw new Error('KAT funding balance mismatch');

  const katUtxos = await bridge('/api/utxos', { chain: 'kat', addresses: [{ address: katAddr0, derivation: { account: 0, change: 0, index: 0 } }] });
  console.log('KAT UTXOs found:', katUtxos.utxos.length, JSON.stringify(katUtxos.utxos.map((u) => ({ txid: u.txid.slice(0, 12), vout: u.vout, value: u.value }))));
  const katHex = buildSignedTx({ network: NETWORKS.katRegtest, seed, utxos: katUtxos.utxos, toAddress: katAddr1, amountSat: 10 * 1e8, feeSat: 1000 });
  const katTx = await bridge('/api/broadcast', { chain: 'kat', hex: katHex });
  console.log('KAT wallet send txid:', katTx.txid);
  await minePaced('kat', katMiner, 1);
  const katBal1 = await bridge('/api/balance', { chain: 'kat', address: katAddr1 });
  console.log('KAT receive[1] balance via bridge:', katBal1.confirmedSat / 1e8, 'KAT (expect before + 10 =', (katBefore1 + 10 * 1e8) / 1e8, ')');
  if (katBal1.confirmedSat !== katBefore1 + 10 * 1e8) throw new Error('KAT send did not confirm');
  const katHist = await bridge('/api/history', { chain: 'kat', address: katAddr0 });
  console.log('KAT history entries (wallet-wide):', katHist.transactions.length, JSON.stringify(katHist.transactions.map((t) => t.txid.slice(0, 8))));
  // receive[0] got the 50 KAT funding AND sent 10 KAT — both must show.
  if (katHist.transactions.length < 2) throw new Error('KAT history missing transactions');
  if (!katHist.transactions.some((t) => t.txid === katTx.txid)) throw new Error('KAT history missing the wallet send');

  // ---- BTC: fund the wallet, then send from the wallet ----
  const btcBefore0 = (await bridge('/api/balance', { chain: 'btc', address: btcAddr0 })).confirmedSat;
  const btcBefore1 = (await bridge('/api/balance', { chain: 'btc', address: btcAddr1 })).confirmedSat;
  const btcMiner = await rpc('btc', 'getnewaddress', [], 'miner');
  console.log('\n--- BTC: mining 101 blocks to mature coinbase…');
  await minePaced('btc', btcMiner, 101);
  await rescanWallet('btc', 'miner');
  console.log('BTC height:', (await rpc('btc', 'getblockchaininfo')).blocks);
  await rpc('btc', 'sendtoaddress', [btcAddr0, 1], 'miner');
  await minePaced('btc', btcMiner, 1);
  const btcBal = await bridge('/api/balance', { chain: 'btc', address: btcAddr0 });
  console.log('BTC balance via bridge:', btcBal.confirmedSat / 1e8, 'BTC (expect before + 1 =', (btcBefore0 + 1 * 1e8) / 1e8, ')');
  if (btcBal.confirmedSat !== btcBefore0 + 1 * 1e8) throw new Error('BTC funding balance mismatch');

  const btcUtxos = await bridge('/api/utxos', { chain: 'btc', addresses: [{ address: btcAddr0, derivation: { account: 0, change: 0, index: 0 } }] });
  console.log('BTC UTXOs found:', btcUtxos.utxos.length);
  const btcHex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: btcUtxos.utxos, toAddress: btcAddr1, amountSat: 0.1 * 1e8, feeSat: 1000 });
  const btcTx = await bridge('/api/broadcast', { chain: 'btc', hex: btcHex });
  console.log('BTC wallet send txid:', btcTx.txid);
  await minePaced('btc', btcMiner, 1);
  const btcBal1 = await bridge('/api/balance', { chain: 'btc', address: btcAddr1 });
  console.log('BTC receive[1] balance via bridge:', btcBal1.confirmedSat / 1e8, 'BTC (expect before + 0.1 =', (btcBefore1 + 0.1 * 1e8) / 1e8, ')');
  if (btcBal1.confirmedSat !== btcBefore1 + 0.1 * 1e8) throw new Error('BTC send did not confirm');

  console.log('\n=== INTEGRATION PASSED ===');
  console.log('KAT send txid:', katTx.txid);
  console.log('BTC send txid:', btcTx.txid);
}

main().catch((e) => { console.error('INTEGRATION FAILED:', e.message); process.exit(1); });
