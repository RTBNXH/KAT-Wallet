// KAT Wallet integration harness — REGTEST ONLY, nothing live.
// Uses the SAME src/core.js code as the browser app. Creates a wallet from the
// well-known test mnemonic (abandon x11 + about — NEVER a real wallet), funds
// it from the local regtest nodes, and sends real regtest transactions from the
// wallet code through the bridge. Prints txids + balances as evidence.
// Run: node test/integration.mjs   (nodes + bridge must be running)
import fs from 'node:fs';
import { mnemonicToSeed, getReceiveAddress, getChangeAddress, buildSignedTx, buildRuneSplitTx, buildPsbt, signPsbt, validatePsbt, finalizePsbt, selectSpendableUtxos, outpointKey, checkProtectionGate, NETWORKS } from '../src/core.js';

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
  // RTW-04: the bridge requires the per-launch token. Pass it via
  // BRIDGE_TOKEN (start the bridge with the same value, e.g.
  // BRIDGE_TOKEN=<token> node src/bridge.js).
  const headers = { 'Content-Type': 'application/json' };
  if (process.env.BRIDGE_TOKEN) headers['X-Bridge-Token'] = process.env.BRIDGE_TOKEN;
  const res = await fetch(BRIDGE + path, { method: 'POST', headers, body: JSON.stringify(body) });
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
  console.log('KAT UTXOs found:', katUtxos.utxos.length, JSON.stringify(katUtxos.utxos.map((u) => ({ txid: u.txid.slice(0, 12), vout: u.vout, value: u.value, protected: u.protected }))));
  if (!katUtxos.protectedKnown) throw new Error('coin control: ord index unreachable — KAT send blocked, not spent blind');
  // Protected set covers BOTH receive addresses: a Rune that moved to
  // receive[1] in an earlier run is still locked.
  const katUtxos1 = await bridge('/api/utxos', { chain: 'kat', addresses: [{ address: katAddr1, derivation: { account: 0, change: 0, index: 1 } }] });
  const protectedKeys = new Set([...katUtxos.utxos, ...katUtxos1.utxos].filter((u) => u.protected).map((u) => outpointKey(u.txid, u.vout)));
  console.log('KAT protected UTXOs (locked):', [...protectedKeys].map((k) => k.slice(0, 12)));
  if (protectedKeys.size < 3) throw new Error(`coin control: expected >=3 protected UTXOs (inscription + 2 rune mints), got ${protectedKeys.size}`);
  // Ordinary send: selection must exclude every protected UTXO.
  const spendable = selectSpendableUtxos(katUtxos.utxos, 10 * 1e8, 1000, protectedKeys);
  const katHex = buildSignedTx({ network: NETWORKS.katRegtest, seed, utxos: spendable, toAddress: katAddr1, amountSat: 10 * 1e8, feeSat: 1000, protectedOutpoints: protectedKeys });
  const katTx = await bridge('/api/broadcast', { chain: 'kat', hex: katHex });
  console.log('KAT wallet send txid:', katTx.txid);
  await minePaced('kat', katMiner, 1);
  // The ordinary send confirmed: receive[1] is up exactly 10 KAT. (Checked
  // HERE, before the split — the split moves a 10,000-sat postage output
  // between receive addresses and would shift this balance.)
  const katBal1 = await bridge('/api/balance', { chain: 'kat', address: katAddr1 });
  console.log('KAT receive[1] balance via bridge:', katBal1.confirmedSat / 1e8, 'KAT (expect before + 10 =', (katBefore1 + 10 * 1e8) / 1e8, ')');
  if (katBal1.confirmedSat !== katBefore1 + 10 * 1e8) throw new Error('KAT send did not confirm');
  // Baseline for the PSBT send: receive[0]'s balance AFTER the ordinary
  // send (the funding left receive[0] in that send, and leftover funds
  // from earlier runs may also have been spent by it — so the before-run
  // balance is NOT the baseline; this post-send balance is).
  const katBal0AfterOrdinary = await bridge('/api/balance', { chain: 'kat', address: katAddr0 });
  const katAfterOrdinary0 = katBal0AfterOrdinary.confirmedSat;
  console.log('KAT receive[0] after ordinary send:', katAfterOrdinary0 / 1e8, 'KAT (PSBT send will add 5)');
  // REGRESSION: the send must not have consumed a protected UTXO, and the
  // protected UTXOs must still be unspent afterwards.
  const sendBlock = await rpc('kat', 'getblock', [(await rpc('kat', 'getblockchaininfo')).bestblockhash, 2]);
  const sentTx = sendBlock.tx.find((t) => t.txid === katTx.txid);
  const spentKeys = sentTx.vin.map((i) => outpointKey(i.txid, i.vout));
  const violated = spentKeys.filter((k) => protectedKeys.has(k));
  if (violated.length) throw new Error(`coin control REGRESSION: ordinary send spent protected UTXO(s): ${violated.join(', ')}`);
  const katUtxosAfter = await bridge('/api/utxos', { chain: 'kat', addresses: [
    { address: katAddr0, derivation: { account: 0, change: 0, index: 0 } },
    { address: katAddr1, derivation: { account: 0, change: 0, index: 1 } },
  ] });
  const stillThere = [...protectedKeys].filter((k) => katUtxosAfter.utxos.some((u) => outpointKey(u.txid, u.vout) === k));
  if (stillThere.length !== protectedKeys.size) throw new Error(`coin control REGRESSION: ${protectedKeys.size - stillThere.length} protected UTXO(s) vanished after the send`);
  console.log('COIN CONTROL: ordinary send spent 0 protected UTXOs; all', protectedKeys.size, 'still unspent');
  // ---- PSBT send (KAT): build -> sign -> validate -> finalize -> broadcast ----
  // The same 10-KAT output that just landed at receive[1] is spent back to
  // receive[0] through the PSBT path. Before broadcast the SIGNED PSBT is
  // validated against the node itself (/api/psbt-validate): Core's
  // decodepsbt must agree on the shape and testmempoolaccept must allow
  // the finalized transaction. The PSBT send is subject to the same coin
  // control: its inputs must contain no protected outpoint.
  const psbtSrc = await bridge('/api/utxos', { chain: 'kat', addresses: [{ address: katAddr1, derivation: { account: 0, change: 0, index: 1 } }] });
  const psbtSpendable = selectSpendableUtxos(psbtSrc.utxos, 5 * 1e8, 1000, protectedKeys);
  const psbtBuilt = buildPsbt({ network: NETWORKS.katRegtest, seed, utxos: psbtSpendable, toAddress: katAddr0, amountSat: 5 * 1e8, feeSat: 1000, protectedOutpoints: protectedKeys });
  const psbtSigned = signPsbt({ psbt: psbtBuilt.psbt, network: NETWORKS.katRegtest, seed, utxos: psbtSpendable });
  const psbtReport = validatePsbt(psbtSigned.psbt, { network: NETWORKS.katRegtest, protectedOutpoints: protectedKeys });
  if (!psbtReport.fullySigned || psbtReport.feeSat !== 1000) throw new Error(`PSBT validation failed: fullySigned=${psbtReport.fullySigned} feeSat=${psbtReport.feeSat}`);
  console.log('KAT PSBT built + signed + validated locally: fee', psbtReport.feeSat, 'sats,', psbtReport.signedInputs.length, '/', psbtReport.inputs, 'inputs signed');
  const psbtNode = await bridge('/api/psbt-validate', { chain: 'kat', psbt: psbtSigned.base64 });
  console.log('KAT PSBT node validation:', JSON.stringify({ valid: psbtNode.valid, fullySigned: psbtNode.fullySigned, feeSat: psbtNode.feeSat, nodeFee: psbtNode.node?.decodepsbt?.fee, mempool: psbtNode.node?.testmempoolaccept }));
  if (!psbtNode.valid || !psbtNode.fullySigned) throw new Error('PSBT node validation failed: ' + JSON.stringify(psbtNode));
  if (!psbtNode.node?.testmempoolaccept?.allowed) throw new Error('PSBT node testmempoolaccept rejected: ' + JSON.stringify(psbtNode.node?.testmempoolaccept));
  if (psbtNode.node.decodepsbt.fee !== undefined && psbtNode.node.decodepsbt.fee !== null && Math.round(psbtNode.node.decodepsbt.fee * 1e8) !== 1000) {
    throw new Error(`PSBT node fee mismatch: decodepsbt says ${psbtNode.node.decodepsbt.fee} KAT, expected 0.00001`);
  }
  const psbtFinal = finalizePsbt(psbtSigned.psbt, { network: NETWORKS.katRegtest, protectedOutpoints: protectedKeys });
  const psbtTx = await bridge('/api/broadcast', { chain: 'kat', hex: psbtFinal.hex });
  console.log('KAT PSBT send txid:', psbtTx.txid);
  await minePaced('kat', katMiner, 1);
  const katBal0AfterPsbt = await bridge('/api/balance', { chain: 'kat', address: katAddr0 });
  // Baseline is the post-ordinary-send balance captured above — the
  // funding left receive[0] in the ordinary send, so katBefore0 is not
  // the baseline (leftover funds from earlier runs were spent by it too).
  console.log('KAT receive[0] balance via bridge:', katBal0AfterPsbt.confirmedSat / 1e8, 'KAT (expect after-ordinary + 5 =', (katAfterOrdinary0 + 5 * 1e8) / 1e8, ')');
  if (katBal0AfterPsbt.confirmedSat !== katAfterOrdinary0 + 5 * 1e8) throw new Error('KAT PSBT send did not confirm');
  const psbtBlock = await rpc('kat', 'getblock', [(await rpc('kat', 'getblockchaininfo')).bestblockhash, 2]);
  const psbtSentTx = psbtBlock.tx.find((t) => t.txid === psbtTx.txid);
  const psbtSpent = psbtSentTx.vin.map((i) => outpointKey(i.txid, i.vout));
  if (psbtSpent.some((k) => protectedKeys.has(k))) throw new Error('PSBT send spent a protected UTXO');
  console.log('PSBT SEND: KAT PSBT send confirmed; 0 protected UTXOs spent; node accepted the finalized transaction');
  // Rune split: move a KILLAH•AUDIO•TOOLS UTXO to the other receive address
  // with a Runestone edict, paying the fee from the (ordinary) change UTXO.
  // This is the ONLY sanctioned way to spend a protected UTXO. The source
  // address is found, not assumed: after the first run the KILLAH balance
  // lives at receive[1], so a re-run splits it back to receive[0].
  const scanAddrs = [
    { address: katAddr0, derivation: { account: 0, change: 0, index: 0 } },
    { address: katAddr1, derivation: { account: 0, change: 0, index: 1 } },
  ];
  const scanUtxos = await bridge('/api/utxos', { chain: 'kat', addresses: scanAddrs });
  // Prefer a PURE KILLAH UTXO (no other Rune, no inscription). A mixed bundle
  // (the pre-fix send's output holds KILLAH + GENESIS + the first inscription)
  // moves as one: unallocated Runes follow the first output by the default
  // pointer, and the inscription rides its sat — so the GENESIS assertions
  // below only apply when the chosen UTXO is pure.
  const killahCands = scanUtxos.utxos.filter((u) => u.runes && u.runes['KILLAH•AUDIO•TOOLS']);
  const pure = killahCands.filter((u) => Object.keys(u.runes).length === 1 && !(u.inscriptions || []).length);
  const killahUtxo = pure[0] || killahCands[0];
  if (!killahUtxo) throw new Error('split: no KILLAH UTXO found at receive[0] or receive[1]');
  const mixedBundle = Object.keys(killahUtxo.runes).length > 1 || (killahUtxo.inscriptions || []).length > 0;
  const killahAddr = killahUtxo.derivation.index === 0 ? katAddr0 : katAddr1;
  const splitDest = killahAddr === katAddr0 ? katAddr1 : katAddr0;
  const runeIdRes = await fetch('http://127.0.0.1:18081/rune/KILLAH%E2%80%A2AUDIO%E2%80%A2TOOLS', { headers: { Accept: 'application/json' } });
  const runeId = (await runeIdRes.json()).id;
  const runeAmount = String(killahUtxo.runes['KILLAH•AUDIO•TOOLS'].amount);
  const runeTotal = async (addr) => {
    const r = await bridge('/api/runes', { chain: 'kat', addresses: [addr] });
    const x = r.runes.find((y) => y.name === 'KILLAH•AUDIO•TOOLS');
    return x ? BigInt(x.amount) : 0n;
  };
  const genesisTotal = async (addr) => {
    const r = await bridge('/api/runes', { chain: 'kat', addresses: [addr] });
    const x = r.runes.find((y) => y.name === 'RTBNXH•GENESIS');
    return x ? BigInt(x.amount) : 0n;
  };
  const destBefore = await runeTotal(splitDest);
  const srcBefore = await runeTotal(killahAddr);
  const genesisSrcBefore = await genesisTotal(killahAddr);
  const genesisDestBefore = await genesisTotal(splitDest);
  const changeUtxos = await bridge('/api/utxos', { chain: 'kat', addresses: [{ address: getChangeAddress(seed, NETWORKS.katRegtest, 0), derivation: { account: 0, change: 1, index: 0 } }] });
  const feeUtxo = [...changeUtxos.utxos].filter((u) => !u.protected).sort((a, b) => b.value - a.value)[0];
  if (!feeUtxo) throw new Error('split: no spendable fee UTXO at change[0]');
  const splitHex = buildRuneSplitTx({
    network: NETWORKS.katRegtest, seed, runeUtxo: killahUtxo, feeUtxo,
    toAddress: splitDest, feeSat: 1000, runeId, runeAmount, protectedOutpoints: protectedKeys,
  });
  const splitTx = await bridge('/api/broadcast', { chain: 'kat', hex: splitHex });
  console.log('KAT rune split txid:', splitTx.txid, `(KILLAH•AUDIO•TOOLS ${runeAmount} ${runeId} ${killahAddr.slice(0, 12)} -> ${splitDest.slice(0, 12)})`);
  await minePaced('kat', katMiner, 1);
  // Poll until the ord index (5s poll) has caught up: the destination total
  // must rise by exactly the split amount.
  let destAfter = destBefore;
  for (let i = 0; i < 6; i++) {
    destAfter = await runeTotal(splitDest);
    if (destAfter === destBefore + BigInt(runeAmount)) break;
    await new Promise((r) => setTimeout(r, 5000));
  }
  if (destAfter !== destBefore + BigInt(runeAmount)) throw new Error(`split: destination should hold ${destBefore + BigInt(runeAmount)} KILLAH•AUDIO•TOOLS, got ${destAfter}`);
  const srcAfter = await runeTotal(killahAddr);
  if (srcAfter !== srcBefore - BigInt(runeAmount)) throw new Error(`split: source should hold ${srcBefore - BigInt(runeAmount)} KILLAH•AUDIO•TOOLS, got ${srcAfter}`);
  if ((await genesisTotal(killahAddr)) !== genesisSrcBefore) {
    if (!mixedBundle) throw new Error('split: RTBNXH•GENESIS at the source must be untouched by a pure KILLAH split');
    // Mixed bundle: GENESIS rode the default pointer to the destination.
    if ((await genesisTotal(splitDest)) !== genesisDestBefore + 1n) throw new Error('split: mixed bundle should carry its GENESIS to the destination');
  }
  if ((await genesisTotal(splitDest)) !== genesisDestBefore && !mixedBundle) throw new Error('split: RTBNXH•GENESIS at the destination must be untouched by a pure KILLAH split');
  console.log('RUNE SPLIT: KILLAH•AUDIO•TOOLS', runeAmount, 'moved cleanly; GENESIS', mixedBundle ? 'rode along (mixed bundle, expected)' : 'untouched');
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
  // RTW-03 (bridge half): BTC status is UNKNOWN, never stamped safe —
  // no `protected: false` on any BTC UTXO, protectionUnknown set, and the
  // fail-closed gate refuses a BTC send while protectedKnown is false.
  if (btcUtxos.protectedKnown !== false) throw new Error('RTW-03: BTC protectedKnown must be false (no BTC ord index on regtest)');
  for (const u of btcUtxos.utxos) {
    if (!u.protectionUnknown) throw new Error('RTW-03: BTC UTXO must carry protectionUnknown: true');
    if ('protected' in u) throw new Error('RTW-03: BTC UTXO must NOT be stamped protected: false when status is unknown');
  }
  try {
    checkProtectionGate('btc', btcUtxos.protectedKnown, btcUtxos.protectedReason);
    throw new Error('RTW-03: BTC send gate should have refused with protectedKnown: false');
  } catch (e) {
    if (!/Send blocked/.test(e.message)) throw e;
  }
  console.log('RTW-03: BTC UTXOs are protectionUnknown; the app-level gate refuses BTC sends (see below)');
  // NOTE: the send below drives core + bridge directly, as the OPERATOR
  // (the same privilege as funding from the miner wallet) — it deliberately
  // bypasses the app's fail-closed gate, which is what the test wallet's
  // regtest funding needs. The app itself refuses a BTC send while
  // protectedKnown is false (asserted above + in test/app-smoke.mjs).
  const btcHex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: btcUtxos.utxos, toAddress: btcAddr1, amountSat: 0.1 * 1e8, feeSat: 1000 });
  const btcTx = await bridge('/api/broadcast', { chain: 'btc', hex: btcHex });
  console.log('BTC wallet send txid:', btcTx.txid);
  await minePaced('btc', btcMiner, 1);
  const btcBal1 = await bridge('/api/balance', { chain: 'btc', address: btcAddr1 });
  console.log('BTC receive[1] balance via bridge:', btcBal1.confirmedSat / 1e8, 'BTC (expect before + 0.1 =', (btcBefore1 + 0.1 * 1e8) / 1e8, ')');
  if (btcBal1.confirmedSat !== btcBefore1 + 0.1 * 1e8) throw new Error('BTC send did not confirm');
  // Baseline for the PSBT send, same reasoning as the KAT side.
  const btcBal0AfterOrdinary = await bridge('/api/balance', { chain: 'btc', address: btcAddr0 });
  const btcAfterOrdinary0 = btcBal0AfterOrdinary.confirmedSat;
  console.log('BTC receive[0] after ordinary send:', btcAfterOrdinary0 / 1e8, 'BTC (PSBT send will add 0.05)');
  // ---- PSBT send (BTC): same path on the shared code (operator-level,
  // bypassing the app's fail-closed gate exactly as the manual BTC send
  // above does — the app itself still refuses BTC sends while no BTC ord
  // index exists). 0.05 BTC back to receive[0] through a PSBT.
  const btcPsbtUtxos = await bridge('/api/utxos', { chain: 'btc', addresses: [{ address: btcAddr1, derivation: { account: 0, change: 0, index: 1 } }] });
  const btcPsbtInputs = [...btcPsbtUtxos.utxos].filter((u) => u.value >= 0.05 * 1e8 + 1000).sort((a, b) => b.value - a.value);
  if (!btcPsbtInputs.length) throw new Error('PSBT send: no BTC UTXO at receive[1] covers 0.05 BTC + fee');
  const btcPsbtBuilt = buildPsbt({ network: NETWORKS.btcRegtest, seed, utxos: [btcPsbtInputs[0]], toAddress: btcAddr0, amountSat: 0.05 * 1e8, feeSat: 1000 });
  const btcPsbtSigned = signPsbt({ psbt: btcPsbtBuilt.psbt, network: NETWORKS.btcRegtest, seed, utxos: [btcPsbtInputs[0]] });
  const btcPsbtReport = validatePsbt(btcPsbtSigned.psbt, { network: NETWORKS.btcRegtest });
  if (!btcPsbtReport.fullySigned || btcPsbtReport.feeSat !== 1000) throw new Error(`BTC PSBT validation failed: fullySigned=${btcPsbtReport.fullySigned} feeSat=${btcPsbtReport.feeSat}`);
  const btcPsbtNode = await bridge('/api/psbt-validate', { chain: 'btc', psbt: btcPsbtSigned.base64 });
  console.log('BTC PSBT node validation:', JSON.stringify({ valid: btcPsbtNode.valid, fullySigned: btcPsbtNode.fullySigned, feeSat: btcPsbtNode.feeSat, mempool: btcPsbtNode.node?.testmempoolaccept }));
  if (!btcPsbtNode.valid || !btcPsbtNode.node?.testmempoolaccept?.allowed) throw new Error('BTC PSBT node validation failed: ' + JSON.stringify(btcPsbtNode));
  const btcPsbtFinal = finalizePsbt(btcPsbtSigned.psbt, { network: NETWORKS.btcRegtest });
  const btcPsbtTx = await bridge('/api/broadcast', { chain: 'btc', hex: btcPsbtFinal.hex });
  console.log('BTC PSBT send txid:', btcPsbtTx.txid);
  await minePaced('btc', btcMiner, 1);
  const btcBal0AfterPsbt = await bridge('/api/balance', { chain: 'btc', address: btcAddr0 });
  // Baseline is the post-ordinary-send balance captured above.
  console.log('BTC receive[0] balance via bridge:', btcBal0AfterPsbt.confirmedSat / 1e8, 'BTC (expect after-ordinary + 0.05 =', (btcAfterOrdinary0 + 0.05 * 1e8) / 1e8, ')');
  if (btcBal0AfterPsbt.confirmedSat !== btcAfterOrdinary0 + 0.05 * 1e8) throw new Error('BTC PSBT send did not confirm');
  console.log('PSBT SEND: BTC PSBT send confirmed; node accepted the finalized transaction');

  console.log('\n=== INTEGRATION PASSED ===');
  console.log('KAT send txid:', katTx.txid);
  console.log('BTC send txid:', btcTx.txid);
}

main().catch((e) => { console.error('INTEGRATION FAILED:', e.message); process.exit(1); });
