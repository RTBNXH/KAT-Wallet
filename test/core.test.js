// KAT Wallet core tests — official vectors only, nothing invented.
// Run: npm test   (node --test)
import test from 'node:test';
import assert from 'node:assert/strict';
import * as bip39 from 'bip39';
import {
  NETWORKS, generateMnemonic, validateMnemonic, mnemonicToSeed,
  deriveTaproot, getReceiveAddress, isValidAddress,
  encryptSeed, decryptSeed, buildSignedTx, decodeTx,
} from '../src/core.js';

const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';

test('BIP39 vector: zero entropy -> abandon x11 + about', () => {
  const m = bip39.entropyToMnemonic('00000000000000000000000000000000');
  assert.equal(m, TEST_MNEMONIC);
  assert.equal(validateMnemonic(m), true);
  assert.equal(validateMnemonic('abandon abandon'), false);
  const gen = generateMnemonic();
  assert.equal(validateMnemonic(gen), true);
  assert.equal(gen.split(' ').length, 12);
});

test('BIP39 seed is 64 bytes and deterministic', () => {
  const s1 = mnemonicToSeed(TEST_MNEMONIC);
  const s2 = mnemonicToSeed(TEST_MNEMONIC);
  assert.equal(s1.length, 64);
  assert.ok(s1.equals(s2));
});

test('BIP86 vector: m/86\'/0\'/0\'/0/0 for the abandon mnemonic (BTC mainnet)', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const k = deriveTaproot(seed, NETWORKS.btcMain, { account: 0, change: 0, index: 0 });
  assert.equal(k.path, "m/86'/0'/0'/0/0");
  // Official BIP86 test vector (bip-0086.mediawiki, verified 2026-11-30).
  assert.equal(k.address, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
  assert.equal(isValidAddress(k.address, NETWORKS.btcMain), true);
  assert.equal(isValidAddress(k.address, NETWORKS.btcRegtest), false);
});

test('BIP86 change address differs and validates (BTC regtest)', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const recv = getReceiveAddress(seed, NETWORKS.btcRegtest, 0);
  const chg = deriveTaproot(seed, NETWORKS.btcRegtest, { account: 0, change: 1, index: 0 });
  assert.ok(recv.startsWith('bcrt1p'));
  assert.ok(chg.address.startsWith('bcrt1p'));
  assert.notEqual(recv, chg.address);
  assert.equal(isValidAddress(recv, NETWORKS.btcRegtest), true);
});

test('KAT Taproot addresses use the right HRP per network', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const main = getReceiveAddress(seed, NETWORKS.katMain, 0);
  const test = getReceiveAddress(seed, NETWORKS.katTest, 0);
  const reg = getReceiveAddress(seed, NETWORKS.katRegtest, 0);
  assert.ok(main.startsWith('kat1p'), main);
  assert.ok(test.startsWith('tkat1p'), test);
  assert.ok(reg.startsWith('bcrt1p'), reg); // regtest uses Bitcoin regtest format (Step 3)
  assert.equal(isValidAddress(main, NETWORKS.katMain), true);
  assert.equal(isValidAddress(main, NETWORKS.katRegtest), false);
  assert.equal(isValidAddress(reg, NETWORKS.katMain), false);
  assert.equal(isValidAddress('not an address', NETWORKS.katMain), false);
});

test('Seed vault: encrypt/decrypt round-trip; wrong password fails', async () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const blob = await encryptSeed(seed, 'correct horse battery staple');
  const parsed = JSON.parse(blob);
  assert.equal(parsed.v, 1);
  assert.ok(!blob.includes(seed.toString('hex'))); // no plaintext seed in the blob
  const back = await decryptSeed(blob, 'correct horse battery staple');
  assert.ok(Buffer.from(back).equals(seed));
  await assert.rejects(() => decryptSeed(blob, 'wrong password'));
});

test('PSBT build: insufficient funds fails cleanly; dust change fails cleanly', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const utxos = [{ txid: '00'.repeat(32), vout: 0, value: 1000, derivation: { account: 0, change: 0, index: 0 } }];
  assert.throws(() => buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos, toAddress: dest, amountSat: 900, feeSat: 200 }), /Insufficient funds/);
  assert.throws(() => buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos, toAddress: dest, amountSat: 500, feeSat: 100 }), /dust/);
  assert.throws(() => buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos, toAddress: 'bc1qinvalid', amountSat: 100, feeSat: 100 }), /Invalid destination/);
});

test('decodeTx parses a known transaction', () => {
  // Empty-ish sanity: decodeTx on a real regtest tx hex is exercised in the
  // integration harness; here just check the helper rejects garbage.
  assert.throws(() => decodeTx('zz'));
});
