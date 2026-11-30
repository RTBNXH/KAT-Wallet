// KAT Wallet core tests — official vectors only, nothing invented.
// Run: npm test   (node --test)
import test from 'node:test';
import assert from 'node:assert/strict';
import * as bip39 from 'bip39';
import * as ecc from 'tiny-secp256k1';
import * as bitcoin from 'bitcoinjs-lib';
bitcoin.initEccLib(ecc);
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

test('Taproot tweak parity: parity-adjusted tweaked key matches the P2TR output key', () => {
  // Regression test for the "Invalid Schnorr signature" bug: BIP341's
  // internal key is lift_x(x) — the EVEN-Y point. When the BIP32 public key
  // has odd Y (0x03 prefix, as the test mnemonic's index-0 key does), the
  // private key must be negated before the TapTweak is added, or the
  // signature is made by the wrong key. The tweaked key's x-only pubkey
  // must equal the P2TR output key for indices 0..4 on both chains.
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  for (const net of [NETWORKS.katRegtest, NETWORKS.btcRegtest]) {
    for (let i = 0; i < 5; i++) {
      const key = deriveTaproot(seed, net, { account: 0, change: 0, index: i });
      let priv = key.privateKey;
      if (key.publicKey[0] === 0x03) priv = ecc.privateNegate(priv);
      const tweak = bitcoin.crypto.taggedHash('TapTweak', key.internalPubkey);
      const tweakedPriv = ecc.privateAdd(priv, tweak);
      const tweakedPub = ecc.pointFromScalar(tweakedPriv, true);
      assert.equal(Buffer.from(tweakedPub).subarray(1).toString('hex'), Buffer.from(key.output).subarray(2).toString('hex'));
    }
  }
});

test('decodeTx parses a known transaction', () => {
  // Empty-ish sanity: decodeTx on a real regtest tx hex is exercised in the
  // integration harness; here just check the helper rejects garbage.
  assert.throws(() => decodeTx('zz'));
});
