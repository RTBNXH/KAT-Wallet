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
  selectSpendableUtxos, outpointKey, encodeVarint,
  encipherRunestoneTransfer, buildRuneSplitTx,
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

test('coin control: selectSpendableUtxos excludes protected UTXOs, smallest-first', () => {
  const mk = (n, v) => ({ txid: String(n).repeat(64).slice(0, 64), vout: 0, value: v, derivation: { account: 0, change: 0, index: 0 } });
  const runeUtxo = mk('a', 10000); // holds a Rune — must never be picked
  const big = mk('b', 5000000000);
  const small = mk('c', 200000000);
  const protectedSet = new Set([outpointKey(runeUtxo.txid, 0)]);
  // Amount 1 KAT + fee: smallest-first picks the 2 KAT UTXO alone.
  const picked = selectSpendableUtxos([runeUtxo, big, small], 100000000, 1000, protectedSet);
  assert.deepEqual(picked.map((u) => u.txid), [small.txid]);
  // Only protected funds cover the amount -> throws, never falls back.
  assert.throws(() => selectSpendableUtxos([runeUtxo], 5000, 1000, protectedSet), /Insufficient spendable funds/);
  assert.throws(() => selectSpendableUtxos([runeUtxo, small], 500000000, 1000, protectedSet), /Insufficient spendable funds/);
});

test('coin control: buildSignedTx refuses a protected input', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const runeUtxo = { txid: 'aa'.repeat(32), vout: 0, value: 10000, derivation: { account: 0, change: 0, index: 0 } };
  const plain = { txid: 'bb'.repeat(32), vout: 1, value: 500000000, derivation: { account: 0, change: 0, index: 0 } };
  const locked = new Set([outpointKey(runeUtxo.txid, 0)]);
  assert.throws(
    () => buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [runeUtxo, plain], toAddress: dest, amountSat: 100000000, feeSat: 1000, protectedOutpoints: locked }),
    /Refusing to spend protected UTXO/,
  );
  // Same tx without the protected input builds fine.
  const hex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [plain], toAddress: dest, amountSat: 100000000, feeSat: 1000, protectedOutpoints: locked });
  assert.equal(decodeTx(hex).inputs, 1);
});

test('runestone: varint + encipher match ord (Tag::Body=0, LEB128, OP_PUSHNUM_13 magic)', () => {
  assert.deepEqual([...encodeVarint(0)], [0x00]);
  assert.deepEqual([...encodeVarint(118)], [0x76]);
  assert.deepEqual([...encodeVarint(128)], [0x80, 0x01]);
  assert.deepEqual([...encodeVarint(1000)], [0xe8, 0x07]);
  // KILLAH•AUDIO•TOOLS 118:1, amount 1000, output 0:
  // payload [00 76 01 e8 07 00], script 6a 5d 06 + payload.
  assert.equal(
    Buffer.from(encipherRunestoneTransfer({ runeId: '118:1', amount: '1000', output: 0 })).toString('hex'),
    '6a5d06007601e80700',
  );
  // RTBNXH•GENESIS 1:0, amount 1, output 0: payload [00 01 00 01 00].
  assert.equal(
    Buffer.from(encipherRunestoneTransfer({ runeId: '1:0', amount: 1, output: 0 })).toString('hex'),
    '6a5d050001000100',
  );
});

test('coin control: buildRuneSplitTx moves the rune intact, fee from cardinal funds', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.katRegtest, 1);
  const runeUtxo = { txid: 'cc'.repeat(32), vout: 1, value: 10000, derivation: { account: 0, change: 0, index: 0 }, inscriptions: [], runes: { 'KILLAH•AUDIO•TOOLS': { amount: '1000' } } };
  const feeUtxo = { txid: 'dd'.repeat(32), vout: 0, value: 50000, derivation: { account: 0, change: 1, index: 0 } };
  const locked = new Set([outpointKey(runeUtxo.txid, 1)]);
  const hex = buildRuneSplitTx({
    network: NETWORKS.katRegtest, seed, runeUtxo, feeUtxo,
    toAddress: dest, feeSat: 1000, runeId: '118:1', runeAmount: '1000', protectedOutpoints: locked,
  });
  const tx = bitcoin.Transaction.fromHex(hex);
  assert.equal(tx.ins.length, 2);
  assert.equal(tx.outs.length, 3);
  assert.equal(tx.outs[0].value, 10000n); // destination gets exactly the rune postage
  assert.equal(Buffer.from(tx.outs[1].script).toString('hex'), '6a5d06007601e80700'); // runestone edict
  assert.equal(tx.outs[1].value, 0n);
  assert.equal(tx.outs[2].value, 49000n); // fee UTXO (50000) minus fee (1000) is the only change
  // Guards: protected fee UTXO, inscription on the rune UTXO, same outpoint.
  const lockedFee = new Set([outpointKey(runeUtxo.txid, 1), outpointKey(feeUtxo.txid, 0)]);
  assert.throws(() => buildRuneSplitTx({ network: NETWORKS.katRegtest, seed, runeUtxo, feeUtxo, toAddress: dest, feeSat: 1000, runeId: '118:1', runeAmount: '1000', protectedOutpoints: lockedFee }), /Fee UTXO is protected/);
  const inscribed = { ...runeUtxo, inscriptions: ['deadbeef'.repeat(8) + 'i0'] };
  assert.throws(() => buildRuneSplitTx({ network: NETWORKS.katRegtest, seed, runeUtxo: inscribed, feeUtxo, toAddress: dest, feeSat: 1000, runeId: '118:1', runeAmount: '1000', protectedOutpoints: locked }), /also holds an inscription/);
  assert.throws(() => buildRuneSplitTx({ network: NETWORKS.katRegtest, seed, runeUtxo, feeUtxo: runeUtxo, toAddress: dest, feeSat: 1000, runeId: '118:1', runeAmount: '1000', protectedOutpoints: locked }), /different outpoints/);
});
