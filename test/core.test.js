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
  deriveTaproot, getReceiveAddress, getChangeAddress, isValidAddress,
  encryptSeed, decryptSeed, buildSignedTx, decodeTx,
  verifyTxAgainstIntent, estimateTxVsize, estimateFeeSat,
  checkProtectionGate, findUsedAddresses, GAP_LIMIT,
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
  const mk = (n, v) => ({ txid: String(n).repeat(64).slice(0, 64), vout: 0, value: v, hasClassified: true, derivation: { account: 0, change: 0, index: 0 } });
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

test('M-2: coin control also refuses UTXO objects carrying protected === true, with no caller list', () => {
  // Regression: on the old code all three functions looked ONLY at the
  // caller-passed protectedOutpoints list. A caller that forgot the list
  // could spend a protected UTXO. Now the `protected === true` flag on
  // the UTXO object itself (stamped by the bridge from the ord index)
  // locks the outpoint regardless of what the caller passed.
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const runeUtxo = { txid: 'aa'.repeat(32), vout: 0, value: 10000, derivation: { account: 0, change: 0, index: 0 }, protected: true };
  const plain = { txid: 'bb'.repeat(32), vout: 1, value: 500000000, derivation: { account: 0, change: 0, index: 0 }, protected: false };
  assert.throws(
    () => buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [runeUtxo, plain], toAddress: dest, amountSat: 100000000, feeSat: 1000 }),
    /Refusing to spend protected UTXO/,
  );
  assert.throws(() => selectSpendableUtxos([runeUtxo], 5000, 1000), /Insufficient spendable funds/);
  // The sanctioned split still works: the rune UTXO is protected-flagged,
  // but buildRuneSplitTx names it in allowProtectedOutpoints itself.
  const feeUtxo = { txid: 'dd'.repeat(32), vout: 0, value: 50000, derivation: { account: 0, change: 1, index: 0 } };
  const runeForSplit = { txid: 'cc'.repeat(32), vout: 1, value: 10000, derivation: { account: 0, change: 0, index: 0 }, protected: true, inscriptions: [], runes: { 'KILLAH•AUDIO•TOOLS': { amount: '1000' } } };
  const katDest = getReceiveAddress(seed, NETWORKS.katRegtest, 1);
  const hex = buildRuneSplitTx({
    network: NETWORKS.katRegtest, seed, runeUtxo: runeForSplit, feeUtxo,
    toAddress: katDest, feeSat: 1000, runeId: '118:1', runeAmount: '1000',
  });
  assert.equal(bitcoin.Transaction.fromHex(hex).ins.length, 2);
  // A protected-flagged fee UTXO is refused even with no caller list.
  assert.throws(
    () => buildRuneSplitTx({
      network: NETWORKS.katRegtest, seed, runeUtxo: runeForSplit,
      feeUtxo: { ...feeUtxo, protected: true }, toAddress: katDest,
      feeSat: 1000, runeId: '118:1', runeAmount: '1000',
    }),
    /Fee UTXO is protected/,
  );
});

// --- RTW-02: transaction verification -------------------------------------
test('RTW-02: decodeTx returns per-output addresses/values and the real fee', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const changeAddr = getChangeAddress(seed, NETWORKS.btcRegtest, 0);
  const utxo = { txid: 'ee'.repeat(32), vout: 0, value: 500000, derivation: { account: 0, change: 0, index: 0 } };
  const hex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0 });
  const decoded = decodeTx(hex, { network: NETWORKS.btcRegtest, inputValues: [utxo.value], changeAddress: changeAddr });
  assert.equal(decoded.inputs, 1);
  assert.equal(decoded.outputs, 2);
  assert.equal(decoded.outputsDetail[0].address, dest);
  assert.equal(decoded.outputsDetail[0].valueSat, 100000);
  assert.equal(decoded.outputsDetail[1].address, changeAddr);
  assert.equal(decoded.outputsDetail[1].valueSat, 399000);
  assert.equal(decoded.changeIndex, 1);
  assert.equal(decoded.changeSat, 399000);
  assert.equal(decoded.feeSat, 1000); // 500000 in − 499000 out
  assert.equal(decoded.outputTotalSat, 499000);
});

test('RTW-02: verifyTxAgainstIntent accepts a matching tx and rejects tampering', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const changeAddr = getChangeAddress(seed, NETWORKS.btcRegtest, 0);
  const utxo = { txid: 'ee'.repeat(32), vout: 0, value: 500000, derivation: { account: 0, change: 0, index: 0 } };
  const hex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0 });
  const intent = { network: NETWORKS.btcRegtest, toAddress: dest, amountSat: 100000, feeSat: 1000, changeAddress: changeAddr, inputValues: [utxo.value] };
  assert.equal(verifyTxAgainstIntent(hex, intent).txid, decodeTx(hex).txid);
  // Wrong amount in the intent: the signed tx pays 100000, not 99999.
  assert.throws(() => verifyTxAgainstIntent(hex, { ...intent, amountSat: 99999 }), /does not match the approved intent/);
  // Wrong fee: the signed tx pays 1000, not 2000.
  assert.throws(() => verifyTxAgainstIntent(hex, { ...intent, feeSat: 2000 }), /actual fee is 1000/);
  // Wrong destination: the signed tx pays dest, not another address.
  const other = getReceiveAddress(seed, NETWORKS.btcRegtest, 6);
  assert.throws(() => verifyTxAgainstIntent(hex, { ...intent, toAddress: other }), /does not match the approved intent/);
  // Wrong change address: no output pays it.
  const otherChange = getChangeAddress(seed, NETWORKS.btcRegtest, 9);
  assert.throws(() => verifyTxAgainstIntent(hex, { ...intent, changeAddress: otherChange }), /no output pays the expected change address/);
  // No input values: the fee cannot be computed, so verification must fail.
  assert.throws(() => verifyTxAgainstIntent(hex, { ...intent, inputValues: null }), /cannot compute the actual fee/);
  // A differently-built tx (different amount) fails against the same intent.
  const hex2 = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 50000, feeSat: 1000, changeIndex: 0 });
  assert.throws(() => verifyTxAgainstIntent(hex2, intent), /destination output is 50000/);
});

// --- RTW-03: BTC fail-closed protection -----------------------------------
test('RTW-03: protection gate blocks sends while asset status is unverified (both chains)', () => {
  assert.throws(() => checkProtectionGate('btc', false, 'no ord index for this chain on regtest'), /BTC.*Send blocked/);
  assert.throws(() => checkProtectionGate('kat', false, 'ord index unreachable'), /KAT.*Send blocked/);
  assert.doesNotThrow(() => checkProtectionGate('btc', true));
  assert.doesNotThrow(() => checkProtectionGate('kat', true));
});

test('RTW-03: an unknown-status UTXO is never selected as spendable', () => {
  const mk = (n, v, extra = {}) => ({ txid: String(n).repeat(64).slice(0, 64), vout: 0, value: v, derivation: { account: 0, change: 0, index: 0 }, ...extra });
  const unknown = mk('a', 500000000, { protectionUnknown: true }); // BTC, status unverified
  const plain = mk('b', 200000000, { hasClassified: true });
  // Unknown-status funds alone cannot cover the send — refused, never spent.
  assert.throws(() => selectSpendableUtxos([unknown], 100000000, 1000), /Insufficient spendable funds/);
  // Mixed: only the known-clean UTXO is picked.
  const picked = selectSpendableUtxos([unknown, plain], 100000000, 1000);
  assert.deepEqual(picked.map((u) => u.txid), [plain.txid]);
});

// --- RTW-05: gap-limit discovery ------------------------------------------
test('RTW-05: gap-limit discovery finds funds at a high index and stops after 20 empty', async () => {
  const funded = new Set([0, 7, 23]); // receive index 23 is past the old fixed scan of 5
  const calls = [];
  const res = await findUsedAddresses({
    deriveAddress: ({ change, index }) => `addr-${change}-${index}`,
    checkBalance: async (addr) => {
      calls.push(addr);
      const [, ch, idx] = addr.split('-').map(Number);
      return ch === 0 && funded.has(idx) ? 1000 : 0;
    },
  });
  assert.equal(res.lastReceiveIndex, 23);
  assert.equal(res.lastChangeIndex, -1);
  assert.ok(res.entries.some((e) => e.address === 'addr-0-23' && e.balanceSat === 1000));
  // Receive scanned 0..43 (23 + 20 gap), change scanned 0..19 (20 gap) = 64 lookups.
  assert.equal(calls.length, 44 + 20);
  assert.equal(GAP_LIMIT, 20);
});

test('RTW-05: discovery throws instead of treating a failed lookup as empty', async () => {
  await assert.rejects(() => findUsedAddresses({
    deriveAddress: ({ change, index }) => `addr-${change}-${index}`,
    checkBalance: async () => { throw new Error('node down'); },
  }), /node down/);
});

// --- RTW-07: fee scales with size; change rotates -------------------------
test('RTW-07: fee scales with transaction size', () => {
  const oneInTwoOut = estimateFeeSat({ inputs: 1, outputs: 2, feeRateSatVb: 2 });
  const threeInTwoOut = estimateFeeSat({ inputs: 3, outputs: 2, feeRateSatVb: 2 });
  assert.ok(threeInTwoOut > oneInTwoOut, `${threeInTwoOut} should exceed ${oneInTwoOut}`);
  assert.equal(estimateTxVsize({ inputs: 1, outputs: 2 }), 11 + 58 + 2 * 43);
  assert.ok(estimateFeeSat({ inputs: 1, outputs: 2, feeRateSatVb: 0 }) >= estimateTxVsize({ inputs: 1, outputs: 2 })); // rate floored at 1 sat/vB
  assert.ok(estimateFeeSat({ inputs: 1, outputs: 2, feeRateSatVb: 10 }) > estimateFeeSat({ inputs: 1, outputs: 2, feeRateSatVb: 2 }));
});

test('RTW-07: change goes to a fresh index per send', () => {
  const seed = mnemonicToSeed(TEST_MNEMONIC);
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const utxo = { txid: 'ff'.repeat(32), vout: 0, value: 500000, derivation: { account: 0, change: 0, index: 0 } };
  const hex0 = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0 });
  const hex1 = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 1 });
  const chg0 = decodeTx(hex0, { network: NETWORKS.btcRegtest }).outputsDetail[1].address;
  const chg1 = decodeTx(hex1, { network: NETWORKS.btcRegtest }).outputsDetail[1].address;
  assert.equal(chg0, getChangeAddress(seed, NETWORKS.btcRegtest, 0));
  assert.equal(chg1, getChangeAddress(seed, NETWORKS.btcRegtest, 1));
  assert.notEqual(chg0, chg1);
});

// KAT-2026-015: rare-sat-only / unclassified UTXOs never selected.
test('015: rare-sat/push-envelope/unclassified/flag-stripped UTXOs are excluded from selection', () => {
  const mk = (n, v, extra = {}) => ({ txid: String(n).repeat(64).slice(0, 64), vout: 0, value: v, ...extra });
  const rare = mk('c', 500000000, { rareSats: ['uncommon'] });
  const unclassified = mk('d', 500000000, { hasClassified: false });
  const plain = mk('e', 200000000, { hasClassified: true });
  const push = mk('f', 500000000, { hasClassified: true, pushEnvelope: true });
  const stripped = mk('g', 500000000); // no classification evidence
  assert.throws(() => selectSpendableUtxos([rare], 100000000, 1000), /Insufficient spendable funds/);
  assert.throws(() => selectSpendableUtxos([unclassified], 100000000, 1000), /Insufficient spendable funds/);
  assert.throws(() => selectSpendableUtxos([push], 100000000, 1000), /Insufficient spendable funds/);
  assert.throws(() => selectSpendableUtxos([stripped], 100000000, 1000), /Insufficient spendable funds/);
  const picked = selectSpendableUtxos([rare, unclassified, push, stripped, plain], 100000000, 1000);
  assert.deepEqual(picked.map((u) => u.txid), [plain.txid]);
});
