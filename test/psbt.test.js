// KAT Wallet PSBT tests — build / sign (Taproot key-path) / validate /
// finalize, plus backup-verification helpers. No node needed for the
// core round-trip: the signatures are real Schnorr signatures over the
// real BIP341 sighash, verified locally; the regtest node is the final
// verifier in test/integration.mjs. Run: npm test (node --test)
import test from 'node:test';
import assert from 'node:assert/strict';
import * as ecc from 'tiny-secp256k1';
import * as bitcoin from 'bitcoinjs-lib';
bitcoin.initEccLib(ecc);
import {
  NETWORKS, mnemonicToSeed, getReceiveAddress, getChangeAddress,
  deriveTaproot, buildSignedTx, decodeTx, verifyTxAgainstIntent,
  tweakedKeypair, buildPsbt, signPsbt, validatePsbt, finalizePsbt,
  coercePsbt, outpointKey, encipherRunestoneTransfer,
  pickBackupCheckPositions, checkBackupAnswers, shuffledCopy,
} from '../src/core.js';

const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about';
const seed = mnemonicToSeed(TEST_MNEMONIC);

function fakeUtxo(txidChar, vout, value, derivation) {
  return { txid: txidChar.repeat(64).slice(0, 64), vout, value, derivation };
}

test('PSBT: tweaked keypair matches the P2TR output key (the Bug 2 fix)', () => {
  // The v1 failure: signInput was given the INTERNAL keypair, whose x-only
  // key never equals the tweaked output key, so no hash was produced and
  // signing threw "Can not sign for input". The tweaked keypair's x-only
  // key MUST equal the output key for indices 0..4 on both chains.
  for (const net of [NETWORKS.katRegtest, NETWORKS.btcRegtest]) {
    for (let i = 0; i < 5; i++) {
      const key = deriveTaproot(seed, net, { account: 0, change: 0, index: i });
      const signer = tweakedKeypair(key);
      assert.equal(Buffer.from(signer.publicKey).subarray(1).toString('hex'), Buffer.from(key.output).subarray(2).toString('hex'));
      assert.equal(signer.publicKey.length, 33);
    }
  }
});

test('PSBT: build -> sign -> validate -> finalize round-trip (BTC regtest)', () => {
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const changeAddr = getChangeAddress(seed, NETWORKS.btcRegtest, 0);
  const utxo = fakeUtxo('ee', 0, 500000, { account: 0, change: 0, index: 0 });
  const { psbt, base64, feeSat, inputTotalSat, outputTotalSat, changeAddress } = buildPsbt({
    network: NETWORKS.btcRegtest, seed, utxos: [utxo],
    toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0,
  });
  assert.equal(feeSat, 1000);
  assert.equal(inputTotalSat, 500000);
  assert.equal(outputTotalSat, 499000);
  assert.equal(changeAddress, changeAddr);
  assert.ok(base64.length > 100);
  // Unsigned: validate reports it as unsigned, finalize refuses.
  const unsignedReport = validatePsbt(psbt, { network: NETWORKS.btcRegtest });
  assert.deepEqual(unsignedReport.unsignedInputs, [0]);
  assert.equal(unsignedReport.fullySigned, false);
  assert.equal(unsignedReport.feeSat, 1000);
  assert.throws(() => finalizePsbt(psbt, { network: NETWORKS.btcRegtest }), /still unsigned: 0/);
  // Sign: the tweaked keypair signs the key-path input.
  const signed = signPsbt({ psbt, network: NETWORKS.btcRegtest, seed, utxos: [utxo] });
  assert.deepEqual(signed.signed, [0]);
  assert.deepEqual(signed.unsigned, []);
  const report = validatePsbt(signed.psbt, { network: NETWORKS.btcRegtest });
  assert.equal(report.fullySigned, true);
  assert.deepEqual(report.signedInputs, [0]);
  assert.equal(report.feeSat, 1000);
  assert.ok(report.feeRateSatVb > 0);
  // Finalize: the extracted transaction is byte-identical in intent to
  // the manual-sign path (same inputs/outputs/fee) and verifies.
  const { hex, txid } = finalizePsbt(signed.psbt, { network: NETWORKS.btcRegtest });
  const decoded = decodeTx(hex, { network: NETWORKS.btcRegtest, inputValues: [utxo.value], changeAddress });
  assert.equal(decoded.txid, txid);
  assert.equal(decoded.inputs, 1);
  assert.equal(decoded.outputs, 2);
  assert.equal(decoded.outputsDetail[0].address, dest);
  assert.equal(decoded.outputsDetail[0].valueSat, 100000);
  assert.equal(decoded.outputsDetail[1].address, changeAddr);
  assert.equal(decoded.feeSat, 1000);
  assert.equal(verifyTxAgainstIntent(hex, {
    network: NETWORKS.btcRegtest, toAddress: dest, amountSat: 100000, feeSat: 1000,
    changeAddress, inputValues: [utxo.value],
  }).txid, txid);
  // The manual-sign path builds the same transaction shape (same txid
  // only if the Schnorr aux-rand matched — it won't, so compare shape).
  const manualHex = buildSignedTx({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0 });
  const manual = decodeTx(manualHex, { network: NETWORKS.btcRegtest, inputValues: [utxo.value] });
  assert.equal(manual.outputsDetail[0].address, dest);
  assert.equal(manual.outputsDetail[1].address, changeAddr);
  assert.equal(manual.feeSat, 1000);
});

test('PSBT: base64 round-trip preserves the transaction (KAT regtest)', () => {
  const dest = getReceiveAddress(seed, NETWORKS.katRegtest, 3);
  const utxo = fakeUtxo('aa', 2, 1000000, { account: 0, change: 0, index: 0 });
  const { base64 } = buildPsbt({
    network: NETWORKS.katRegtest, seed, utxos: [utxo],
    toAddress: dest, amountSat: 250000, feeSat: 2000, changeIndex: 0,
  });
  const restored = coercePsbt(base64, NETWORKS.katRegtest);
  assert.equal(restored.txInputs.length, 1);
  assert.equal(restored.txOutputs.length, 2);
  assert.equal(restored.toBase64(), base64); // stable serialization
  const signed = signPsbt({ psbt: base64, network: NETWORKS.katRegtest, seed, utxos: [utxo] });
  assert.deepEqual(signed.signed, [0]);
  const { hex, txid } = finalizePsbt(signed.base64, { network: NETWORKS.katRegtest });
  const decoded = decodeTx(hex, { network: NETWORKS.katRegtest, inputValues: [utxo.value] });
  assert.equal(decoded.txid, txid);
  assert.equal(decoded.outputsDetail[0].address, dest);
  assert.equal(decoded.outputsDetail[0].valueSat, 250000);
});

test('PSBT: multi-input sign + exact-change (no change output)', () => {
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 7);
  const u1 = fakeUtxo('11', 0, 60000, { account: 0, change: 0, index: 0 });
  const u2 = fakeUtxo('22', 1, 41000, { account: 0, change: 0, index: 1 });
  // 60000 + 41000 = 101000 in; 100000 out + 1000 fee = exact, no change.
  const { psbt } = buildPsbt({
    network: NETWORKS.btcRegtest, seed, utxos: [u1, u2],
    toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0,
  });
  assert.equal(psbt.txOutputs.length, 1);
  const signed = signPsbt({ psbt, network: NETWORKS.btcRegtest, seed, utxos: [u1, u2] });
  assert.deepEqual(signed.signed, [0, 1]);
  const { hex } = finalizePsbt(signed.psbt, { network: NETWORKS.btcRegtest });
  assert.equal(decodeTx(hex).outputs, 1);
});

test('PSBT: foreign input is left unsigned and reported (marketplace shape)', () => {
  // A PSBT from a counterparty: input 0 is theirs (already signed by
  // them — simulated here with our own signature on a different input),
  // input 1 is ours. signPsbt must sign only ours and report the rest.
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const mine = fakeUtxo('33', 0, 300000, { account: 0, change: 0, index: 0 });
  const theirs = fakeUtxo('44', 0, 300000, { account: 0, change: 0, index: 2 });
  const { psbt } = buildPsbt({
    network: NETWORKS.btcRegtest, seed, utxos: [theirs, mine],
    toAddress: dest, amountSat: 100000, feeSat: 1000, changeIndex: 0,
  });
  // Sign ONLY the second input (ours) — as if the first were the seller's.
  const key2 = deriveTaproot(seed, NETWORKS.btcRegtest, mine.derivation);
  psbt.signInput(1, tweakedKeypair(key2));
  const res = signPsbt({ psbt, network: NETWORKS.btcRegtest, seed, utxos: [mine] });
  assert.deepEqual(res.signed, [1]); // input 1 was already signed; signPsbt leaves it alone
  assert.deepEqual(res.unsigned, [0]); // the foreign input stays unsigned and is REPORTED, not silently skipped
});

test('PSBT: signPsbt throws when no input belongs to this wallet', () => {
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const utxo = fakeUtxo('55', 0, 300000, { account: 0, change: 0, index: 0 });
  const { psbt } = buildPsbt({
    network: NETWORKS.btcRegtest, seed, utxos: [utxo],
    toAddress: dest, amountSat: 100000, feeSat: 1000,
  });
  assert.throws(
    () => signPsbt({ psbt, network: NETWORKS.btcRegtest, seed, utxos: [] }),
    /no input could be signed/,
  );
});

test('PSBT: tampered signature is rejected by validation', () => {
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const utxo = fakeUtxo('66', 0, 500000, { account: 0, change: 0, index: 0 });
  const { psbt } = buildPsbt({
    network: NETWORKS.btcRegtest, seed, utxos: [utxo],
    toAddress: dest, amountSat: 100000, feeSat: 1000,
  });
  const signed = signPsbt({ psbt, network: NETWORKS.btcRegtest, seed, utxos: [utxo] });
  // Flip one byte of the stored taproot key-path signature.
  const sig = Buffer.from(signed.psbt.data.inputs[0].tapKeySig);
  sig[0] ^= 0x01;
  signed.psbt.data.inputs[0].tapKeySig = sig;
  assert.throws(
    () => validatePsbt(signed.psbt, { network: NETWORKS.btcRegtest }),
    /INVALID signature/,
  );
  assert.throws(
    () => finalizePsbt(signed.psbt, { network: NETWORKS.btcRegtest }),
    /INVALID signature/,
  );
});

test('PSBT: build refuses protected inputs; validate refuses a built one', () => {
  const dest = getReceiveAddress(seed, NETWORKS.katRegtest, 1);
  const runeUtxo = fakeUtxo('ab', 0, 10000, { account: 0, change: 0, index: 0 });
  const plain = fakeUtxo('cd', 1, 500000, { account: 0, change: 0, index: 0 });
  const locked = new Set([outpointKey(runeUtxo.txid, 0)]);
  assert.throws(
    () => buildPsbt({ network: NETWORKS.katRegtest, seed, utxos: [runeUtxo, plain], toAddress: dest, amountSat: 100000, feeSat: 1000, protectedOutpoints: locked }),
    /Refusing to spend protected UTXO/,
  );
  // A PSBT built elsewhere (no guard at build) is still caught by validate.
  const { psbt } = buildPsbt({ network: NETWORKS.katRegtest, seed, utxos: [runeUtxo, plain], toAddress: dest, amountSat: 100000, feeSat: 1000 });
  assert.throws(
    () => validatePsbt(psbt, { network: NETWORKS.katRegtest, protectedOutpoints: locked }),
    /spends protected UTXO/,
  );
});

test('PSBT: build guards — insufficient funds, dust change, bad address', () => {
  const dest = getReceiveAddress(seed, NETWORKS.btcRegtest, 5);
  const utxo = fakeUtxo('77', 0, 1000, { account: 0, change: 0, index: 0 });
  assert.throws(() => buildPsbt({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 900, feeSat: 200 }), /Insufficient funds/);
  assert.throws(() => buildPsbt({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: dest, amountSat: 500, feeSat: 100 }), /dust/);
  assert.throws(() => buildPsbt({ network: NETWORKS.btcRegtest, seed, utxos: [utxo], toAddress: 'bc1qinvalid', amountSat: 100, feeSat: 100 }), /Invalid destination/);
});

test('PSBT: runestone output survives build/sign/finalize (split shape)', () => {
  // The Rune-split shape as a PSBT: destination gets the rune postage,
  // output 1 is the OP_RETURN runestone, change is the fee UTXO's rest.
  const dest = getReceiveAddress(seed, NETWORKS.katRegtest, 1);
  const runeUtxo = fakeUtxo('cc', 1, 10000, { account: 0, change: 0, index: 0 });
  const feeUtxo = fakeUtxo('dd', 0, 50000, { account: 0, change: 1, index: 0 });
  const locked = new Set([outpointKey(runeUtxo.txid, 1)]);
  const runestone = encipherRunestoneTransfer({ runeId: '118:1', amount: '1000', output: 0 });
  const { psbt } = buildPsbt({
    network: NETWORKS.katRegtest, seed, utxos: [runeUtxo, feeUtxo],
    toAddress: dest, amountSat: 10000, feeSat: 1000, runestone,
    protectedOutpoints: locked, allowProtectedOutpoints: [outpointKey(runeUtxo.txid, 1)],
  });
  assert.equal(psbt.txOutputs.length, 3);
  const signed = signPsbt({ psbt, network: NETWORKS.katRegtest, seed, utxos: [runeUtxo, feeUtxo] });
  assert.deepEqual(signed.signed, [0, 1]);
  const { hex } = finalizePsbt(signed.psbt, {
    network: NETWORKS.katRegtest,
    protectedOutpoints: locked, allowProtectedOutpoints: [outpointKey(runeUtxo.txid, 1)],
  });
  const tx = bitcoin.Transaction.fromHex(hex);
  assert.equal(tx.outs.length, 3);
  assert.equal(tx.outs[0].value, 10000n);
  assert.equal(Buffer.from(tx.outs[1].script).toString('hex'), '6a5d06007601e80700');
  assert.equal(tx.outs[1].value, 0n);
  assert.equal(tx.outs[2].value, 49000n);
});

test('PSBT: garbage input is rejected, not parsed', () => {
  assert.throws(() => coercePsbt('not a psbt at all!!!', NETWORKS.btcRegtest));
  assert.throws(() => validatePsbt('zzzz', { network: NETWORKS.btcRegtest }));
});

// --- backup verification -----------------------------------------------
test('backup check: positions are 3 distinct indices 0..11', () => {
  for (let i = 0; i < 20; i++) {
    const pos = pickBackupCheckPositions();
    assert.equal(pos.length, 3);
    assert.equal(new Set(pos).size, 3);
    for (const p of pos) assert.ok(Number.isInteger(p) && p >= 0 && p < 12, String(p));
  }
  assert.throws(() => pickBackupCheckPositions(13), /1\.\.wordCount/);
});

test('backup check: correct words in order pass; wrong order/word fail', () => {
  const positions = [2, 8, 0];
  assert.equal(checkBackupAnswers(TEST_MNEMONIC, positions, ['abandon', 'abandon', 'abandon']), true);
  assert.equal(checkBackupAnswers(TEST_MNEMONIC, positions, ['about', 'abandon', 'abandon']), false); // word #2 is abandon, not about
  assert.equal(checkBackupAnswers(TEST_MNEMONIC, [11, 0, 1], ['about', 'abandon', 'abandon']), true);
  assert.equal(checkBackupAnswers(TEST_MNEMONIC, positions, ['abandon', 'abandon']), false); // too few answers
  assert.equal(checkBackupAnswers(TEST_MNEMONIC, positions, ['ABANDON', 'Abandon', 'abandon']), true); // case-insensitive
  assert.equal(checkBackupAnswers('abandon abandon', positions, ['abandon', 'abandon', 'abandon']), false); // not 12 words
});

test('backup check: shuffledCopy keeps every word exactly once', () => {
  const words = TEST_MNEMONIC.split(' ');
  const shuffled = shuffledCopy(words);
  assert.equal(shuffled.length, 12);
  assert.deepEqual([...shuffled].sort(), [...words].sort());
});
