// KAT Wallet core — shared by the browser app (bundled) and the Node test harness.
// Non-custodial: every function here runs on the user's device. Nothing in this
// file ever sends a key, a seed, or a mnemonic anywhere. Network calls live in
// the bridge (dev) / Neutrino client (production), never here.
import * as bip39 from 'bip39';
import { BIP32Factory } from 'bip32';
import * as ecc from 'tiny-secp256k1';
import * as bitcoin from 'bitcoinjs-lib';

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);

// ---------------------------------------------------------------- networks
// HRPs verified against ~/workspace/rtbnxh-chain/build/core/src/kernel/chainparams.cpp
// (2026-11-30). KAT regtest is 'bcrt' in the CURRENT binaries (Step 3 rebuilt
// the fork 2026-11-30 ~18:32 UTC with the bcrt regtest change — rust-bitcoin
// cannot represent custom HRPs, so regtest uses Bitcoin's regtest format, like
// Fractal). Mainnet keeps 'kat'. If mainnet ever needs a custom HRP in ord,
// that is a later step.
export const NETWORKS = {
  katMain: {
    label: 'KAT', chain: 'kat', net: 'main',
    messagePrefix: '\x18Killah Audio Tools Signed Message:\n',
    bech32: 'kat', bip32: { public: 0x0a4b4154, private: 0x0a4b4155 },
    pubKeyHash: 75, scriptHash: 63, wif: 203, coinType: 314, slip44Note: 'PLACEHOLDER — see WALLET-PLAN.md §6 Q1',
  },
  katTest: {
    label: 'KAT', chain: 'kat', net: 'test',
    messagePrefix: '\x18Killah Audio Tools Signed Message:\n',
    bech32: 'tkat', bip32: { public: 0x0a4b4156, private: 0x0a4b4157 },
    pubKeyHash: 109, scriptHash: 198, wif: 241, coinType: 314, slip44Note: 'PLACEHOLDER — see WALLET-PLAN.md §6 Q1',
  },
  katRegtest: {
    label: 'KAT', chain: 'kat', net: 'regtest',
    messagePrefix: '\x18Killah Audio Tools Signed Message:\n',
    bech32: 'bcrt', bip32: { public: 0x043587cf, private: 0x04358394 },
    pubKeyHash: 111, scriptHash: 196, wif: 239, coinType: 314, slip44Note: 'PLACEHOLDER — see WALLET-PLAN.md §6 Q1',
  },
  btcMain: {
    label: 'BTC', chain: 'btc', net: 'main',
    ...bitcoin.networks.bitcoin, coinType: 0,
  },
  btcRegtest: {
    label: 'BTC', chain: 'btc', net: 'regtest',
    ...bitcoin.networks.regtest, coinType: 0,
  },
};

// ------------------------------------------------------------ mnemonic/seed
export function generateMnemonic(strength = 128) {
  return bip39.generateMnemonic(strength); // crypto.getRandomValues in browser
}

export function validateMnemonic(mnemonic) {
  return bip39.validateMnemonic(mnemonic.trim().toLowerCase().replace(/\s+/g, ' '));
}

export function mnemonicToSeed(mnemonic) {
  return bip39.mnemonicToSeedSync(mnemonic.trim().toLowerCase().replace(/\s+/g, ' '));
}

// ------------------------------------------------------- BIP86 Taproot keys
// Path: m/86'/coinType'/account'/change/index (BIP86). Taproot only.
export function deriveTaproot(seed, network, { account = 0, change = 0, index = 0 } = {}) {
  const root = bip32.fromSeed(Buffer.from(seed), network);
  const path = `m/86'/${network.coinType}'/${account}'/${change}/${index}`;
  const child = root.derivePath(path);
  if (!child.privateKey) throw new Error('No private key at ' + path);
  const internalPubkey = bitcoin.toXOnly(child.publicKey); // 32-byte x-only
  const { address, output } = bitcoin.payments.p2tr({ internalPubkey, network });
  return {
    path,
    // 33-byte compressed key — its first byte (0x02/0x03) carries the Y
    // parity BIP341 needs: lift_x uses the EVEN-Y point, so a key with odd
    // Y must have its private key negated before the TapTweak is applied.
    publicKey: Buffer.from(child.publicKey),
    privateKey: Buffer.from(child.privateKey), // internal key (untweaked)
    internalPubkey: Buffer.from(internalPubkey),
    address,
    output: Buffer.from(output), // scriptPubKey
  };
}

export function getReceiveAddress(seed, network, index = 0, account = 0) {
  return deriveTaproot(seed, network, { account, change: 0, index }).address;
}

export function getChangeAddress(seed, network, index = 0, account = 0) {
  return deriveTaproot(seed, network, { account, change: 1, index }).address;
}

export function isValidAddress(address, network) {
  try {
    const decoded = bitcoin.address.fromBech32(address);
    return decoded.prefix === network.bech32 && decoded.version === 1;
  } catch {
    return false;
  }
}

// ------------------------------------------------------- encrypted storage
// AES-256-GCM, key from password via PBKDF2-HMAC-SHA256 (600k rounds).
// Uses globalThis.crypto.subtle — works in browsers AND Node 18+.
// The returned blob holds ONLY salt/iv/ciphertext. No password is ever stored.
const PBKDF2_ROUNDS = 600_000;

async function deriveAesKey(password, salt) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ROUNDS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

export async function encryptSeed(seed, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, Buffer.from(seed));
  return JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', rounds: PBKDF2_ROUNDS, salt: b64(salt), iv: b64(iv), data: b64(ct) });
}

export async function decryptSeed(blobJson, password) {
  const blob = JSON.parse(blobJson);
  if (blob.v !== 1) throw new Error('Unsupported vault version');
  const key = await deriveAesKey(password, unb64(blob.salt));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.data));
  return Buffer.from(pt); // throws (OperationError) on wrong password — by design
}

// ------------------------------------------------------------- Taproot send
// Builds + signs a key-path Taproot spend MANUALLY (no PSBT): the tx is
// constructed with bitcoinjs-lib's Transaction class, the BIP341 sighash comes
// from hashForWitnessV1, and each input is signed with the TapTweaked private
// key via Schnorr (tiny-secp256k1). Manual signing is deliberate: PSBT's
// signInput taproot key-path handling differs across library versions, and
// the node itself is the final verifier of the signature. `utxos` come from
// the bridge (scantxoutset): [{ txid, vout, value (satoshis), derivation }]
// `derivation` is { account, change, index } for the input key. Returns the
// signed raw transaction hex — the ONLY thing ever sent to the bridge.
export function buildSignedTx({ network, seed, utxos, toAddress, amountSat, feeSat }) {
  if (!isValidAddress(toAddress, network)) throw new Error('Invalid destination address for ' + network.bech32);
  const total = utxos.reduce((s, u) => s + u.value, 0);
  const changeSat = total - amountSat - feeSat;
  if (changeSat < 0) throw new Error(`Insufficient funds: have ${total}, need ${amountSat + feeSat}`);
  if (changeSat > 0 && changeSat < 546) throw new Error('Change would be dust — raise the amount or fee');

  const keys = utxos.map((u) => deriveTaproot(seed, network, u.derivation));
  const tx = new bitcoin.Transaction();
  tx.version = 2;
  for (const u of utxos) tx.addInput(Buffer.from(u.txid, 'hex').reverse(), u.vout, 0xffffffff);
  tx.addOutput(bitcoin.address.toOutputScript(toAddress, network), BigInt(amountSat));
  if (changeSat > 0) {
    const changeKey = deriveTaproot(seed, network, { account: 0, change: 1, index: 0 });
    tx.addOutput(changeKey.output, BigInt(changeSat));
  }

  const prevOutScripts = keys.map((k) => k.output);
  const values = utxos.map((u) => BigInt(u.value));
  utxos.forEach((u, i) => {
    const key = keys[i];
    // BIP341 key-path sighash (SIGHASH_DEFAULT = 0x00).
    const sighash = tx.hashForWitnessV1(i, prevOutScripts, values, 0x00);
    // Tweak the internal key: tweakedPriv = internalPriv + TapTweak(internalPub).
    // Parity first: lift_x uses the EVEN-Y point, so when the BIP32 public
    // key has odd Y (0x03 prefix) the private key is negated before tweaking
    // — otherwise the signature is made by the wrong key and the node rejects
    // it with "Invalid Schnorr signature".
    let priv = key.privateKey;
    if (key.publicKey[0] === 0x03) priv = ecc.privateNegate(priv);
    const tweak = bitcoin.crypto.taggedHash('TapTweak', key.internalPubkey);
    const tweakedPriv = ecc.privateAdd(priv, tweak);
    if (!tweakedPriv) throw new Error('Tweak produced an invalid private key');
    const auxRand = crypto.getRandomValues(new Uint8Array(32));
    const sig = ecc.signSchnorr(sighash, Buffer.from(tweakedPriv), auxRand);
    tx.setWitness(i, [Buffer.from(sig)]); // 64 bytes, no sighash byte for DEFAULT
  });
  return tx.toHex();
}

export function decodeTx(hex) {
  const tx = bitcoin.Transaction.fromHex(hex);
  return { txid: tx.getId(), hex, inputs: tx.ins.length, outputs: tx.outs.length };
}
