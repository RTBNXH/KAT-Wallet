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
    pubKeyHash: 75, scriptHash: 63, wif: 203, coinType: 3001, slip44Note: 'SLIP-0044 3001, settled 2026-12-01 — verified free in the registry that day',
  },
  katTest: {
    label: 'KAT', chain: 'kat', net: 'test',
    messagePrefix: '\x18Killah Audio Tools Signed Message:\n',
    bech32: 'tkat', bip32: { public: 0x0a4b4156, private: 0x0a4b4157 },
    pubKeyHash: 109, scriptHash: 198, wif: 241, coinType: 3001, slip44Note: 'SLIP-0044 3001, settled 2026-12-01 — verified free in the registry that day',
  },
  katRegtest: {
    label: 'KAT', chain: 'kat', net: 'regtest',
    messagePrefix: '\x18Killah Audio Tools Signed Message:\n',
    bech32: 'bcrt', bip32: { public: 0x043587cf, private: 0x04358394 },
    pubKeyHash: 111, scriptHash: 196, wif: 239, coinType: 3001, slip44Note: 'SLIP-0044 3001, settled 2026-12-01 — verified free in the registry that day',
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

export function normalizeMnemonic(mnemonic) {
  return String(mnemonic || '').trim().toLowerCase().replace(/\s+/g, ' ');
}

export function validateMnemonic(mnemonic) {
  return bip39.validateMnemonic(normalizeMnemonic(mnemonic));
}

// Import accepts exactly 12 or 24 words (the two sizes this wallet's
// setup offers). bip39 itself also validates 15/18/21-word phrases;
// those are refused at import so the UI never promises a size it does
// not present. Returns the word count when valid, else 0.
export function validImportWordCount(mnemonic) {
  const words = normalizeMnemonic(mnemonic).split(' ').filter(Boolean);
  if (words.length !== 12 && words.length !== 24) return 0;
  return bip39.validateMnemonic(words.join(' ')) ? words.length : 0;
}

// Optional BIP39 passphrase (the "25th word"): a different passphrase
// derives a completely different seed/accounts from the same phrase.
// Empty string = no passphrase, byte-identical to the legacy behaviour.
export function mnemonicToSeed(mnemonic, bip39Passphrase = '') {
  return bip39.mnemonicToSeedSync(normalizeMnemonic(mnemonic), bip39Passphrase || '');
}

export function derivationPath(account = 0, change = 0, index = 0) {
  return `m/86'/3001'/${account}'/${change}/${index}`;
}

// Password strength for the setup meter. Score 0..4 — length first
// (the vault is PBKDF2-600k, so length is what an offline guesser
// pays for), then character-class variety. Never logs the password.
export function passwordStrength(password) {
  const p = String(password || '');
  if (!p) return { score: 0, label: 'Enter a password' };
  let score = 0;
  if (p.length >= 8) score++;
  if (p.length >= 12) score++;
  if (p.length >= 16) score++;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(p)).length;
  if (classes >= 3 && p.length >= 10) score++;
  score = Math.min(4, score);
  return { score, label: ['Too weak', 'Weak', 'Fair', 'Strong', 'Very strong'][score] };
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

// Address-only previews for setup / account discovery. Deliberately
// strips private keys: a preview object can be rendered, compared, or
// (in tests) printed without carrying spendable material.
export function previewAccounts(seed, network, { startAccount = 0, count = 3, index = 0 } = {}) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const account = startAccount + i;
    const k = deriveTaproot(seed, network, { account, change: 0, index });
    out.push({ account, label: `Account ${account + 1}`, path: k.path, address: k.address, balance: 'UNKNOWN' });
  }
  return out;
}

// Live Taproot previews of one account across the three KAT networks.
// Native SegWit / Nested SegWit / Legacy are NOT derived here — KAT is
// Taproot-only in this wallet, and those rows are reported unavailable
// rather than faked with a Bitcoin-format address.
export function previewKatAddressTypes(seed, account = 0, index = 0) {
  return [
    { type: 'Taproot', network: 'KAT mainnet', hrp: 'kat', available: true, address: deriveTaproot(seed, NETWORKS.katMain, { account, change: 0, index }).address },
    { type: 'Taproot', network: 'KAT testnet', hrp: 'tkat', available: true, address: deriveTaproot(seed, NETWORKS.katTest, { account, change: 0, index }).address },
    { type: 'Taproot', network: 'KAT regtest', hrp: 'bcrt', available: true, address: deriveTaproot(seed, NETWORKS.katRegtest, { account, change: 0, index }).address },
    { type: 'Native SegWit', network: 'KAT', hrp: null, available: false, address: null, reason: 'Unavailable — KAT wallets here are Taproot (BIP86) only; no Native SegWit address is derived.' },
    { type: 'Nested SegWit', network: 'KAT', hrp: null, available: false, address: null, reason: 'Unavailable — KAT wallets here are Taproot (BIP86) only; no Nested SegWit address is derived.' },
    { type: 'Legacy', network: 'KAT', hrp: null, available: false, address: null, reason: 'Unavailable — KAT wallets here are Taproot (BIP86) only; no Legacy address is derived.' },
  ];
}

export function truncateAddress(address, head = 10, tail = 8) {
  const a = String(address || '');
  return a.length <= head + tail + 1 ? a : `${a.slice(0, head)}…${a.slice(-tail)}`;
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

// Vault payload (the PLAINTEXT inside the AES-GCM envelope above).
// Legacy vaults encrypt the raw mnemonic string. New vaults encrypt a
// JSON object so the optional BIP39 passphrase, chosen account, and
// network travel inside the same encrypted blob — never in plaintext
// storage, never logged. parseVaultPlaintext accepts BOTH, so every
// existing user's vault keeps unlocking exactly as before; a legacy
// vault simply has no passphrase and defaults to Account 1 / regtest.
export const VAULT_KIND = 'kat-wallet-vault';

export function serializeVault({ mnemonic, bip39Passphrase = '', account = 0, network = 'katRegtest' }) {
  return JSON.stringify({
    kind: VAULT_KIND, version: 2,
    mnemonic: normalizeMnemonic(mnemonic),
    bip39Passphrase: bip39Passphrase || '',
    account: Number.isInteger(account) && account >= 0 ? account : 0,
    network: ['katMain', 'katTest', 'katRegtest'].includes(network) ? network : 'katRegtest',
  });
}

export function parseVaultPlaintext(text) {
  const raw = String(text || '');
  if (raw.trimStart().startsWith('{')) {
    let obj = null;
    try { obj = JSON.parse(raw); } catch { obj = null; }
    if (obj && obj.kind === VAULT_KIND) {
      if (obj.version !== 2) throw new Error('Unsupported vault payload version');
      return {
        mnemonic: normalizeMnemonic(obj.mnemonic),
        bip39Passphrase: typeof obj.bip39Passphrase === 'string' ? obj.bip39Passphrase : '',
        account: Number.isInteger(obj.account) && obj.account >= 0 ? obj.account : 0,
        network: ['katMain', 'katTest', 'katRegtest'].includes(obj.network) ? obj.network : 'katRegtest',
        legacy: false,
      };
    }
    // A "{" plaintext that is not our JSON is not a legacy mnemonic
    // either — fail closed instead of guessing.
    throw new Error('Vault contents are not recognised.');
  }
  return { mnemonic: normalizeMnemonic(raw), bip39Passphrase: '', account: 0, network: 'katRegtest', legacy: true };
}

export async function encryptVault(vault, password) {
  const plain = new TextEncoder().encode(serializeVault(vault));
  try { return await encryptSeed(plain, password); }
  finally { try { plain.fill(0); } catch { /* already dropped */ } }
}

export async function decryptVault(blobJson, password) {
  const pt = await decryptSeed(blobJson, password); // throws on wrong password
  try {
    const vault = parseVaultPlaintext(new TextDecoder().decode(pt));
    if (!validateMnemonic(vault.mnemonic)) throw new Error('Vault contents are not a valid phrase.');
    return vault;
  } finally { try { pt.fill(0); } catch { /* already dropped */ } }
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
export function buildSignedTx({ network, seed, utxos, toAddress, amountSat, feeSat, protectedOutpoints = [], allowProtectedOutpoints = [], runestone = null, changeIndex = 0, account = 0 }) {
  if (!isValidAddress(toAddress, network)) throw new Error('Invalid destination address for ' + network.bech32);
  // L-10: reject a dust destination up front — the node would refuse it at
  // broadcast, so fail early with a clear error instead of late with a node
  // error. Same 546-sat dust floor as validatePsbt / the change check.
  if (amountSat < 546) throw new Error(`Destination amount ${amountSat} sats is dust (< 546 sats) — raise the amount`);
  const total = utxos.reduce((s, u) => s + u.value, 0);
  const changeSat = total - amountSat - feeSat;
  if (changeSat < 0) throw new Error(`Insufficient funds: have ${total}, need ${amountSat + feeSat}`);
  if (changeSat > 0 && changeSat < 546) throw new Error('Change would be dust — raise the amount or fee');
  // Coin control (deterministic): never spend a protected UTXO as an ordinary
  // input — it holds an inscription or a Rune and spending it that way burns
  // it. Only buildRuneSplitTx may name one, via allowProtectedOutpoints.
  // M-2: protection comes from TWO independent sources — the caller-passed
  // list AND the `protected === true` flag on the UTXO object itself
  // (stamped by the bridge from the ord index). Either one locks the
  // outpoint; a caller that forgets the list still cannot spend it.
  const locked = lockedOutpoints(utxos, protectedOutpoints);
  const allowed = new Set((allowProtectedOutpoints instanceof Set ? [...allowProtectedOutpoints] : allowProtectedOutpoints || []).map((k) => String(k)));
  for (const u of utxos) {
    const k = outpointKey(u.txid, u.vout);
    if (locked.has(k) && !allowed.has(k)) {
      throw new Error(`Refusing to spend protected UTXO ${k} (holds an inscription or Rune) — move it with buildRuneSplitTx, never as an ordinary input`);
    }
  }

  const keys = utxos.map((u) => deriveTaproot(seed, network, u.derivation));
  const tx = new bitcoin.Transaction();
  tx.version = 2;
  for (const u of utxos) tx.addInput(Buffer.from(u.txid, 'hex').reverse(), u.vout, 0xffffffff);
  tx.addOutput(bitcoin.address.toOutputScript(toAddress, network), BigInt(amountSat));
  if (runestone) tx.addOutput(runestone, 0n); // OP_RETURN runestone: output 1, value 0
  if (changeSat > 0) {
    // RTW-07: change rotates — the caller passes the next unused change
    // index (tracked + persisted by the app, RTW-05). Default 0 preserves
    // the old behaviour for callers that manage no state (tests, harness).
    const changeKey = deriveTaproot(seed, network, { account, change: 1, index: changeIndex });
    tx.addOutput(changeKey.output, BigInt(changeSat));
  }

  const prevOutScripts = keys.map((k) => k.output);
  const values = utxos.map((u) => BigInt(u.value));
  utxos.forEach((u, i) => {
    const key = keys[i];
    // BIP341 key-path sighash (SIGHASH_DEFAULT = 0x00).
    const sighash = tx.hashForWitnessV1(i, prevOutScripts, values, 0x00);
    // Sign with the parity-adjusted TWEAKED keypair (shared helper —
    // the same key the PSBT path signs with). See tweakedKeypair().
    const signer = tweakedKeypair(key);
    const sig = signer.signSchnorr(sighash);
    tx.setWitness(i, [Buffer.from(sig)]); // 64 bytes, no sighash byte for DEFAULT
  });
  return tx.toHex();
}

// RTW-02: decode the ACTUAL signed transaction — every output, with its
// address (null for OP_RETURN / unparsable scripts), value, and script.
// `opts.inputValues` (satoshis per input, in order — the caller knows them
// from the selected UTXOs; a raw hex alone cannot) lets the fee be computed
// as sum(inputs) − sum(outputs). `opts.network` enables address decoding;
// without it, addresses are null and scriptHex is the only identifier.
// `opts.changeAddress` (when the caller knows it) flags the change output.
export function decodeTx(hex, opts = {}) {
  const tx = bitcoin.Transaction.fromHex(hex);
  const network = opts.network || null;
  const outputs = tx.outs.map((o) => {
    let address = null;
    if (network) {
      try { address = bitcoin.address.fromOutputScript(o.script, network); } catch { address = null; }
    }
    return {
      address,
      valueSat: Number(o.value),
      scriptHex: Buffer.from(o.script).toString('hex'),
      isOpReturn: o.script.length > 0 && o.script[0] === 0x6a,
    };
  });
  const outputTotalSat = outputs.reduce((s, o) => s + o.valueSat, 0);
  let feeSat = null;
  if (Array.isArray(opts.inputValues) && opts.inputValues.length === tx.ins.length) {
    feeSat = opts.inputValues.reduce((s, v) => s + Number(v), 0) - outputTotalSat;
  }
  // Change output: the non-destination, non-OP_RETURN output. When the
  // caller supplies the expected change address, match on it exactly.
  let changeIndex = -1;
  if (opts.changeAddress) {
    changeIndex = outputs.findIndex((o) => o.address === opts.changeAddress);
  } else {
    const nonDest = outputs
      .map((o, i) => ({ o, i }))
      .filter(({ o }) => !o.isOpReturn && o.address !== opts.destinationAddress);
    if (nonDest.length === 1) changeIndex = nonDest[0].i;
  }
  return {
    txid: tx.getId(), hex, inputs: tx.ins.length, outputs: tx.outs.length,
    outputsDetail: outputs, outputTotalSat, feeSat, changeIndex,
    changeAddress: changeIndex >= 0 ? outputs[changeIndex].address : null,
    changeSat: changeIndex >= 0 ? outputs[changeIndex].valueSat : 0,
  };
}

// RTW-02: compare a signed transaction against the approved intent and
// reject (throw) on ANY mismatch. The app must call this at review time
// and refuse to broadcast when it throws — the review screen renders the
// decoded outputs, never just the form fields. `inputValues` are the
// selected UTXOs' values, in input order.
export function verifyTxAgainstIntent(hex, { network, toAddress, amountSat, feeSat, changeAddress = null, inputValues = null }) {
  const decoded = decodeTx(hex, { network, inputValues, changeAddress, destinationAddress: toAddress });
  const errors = [];
  const destOutputs = decoded.outputsDetail.filter((o) => o.address === toAddress);
  if (destOutputs.length !== 1) {
    errors.push(`expected exactly 1 output to ${toAddress}, found ${destOutputs.length}`);
  } else if (destOutputs[0].valueSat !== amountSat) {
    errors.push(`destination output is ${destOutputs[0].valueSat} sats, intent was ${amountSat} sats`);
  }
  if (decoded.feeSat === null) {
    errors.push('cannot compute the actual fee — input values were not supplied');
  } else if (decoded.feeSat !== feeSat) {
    errors.push(`actual fee is ${decoded.feeSat} sats, intent was ${feeSat} sats`);
  }
  if (changeAddress) {
    if (decoded.changeIndex < 0) errors.push(`no output pays the expected change address ${changeAddress}`);
    // L-3: enumerate — every non-OP_RETURN output must be exactly the
    // destination or the expected change address. The old code only ran
    // the extra-output check when no change address was supplied, so with
    // one the only backstop was fee arithmetic.
    for (const o of decoded.outputsDetail) {
      if (!o.isOpReturn && o.address !== toAddress && o.address !== changeAddress) {
        errors.push(`unexpected extra output to ${o.address || '(unparsable script)'} (${o.valueSat} sats) — neither the destination nor change`);
      }
    }
  } else if (decoded.outputsDetail.some((o) => !o.isOpReturn && o.address !== toAddress && decoded.changeIndex < 0)) {
    errors.push('unexpected extra output that is neither the destination nor change');
  }
  if (decoded.feeSat !== null && decoded.feeSat < 0) errors.push(`negative fee ${decoded.feeSat} — outputs exceed inputs`);
  if (errors.length) {
    throw new Error('Signed transaction does not match the approved intent: ' + errors.join('; '));
  }
  return decoded;
}

// RTW-07: size-based fee estimation. P2TR (Taproot key-path) vsize
// estimates — input ~57.5 vB, output ~43 vB, tx overhead ~10.5 vB
// (rounded up: 58 / 43 / 11). Conservative on purpose: overestimating the
// fee slightly beats an underpaid, stuck transaction.
export function estimateTxVsize({ inputs, outputs, runestoneBytes = 0 }) {
  const base = 11 + inputs * 58 + outputs * 43;
  return base + (runestoneBytes > 0 ? runestoneBytes + 2 : 0);
}

export function estimateFeeSat({ inputs, outputs, feeRateSatVb, runestoneBytes = 0 }) {
  const rate = Math.max(1, Math.ceil(feeRateSatVb));
  return Math.ceil(estimateTxVsize({ inputs, outputs, runestoneBytes }) * rate);
}

// ------------------------------------------------- coin control (DeWayn's brief)
// A sat that holds an inscription or a Rune must NEVER be spent as an
// ordinary fee/input — spending it that way burns the Rune and loses the
// inscription. Protection is deterministic: the bridge asks the local ord
// index which outpoints hold inscriptions/Runes (see /api/utxos), and the
// signer refuses to spend any of them. Protection has TWO independent
// sources (M-2): the caller-passed protectedOutpoints list AND the
// `protected === true` flag on the UTXO object itself — either one locks
// the outpoint. There is no manual freeze list to go stale, and no "spend
// anyway" path in the app — the ONLY sanctioned way to
// move a protected UTXO is buildRuneSplitTx below, which carries a Runestone.
export function outpointKey(txid, vout) { return `${txid}:${vout}`; }

// M-2: the caller-passed protected list is ONE source of protection, not
// the only one. A UTXO object that carries `protected === true` (the
// bridge stamps this from the ord index — see /api/utxos) is locked
// regardless of what the caller passed, so a caller that forgets the list
// still cannot spend a protected UTXO. allowProtectedOutpoints still wins
// for the sanctioned split path (buildRuneSplitTx names the rune UTXO
// there). The returned set is the UNION of both sources.
// KAT-2026-015: rare-sat-only, push-envelope, rune/domain-bearing,
// spendable===false and unclassified UTXOs are protected exactly like
// inscribed ones.
const nonEmptyAsset = (v) => (Array.isArray(v) && v.length > 0)
  || (v && typeof v === 'object' && Object.keys(v).length > 0)
  || (typeof v === 'string' && v.length > 0) || v === true;
export function isAssetProtectedUtxo(u) {
  return !!u && (u.protected === true || u.spendable === false
    || u.hasClassified === false || u.classified === false
    || u.unclassified === true
    || nonEmptyAsset(u.rareSat) || nonEmptyAsset(u.rareSats)
    || nonEmptyAsset(u.rare_sat) || nonEmptyAsset(u.runes)
    || nonEmptyAsset(u.runeBalances) || nonEmptyAsset(u.domain)
    || nonEmptyAsset(u.domains) || nonEmptyAsset(u.katDomain)
    || u.pushEnvelope === true || u.push_envelope === true
    || u.hasPushEnvelope === true || u.rareSatOnly === true
    || u.isRareSat === true
    || nonEmptyAsset(u.pushEnvelopes) || nonEmptyAsset(u.envelopes)
    || (Array.isArray(u.inscriptions) && u.inscriptions.length > 0));
}
// KAT-2026-015: plain-send selection requires explicit classification
// evidence (bridge stamps hasClassified from the local ord index, or
// protected/spendable booleans). Flag-stripped UTXOs fail closed.
export function hasClassificationEvidence(u) {
  return !!u && (u.hasClassified === true
    || (typeof u.protected === 'boolean' && typeof u.spendable === 'boolean'));
}
function lockedOutpoints(utxos, protectedOutpoints) {
  const locked = new Set((protectedOutpoints instanceof Set ? [...protectedOutpoints] : protectedOutpoints || []).map((k) => String(k)));
  for (const u of utxos || []) {
    if (isAssetProtectedUtxo(u)) locked.add(outpointKey(u.txid, u.vout));
  }
  return locked;
}

// RTW-03: fail-closed gate for BOTH chains. A send may proceed only when
// the bridge verified asset status (protectedKnown === true). Unknown
// status is never treated as safe — the caller blocks, it does not warn
// and continue. Throws on unknown; returns nothing on success.
export function checkProtectionGate(chain, protectedKnown, protectedReason = '') {
  if (!protectedKnown) {
    throw new Error(
      `Cannot verify which ${chain.toUpperCase()} UTXOs hold Runes or inscriptions`
      + (protectedReason ? ` — ${protectedReason}` : '')
      + '. Send blocked to protect them.',
    );
  }
}

// Deterministic smallest-first selection over SPENDABLE utxos only.
// Protected outpoints are excluded before selection, never during it.
// RTW-03: a UTXO whose protection status is UNKNOWN
// (u.protectionUnknown === true) is excluded exactly like a protected one —
// unknown is never selected as spendable. M-2: a UTXO carrying
// `protected === true` on the object is excluded too, even when the caller
// passed no protected list at all. Throws when the spendable
// balance cannot cover amount + fee — the caller must not fall back to
// protected funds.
export function selectSpendableUtxos(utxos, amountSat, feeSat, protectedOutpoints = []) {
  const locked = lockedOutpoints(utxos, protectedOutpoints);
  const spendable = utxos.filter((u) => !locked.has(outpointKey(u.txid, u.vout))
    && !u.protectionUnknown && hasClassificationEvidence(u));
  spendable.sort((a, b) => a.value - b.value || (a.txid < b.txid ? -1 : a.txid > b.txid ? 1 : a.vout - b.vout));
  const need = amountSat + feeSat;
  const picked = [];
  let total = 0;
  for (const u of spendable) { picked.push(u); total += u.value; if (total >= need) break; }
  if (total < need) {
    throw new Error(`Insufficient spendable funds: have ${total}, need ${need} (${utxos.length - spendable.length} protected or unknown-status UTXO(s) excluded — they hold an inscription or Rune, or their status could not be verified)`);
  }
  return picked;
}

// Unsigned LEB128 — the varint encoding ord's runestone uses
// (ordinals/src/varint.rs: 7 bits per byte, little-endian, high bit set
// while more bytes follow).
export function encodeVarint(n) {
  let v = BigInt(n);
  const out = [];
  while (v >> 7n > 0n) { out.push(Number(v & 0x7fn) | 0x80); v >>= 7n; }
  out.push(Number(v & 0x7fn));
  return Buffer.from(out);
}

function pushData(buf) {
  if (buf.length < 76) return Buffer.concat([Buffer.from([buf.length]), buf]);
  if (buf.length < 256) return Buffer.concat([Buffer.from([0x4c, buf.length]), buf]);
  const len = Buffer.alloc(2); len.writeUInt16LE(buf.length);
  return Buffer.concat([Buffer.from([0x4d]), len, buf]);
}

// Runestone for a single-edict Rune transfer, per ord's Runestone::encipher
// (crates/ordinals/src/runestone.rs): OP_RETURN + OP_PUSHNUM_13 (0x5d, the
// runestone magic) + payload. Payload: varint(Tag::Body = 0), then the edict
// — RuneId as delta varints from 0:0 (block, tx), amount, output index.
// A transfer WITHOUT this runestone burns the Rune (cenotaph rule), so a
// split must always carry one.
export function encipherRunestoneTransfer({ runeId, amount, output }) {
  const [block, tx] = String(runeId).split(':').map((s) => BigInt(s));
  const payload = Buffer.concat([
    encodeVarint(0), // Tag::Body
    encodeVarint(block), encodeVarint(tx),
    encodeVarint(amount), encodeVarint(output),
  ]);
  return Buffer.concat([Buffer.from([0x6a, 0x5d]), pushData(payload)]);
}

// The ONLY sanctioned way to spend a protected (Rune-bearing) UTXO: move
// the WHOLE rune balance to `toAddress` with a Runestone edict, paying the
// fee from a separate, unprotected UTXO. The destination gets exactly the
// rune UTXO's sat value (the postage); the fee UTXO's remainder is change.
// Refuses: an inscription on the same UTXO (move it with ord, not this
// helper), a protected fee UTXO, or a non-positive rune amount.
export function buildRuneSplitTx({ network, seed, runeUtxo, feeUtxo, toAddress, feeSat, runeId, runeAmount, protectedOutpoints = [], changeIndex = 0, account = 0 }) {
  if (!isValidAddress(toAddress, network)) throw new Error('Invalid destination address for ' + network.bech32);
  if (outpointKey(runeUtxo.txid, runeUtxo.vout) === outpointKey(feeUtxo.txid, feeUtxo.vout)) {
    throw new Error('Rune UTXO and fee UTXO must be different outpoints');
  }
  if ((runeUtxo.inscriptions || []).length) {
    throw new Error('Refusing to split a UTXO that also holds an inscription — move it with ord, not this helper');
  }
  // M-2: the fee UTXO is refused when it is protected by EITHER source —
  // the caller-passed list OR the `protected === true` flag on the fee
  // UTXO object itself — so a caller that forgets the list still cannot
  // burn a protected UTXO as a fee input.
  if (feeUtxo.protected === true) {
    throw new Error('Fee UTXO is protected — a split must pay its fee from ordinary funds');
  }
  // L-11: refuse a fee UTXO whose protection status is UNKNOWN, same as
  // selectSpendableUtxos does — an unverified fee input could be a
  // Rune/inscription holder spent as ordinary funds.
  if (feeUtxo.protectionUnknown === true) {
    throw new Error('Fee UTXO protection status is unknown — a split must pay its fee from verified ordinary funds');
  }
  const locked = lockedOutpoints([feeUtxo], protectedOutpoints);
  if (locked.has(outpointKey(feeUtxo.txid, feeUtxo.vout))) {
    throw new Error('Fee UTXO is protected — a split must pay its fee from ordinary funds');
  }
  if (!runeAmount || BigInt(runeAmount) <= 0n) throw new Error('Rune amount must be positive');
  const runestone = encipherRunestoneTransfer({ runeId, amount: runeAmount, output: 0 });
  return buildSignedTx({
    network, seed,
    utxos: [runeUtxo, feeUtxo],
    toAddress, amountSat: runeUtxo.value, feeSat,
    runestone, changeIndex, account,
    protectedOutpoints,
    allowProtectedOutpoints: [outpointKey(runeUtxo.txid, runeUtxo.vout)],
  });
}

// ------------------------------------------------------------- PSBT (BIP174)
// Full PSBT support: build (unsigned), sign (Taproot key-path), validate,
// finalize. This is what the markets build needs for trustless,
// non-custodial swaps: a PSBT carries the unsigned transaction + the
// per-input witness data, so a counterparty can inspect it, add their own
// input or signature, and only a fully-signed, validated PSBT finalizes
// into a broadcastable transaction. A PSBT never contains a private key —
// only public keys, scripts, and signatures — so passing one to the bridge
// or a counterparty leaks nothing spendable.
//
// Root cause of the v1 PSBT failure (Bug 2): bitcoinjs-lib's signInput
// for P2TR key-path only signs when the signer's x-only public key EQUALS
// the P2TR output key — the TWEAKED key. v1 passed the internal (untweaked)
// keypair, so signInput threw "Can not sign for input". The fix, here:
// sign with the parity-adjusted TWEAKED keypair (tweakedKeypair, below),
// the same tweak logic buildSignedTx uses. Verified by the node: a PSBT
// signed this way finalizes to a transaction the regtest node accepts.

// Shared Taproot tweak: internal key -> the keypair that actually signs a
// key-path spend. BIP341's internal key is lift_x(x), the EVEN-Y point, so
// when the BIP32 public key has odd Y (0x03 prefix) the private key is
// negated before the TapTweak is added — otherwise the signature is made
// by the wrong key and the node rejects it ("Invalid Schnorr signature").
// Returns the shape bitcoinjs-lib's Psbt.signInput needs: a 33-byte
// compressed publicKey (whose x-only form IS the P2TR output key) and a
// signSchnorr(hash) that signs with the tweaked private key.
export function tweakedKeypair(key) {
  let priv = key.privateKey;
  if (key.publicKey[0] === 0x03) priv = ecc.privateNegate(priv);
  const tweak = bitcoin.crypto.taggedHash('TapTweak', key.internalPubkey);
  const tweakedPriv = ecc.privateAdd(priv, tweak);
  if (!tweakedPriv) throw new Error('Tweak produced an invalid private key');
  const tweakedPub = ecc.pointFromScalar(tweakedPriv, true);
  const tweakedPrivBuf = Buffer.from(tweakedPriv);
  return {
    publicKey: Buffer.from(tweakedPub),
    privateKey: tweakedPrivBuf,
    signSchnorr: (hash) => {
      const auxRand = crypto.getRandomValues(new Uint8Array(32));
      return Buffer.from(ecc.signSchnorr(hash, tweakedPrivBuf, auxRand));
    },
  };
}

// Accept a Psbt instance, a base64 PSBT, or a hex PSBT — always returns an
// instance. Hex is detected by charset (a base64 PSBT contains characters
// outside [0-9a-fA-F] or has '=' padding / a length that is not even hex).
export function coercePsbt(psbt, network) {
  if (psbt instanceof bitcoin.Psbt) return psbt;
  if (typeof psbt !== 'string' || !psbt) throw new Error('PSBT must be a Psbt instance, base64, or hex string');
  const looksHex = /^[0-9a-fA-F]+$/.test(psbt) && psbt.length % 2 === 0;
  return looksHex ? bitcoin.Psbt.fromHex(psbt, { network }) : bitcoin.Psbt.fromBase64(psbt, { network });
}

function psbtLockedSets(protectedOutpoints, allowProtectedOutpoints) {
  const locked = new Set((protectedOutpoints instanceof Set ? [...protectedOutpoints] : protectedOutpoints || []).map((k) => String(k)));
  const allowed = new Set((allowProtectedOutpoints instanceof Set ? [...allowProtectedOutpoints] : allowProtectedOutpoints || []).map((k) => String(k)));
  return { locked, allowed };
}

// Build an UNSIGNED PSBT for an ordinary send. Same guards and same
// interface as buildSignedTx (same UTXO shape, same change/dust/protected
// rules) so the app can swap one call for the other — but NO signing
// happens here: the returned PSBT can be inspected, passed to a
// counterparty, or signed later with signPsbt. Each input carries
// witnessUtxo (script + value), tapInternalKey (the x-only internal key),
// and tapBip32Derivation (master fingerprint + path) so any signer can
// tell which key an input belongs to. Returns { psbt, base64, hex,
// feeSat, inputTotalSat, outputTotalSat, changeAddress }.
export function buildPsbt({ network, seed, utxos, toAddress, amountSat, feeSat, changeIndex = 0, runestone = null, protectedOutpoints = [], allowProtectedOutpoints = [], account = 0 }) {
  if (!isValidAddress(toAddress, network)) throw new Error('Invalid destination address for ' + network.bech32);
  // L-10 (same guard as buildSignedTx): reject a dust destination up front
  // instead of letting validatePsbt / the node refuse it later.
  if (amountSat < 546) throw new Error(`Destination amount ${amountSat} sats is dust (< 546 sats) — raise the amount`);
  const total = utxos.reduce((s, u) => s + u.value, 0);
  const changeSat = total - amountSat - feeSat;
  if (changeSat < 0) throw new Error(`Insufficient funds: have ${total}, need ${amountSat + feeSat}`);
  if (changeSat > 0 && changeSat < 546) throw new Error('Change would be dust — raise the amount or fee');
  // M-2: same two-source protection as buildSignedTx — the caller list
  // AND any `protected === true` flag on the UTXO objects themselves.
  const locked = lockedOutpoints(utxos, protectedOutpoints);
  const allowed = new Set((allowProtectedOutpoints instanceof Set ? [...allowProtectedOutpoints] : allowProtectedOutpoints || []).map((k) => String(k)));
  for (const u of utxos) {
    const k = outpointKey(u.txid, u.vout);
    if (locked.has(k) && !allowed.has(k)) {
      throw new Error(`Refusing to spend protected UTXO ${k} (holds an inscription or Rune) — move it with buildRuneSplitTx, never as an ordinary input`);
    }
  }
  const root = bip32.fromSeed(Buffer.from(seed), network);
  const masterFingerprint = new Uint8Array(root.fingerprint);
  const psbt = new bitcoin.Psbt({ network });
  for (const u of utxos) {
    const key = deriveTaproot(seed, network, u.derivation);
    // NOTE: bip174's type checks want plain Uint8Array here — a Buffer
    // (a Uint8Array subclass) is rejected for tapBip32Derivation.
    const internalXOnly = new Uint8Array(key.internalPubkey);
    psbt.addInput({
      hash: Buffer.from(u.txid, 'hex').reverse(),
      index: u.vout,
      witnessUtxo: { script: key.output, value: BigInt(u.value) },
      tapInternalKey: internalXOnly,
      tapBip32Derivation: [{ masterFingerprint, pubkey: internalXOnly, path: key.path, leafHashes: [] }],
    });
  }
  psbt.addOutput({ address: toAddress, value: BigInt(amountSat) });
  if (runestone) psbt.addOutput({ script: runestone, value: 0n }); // OP_RETURN runestone: output 1, value 0
  let changeAddress = null;
  if (changeSat > 0) {
    changeAddress = deriveTaproot(seed, network, { account, change: 1, index: changeIndex }).address;
    psbt.addOutput({ address: changeAddress, value: BigInt(changeSat) });
  }
  return { psbt, base64: psbt.toBase64(), hex: psbt.toHex(), feeSat, inputTotalSat: total, outputTotalSat: amountSat + changeSat, changeAddress };
}

// Sign every PSBT input we own. `utxos` are OUR inputs, in the same shape
// as buildPsbt's ({ txid, vout, derivation }); inputs whose outpoint is
// not among them are left alone (foreign inputs, or inputs already signed
// by a counterparty — tapKeySig present). Returns { psbt, base64, hex,
// signed: [input indices we signed or that were already signed],
// unsigned: [input indices with no signature and no key we own] }.
// Throws when NONE of our inputs could be signed — a silent no-op sign
// would look like success while the PSBT stayed unsigned.
export function signPsbt({ psbt, network, seed, utxos = [] }) {
  const p = coercePsbt(psbt, network);
  const byOutpoint = new Map((utxos || []).map((u) => [outpointKey(u.txid, u.vout), u.derivation]));
  const signed = [];
  const unsigned = [];
  // L-2: "signed" counts an input that was already signed by SOMEONE — a
  // PSBT holding only foreign signed inputs used to return "success" having
  // signed nothing of ours. Track signedByUs separately: an already-signed
  // input counts as ours only when its outpoint belongs to this wallet
  // (a foreign party cannot produce a valid signature for our key, so an
  // already-signed input on OUR outpoint was signed by us, earlier in the
  // flow). Throw when zero of OUR inputs were signed, regardless of how
  // many foreign signatures the PSBT carries.
  let signedByUs = 0;
  p.txInputs.forEach((inp, i) => {
    const data = p.data.inputs[i];
    const txid = Buffer.from(inp.hash).reverse().toString('hex');
    const key = outpointKey(txid, inp.index);
    const derivation = byOutpoint.get(key);
    if (data.tapKeySig || (data.tapScriptSig && data.tapScriptSig.length)) {
      signed.push(i); // already signed by someone — leave it alone
      if (derivation) signedByUs++;
      return;
    }
    if (!derivation) { unsigned.push(i); return; }
    const keypair = deriveTaproot(seed, network, derivation);
    p.signInput(i, tweakedKeypair(keypair)); // throws if the key cannot sign this input — fail loudly, never silently skip our own input
    signed.push(i);
    signedByUs++;
  });
  if (signedByUs === 0) {
    throw new Error('PSBT signing failed: no input could be signed — none of the inputs match a key in this wallet');
  }
  return { psbt: p, base64: p.toBase64(), hex: p.toHex(), signed, unsigned };
}

// Validate a PSBT — structure AND signatures — and report exactly what it
// is. Throws on anything that makes the PSBT unusable or unsafe: no
// inputs/outputs, an input without witnessUtxo (value/script unknown),
// a dust output, a negative fee, an INVALID signature, or a protected
// outpoint spent as an ordinary input. An input with NO signature yet is
// NOT an error — it is reported in unsignedInputs (a half-signed PSBT
// from a counterparty is normal; finalizePsbt is what refuses it).
// Returns { inputs, outputs, signedInputs, unsignedInputs, fullySigned,
// inputTotalSat, outputTotalSat, feeSat, feeRateSatVb }.
export function validatePsbt(psbt, { network, protectedOutpoints = [], allowProtectedOutpoints = [] } = {}) {
  const p = coercePsbt(psbt, network);
  const inputs = p.txInputs;
  const outputs = p.txOutputs;
  if (!inputs.length) throw new Error('PSBT has no inputs');
  if (!outputs.length) throw new Error('PSBT has no outputs');
  const { locked, allowed } = psbtLockedSets(protectedOutpoints, allowProtectedOutpoints);
  let inputTotalSat = 0;
  const signedInputs = [];
  const unsignedInputs = [];
  inputs.forEach((inp, i) => {
    const txid = Buffer.from(inp.hash).reverse().toString('hex');
    const key = outpointKey(txid, inp.index);
    if (locked.has(key) && !allowed.has(key)) {
      throw new Error(`PSBT spends protected UTXO ${key} (holds an inscription or Rune) — move it with a Runestone split, never as an ordinary input`);
    }
    const data = p.data.inputs[i];
    if (!data.witnessUtxo || !data.witnessUtxo.script || data.witnessUtxo.script.length === 0) {
      throw new Error(`PSBT input #${i} is missing witnessUtxo — its value and script are unknown, so the fee cannot be verified`);
    }
    inputTotalSat += Number(data.witnessUtxo.value);
    if (data.tapKeySig || (data.tapScriptSig && data.tapScriptSig.length)) {
      const ok = p.validateSignaturesOfInput(i, (pubkey, hash, sig) => ecc.verifySchnorr(hash, pubkey, sig));
      if (!ok) throw new Error(`PSBT input #${i} has an INVALID signature — refusing to finalize`);
      signedInputs.push(i);
    } else {
      unsignedInputs.push(i);
    }
  });
  const outputTotalSat = outputs.reduce((s, o) => s + Number(o.value), 0);
  outputs.forEach((o, i) => {
    const isOpReturn = o.script.length > 0 && o.script[0] === 0x6a;
    if (!isOpReturn && Number(o.value) < 546) {
      throw new Error(`PSBT output #${i} is dust (${Number(o.value)} sats)`);
    }
  });
  const feeSat = inputTotalSat - outputTotalSat;
  if (feeSat < 0) throw new Error(`PSBT fee is negative (${feeSat} sats) — outputs exceed inputs`);
  const vsize = estimateTxVsize({ inputs: inputs.length, outputs: outputs.length });
  return {
    inputs: inputs.length, outputs: outputs.length,
    signedInputs, unsignedInputs, fullySigned: unsignedInputs.length === 0,
    inputTotalSat, outputTotalSat, feeSat,
    feeRateSatVb: vsize > 0 ? feeSat / vsize : 0,
  };
}

// Finalize a FULLY-SIGNED PSBT into a broadcastable transaction.
// Refuses (throws) when any input is still unsigned — naming them —
// instead of producing a half-signed transaction. Returns { hex, txid,
// feeSat }. NOTE: finalizeAllInputs mutates the PSBT in place; pass a
// base64/hex string (not a live instance you still need) unless the
// mutation is what you want.
export function finalizePsbt(psbt, { network, protectedOutpoints = [], allowProtectedOutpoints = [] } = {}) {
  const p = coercePsbt(psbt, network);
  const report = validatePsbt(p, { network, protectedOutpoints, allowProtectedOutpoints });
  if (!report.fullySigned) {
    throw new Error(`Cannot finalize: ${report.unsignedInputs.length} input(s) still unsigned: ${report.unsignedInputs.join(', ')}`);
  }
  p.finalizeAllInputs();
  const tx = p.extractTransaction();
  return { hex: tx.toHex(), txid: tx.getId(), feeSat: report.feeSat };
}

// ------------------------------------------------- backup verification
// Onboarding: the user must PROVE they recorded the 12 words before the
// wallet opens — tap 3 words, in order, from a shuffled grid. Pure
// helpers, so the check is unit-testable without the DOM. The check is by
// WORD VALUE, not button identity: tapping the right words in the right
// order passes, anything else fails and the positions are re-drawn.
export function pickBackupCheckPositions(count = 3, wordCount = 12) {
  if (!Number.isInteger(count) || count < 1 || count > wordCount) {
    throw new Error('Backup check needs 1..wordCount positions');
  }
  const positions = [];
  // Rejection sampling (bytes below the largest multiple of wordCount
  // that fits in a byte; 252 for 12 words) — no modulo bias.
  const limit = Math.floor(256 / wordCount) * wordCount;
  while (positions.length < count) {
    const b = crypto.getRandomValues(new Uint8Array(1))[0];
    if (b >= limit) continue;
    const pos = b % wordCount;
    if (!positions.includes(pos)) positions.push(pos);
  }
  return positions;
}

export function checkBackupAnswers(mnemonic, positions, answers) {
  const words = String(mnemonic || '').trim().toLowerCase().replace(/\s+/g, ' ').split(' ');
  if (words.length !== 12 && words.length !== 24) return false;
  if (!Array.isArray(positions) || !Array.isArray(answers) || positions.length !== answers.length) return false;
  return positions.every((p, i) => words[p] === String(answers[i] || '').trim().toLowerCase());
}

// Fisher-Yates shuffle for the word grid (UI order only — not
// security-critical, so plain modulo is fine here).
export function shuffledCopy(items) {
  const a = [...items];
  for (let i = a.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint8Array(1))[0] % (i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

// RTW-05: BIP44 gap-limit discovery (pure — the caller supplies the
// balance lookup, so this is unit-testable without a node). Scans receive
// then change indices from 0, stopping after GAP_LIMIT (20) consecutive
// empty addresses on each branch. Returns every address with its balance
// plus the last-used index per branch, so the app can persist them and the
// receive screen can resume where the user left off. `checkBalance` must
// resolve to confirmed sats (0 = empty); a lookup failure throws —
// discovery never silently treats a failed lookup as empty.
export const GAP_LIMIT = 20;

export async function findUsedAddresses({ deriveAddress, checkBalance, account = 0 }) {
  const entries = [];
  let lastReceiveIndex = -1;
  let lastChangeIndex = -1;
  for (const change of [0, 1]) {
    let emptyRun = 0;
    for (let index = 0; ; index++) {
      const address = deriveAddress({ change, index });
      const balanceSat = await checkBalance(address);
      if (typeof balanceSat !== 'number' || !Number.isFinite(balanceSat) || balanceSat < 0) {
        throw new Error(`Balance lookup for ${address} returned an invalid value`);
      }
      entries.push({ address, derivation: { account, change, index }, balanceSat });
      if (balanceSat > 0) {
        emptyRun = 0;
        if (change === 0) lastReceiveIndex = index; else lastChangeIndex = index;
      } else if (++emptyRun >= GAP_LIMIT) {
        break;
      }
    }
  }
  return { entries, lastReceiveIndex, lastChangeIndex };
}
