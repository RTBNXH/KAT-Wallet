# PSBT + Backup Verification — run notes (2026-12-01)

The documented NEXT wallet run: full PSBT support (build / sign incl.
Taproot key-path / validate) + explicit backup verification during
onboarding. Regtest only, test mnemonic (`abandon` x11 + `about`) —
NEVER real funds, nothing broadcast on mainnet, nothing pushed to any
repo. SLIP-0044 coin type 314 in `src/core.js` UNCHANGED (placeholder —
DeWayn's call, blocks testnet).

## 1. What was built

### src/core.js — PSBT (BIP174, bitcoinjs-lib v7)
- `tweakedKeypair(key)` — the Bug 2 fix. v1's PSBT attempt failed because
  `signInput` for P2TR key-path only signs when the signer's x-only pubkey
  EQUALS the P2TR output key — the TWEAKED key. v1 passed the internal
  (untweaked) keypair, so bitcoinjs-lib threw "Can not sign for input".
  The fix: negate an odd-Y private key, add the TapTweak, sign with the
  parity-adjusted TWEAKED keypair. `buildSignedTx` was refactored onto the
  same helper (same math, no behavior change; existing tests cover it).
- `coercePsbt(psbt, network)` — accepts a `Psbt` instance, base64, or hex.
  Garbage is rejected, never parsed into a half-object.
- `buildPsbt({ network, seed, utxos, toAddress, amountSat, feeSat,
  changeIndex, runestone, protectedOutpoints, allowProtectedOutpoints })`
  — unsigned PSBT. Same guards as `buildSignedTx` (insufficient funds,
  dust change, protected-input refusal). Per input: `witnessUtxo`
  {script, value}, `tapInternalKey`, `tapBip32Derivation`
  {masterFingerprint, pubkey, path, leafHashes: []}. Gotcha found and
  fixed during this run: bip174's type checks want plain `Uint8Array`
  for `tapBip32Derivation`/`tapInternalKey` (a Buffer is rejected), and
  the `tapBip32Derivation` check requires `leafHashes` to be an array —
  key-path-only inputs carry `leafHashes: []`.
- `signPsbt({ psbt, network, seed, utxos })` — signs only inputs whose
  outpoint matches a supplied derivation; already-signed inputs left
  alone; foreign inputs reported in `unsigned`, never signed; throws when
  nothing could be signed (nothing silently half-signed).
- `validatePsbt(psbt, { network, protectedOutpoints,
  allowProtectedOutpoints })` — throws on: no inputs/outputs, missing
  witnessUtxo, dust output, negative fee, INVALID signature, protected
  input spent. Unsigned inputs are REPORTED, not errors. Returns
  { inputs, outputs, signedInputs, unsignedInputs, fullySigned,
  inputTotalSat, outputTotalSat, feeSat, feeRateSatVb }.
- `finalizePsbt(psbt, ...)` — refuses unsigned inputs by name; returns
  { hex, txid, feeSat }.
- Backup helpers: `pickBackupCheckPositions(count=3, wordCount=12)` —
  rejection sampling, no modulo bias; `checkBackupAnswers(mnemonic,
  positions, answers)` — by word value, case-insensitive;
  `shuffledCopy(items)` — Fisher-Yates for the word grid.

### src/bridge.js — POST /api/psbt-validate
Validates a PSBT against the LOCAL node, not just in-process: structure
+ signatures via `core.validatePsbt`, then Core's `decodepsbt` as a
cross-check, and — when fully signed — `finalizepsbt` +
`testmempoolaccept` on the extracted transaction, so the node itself says
whether it would accept it. The bridge NEVER signs: it only reads. A
PSBT carries no private keys (BIP174 has no key fields), so accepting one
leaks nothing spendable. A structurally unsafe PSBT (bad signature,
protected input, dust, negative fee) is refused with an error, never a
"valid: false" shrug. Base64 only, same 256 KB body cap as the other
routes, token + Origin + Host checks unchanged.
Note: the running bridge is STALE until restarted — the route only exists
in a bridge started after this change (restarted 2026-12-01 ~06:09 EST,
PID 13826, token `psbt-run-token`).

### app/app.js + app/index.html — send flow + backup verification
- Send flow is now buildPsbt → signPsbt → validatePsbt → finalizePsbt →
  decodeTx/verifyTxAgainstIntent → broadcast. The review screen states
  "Signed as PSBT (BIP174) on this device — N/M input(s) signed, PSBT
  validated before finalizing". The PSBT fee is cross-checked against the
  estimated fee and the send is refused on any mismatch; a not-fully-
  signed PSBT is refused, never broadcast.
- Onboarding backup verification (create flow only): after the 12 words
  are shown, a "Prove you saved them" step prompts "Tap word #N, then
  #M, then #K" with a shuffled grid of the 12 words as buttons
  (data-word). Finish is enabled ONLY when the "I wrote the 12 words
  down" checkbox is ticked AND the check passes. A wrong answer re-draws
  fresh positions + a fresh shuffle and the failure is shown in words.
  `clearSensitiveUI` resets the check state + grid on lock/wipe — a
  stale "verified" never survives a lock.
- Bundle rebuilt (`npm run build`, 2.5 MB) and standalone rebuilt
  (`node tools/build-standalone.mjs`, 6.09 MB, script sha256
  YF7R0fEWtnAYjaUNg/C7T/pTIxPGRjXalLxGql0DVHE=).

## 2. Test evidence — 2026-12-01 (all regtest, test mnemonic)

### Unit: `npm test` — 59/59 pass
- 14 new PSBT/backup tests in `test/psbt.test.js` (tweaked keypair
  matches the P2TR output key, indices 0–4, both chains; build→sign→
  validate→finalize round-trip BTC; base64 round-trip KAT; multi-input +
  exact-change; foreign input left unsigned + reported; signPsbt throws
  when nothing belongs to the wallet; tampered signature rejected;
  protected-input refusal at build AND validate; build guards;
  runestone output survives build/sign/finalize, split shape, enciphered
  bytes `6a5d06007601e80700`; garbage rejected; backup positions/answers/
  shuffle).
- `test/lock-clear.test.js`: create flow now completes the backup check
  (finish stays disabled on checkbox alone; wrong answer refused +
  re-picks; right answer + checkbox opens the wallet).
- One real bug found by the tests and fixed in this run: in the wrong-
  answer branch the failure status was set BEFORE `startBackupCheck()`,
  which clears the status line on re-draw — the message was wiped. Fixed
  by setting the status AFTER the re-draw.
- NOTE on the environment: `npm test` with the default TMPDIR failed 3
  contributor tests with `ENOSPC: no space left on device` — /tmp is a
  512 MB tmpfs at 100% (`/tmp/docker-pull` 396 MB, `/tmp/kat-hrp-proof`
  91 MB, `/tmp/kat-mainnet-probe` 17 MB). /home has 140 GB free. The 3
  failures are environmental, not code: with
  `TMPDIR=~/workspace/kat-wallet/.tmp-test npm test` the suite is 59/59.
  Nothing in /tmp was deleted (other agents' scratch). The full /tmp is
  worth flagging to DeWayn — it also holds the bridge/ord logs.

### Integration: `node test/integration.mjs` — PASSED (2026-12-01 ~06:20 EST)
KAT node height 1581, BTC node height 924 at run time.
- KAT ordinary send (regression): `87e58fb552dfb3bb8bb9ea34a4b32d182f742c6431db0b4a51361948dbc0d52f`
  (10 KAT, receive[0] → receive[1]).
- KAT PSBT send: `f1038c6053aba2a60902f66ddeaa1af3f7455661ccefaf83a682c5618cdf5ef4`
  (5 KAT, receive[1] → receive[0], fee 1000 sats, 1/1 inputs signed).
  Node validation: valid, fullySigned, decodepsbt fee 0.00001 KAT,
  testmempoolaccept allowed, txid matches. Confirmed: receive[0]
  0.0003 → 5.0003 KAT. 0 protected UTXOs spent in either send; all 4
  still unspent.
- KAT rune split (regression): `83e2271fbdba56becd8b231e6c3841761f1bdc1fb955c93a3578640e43424f98`
  (KILLAH•AUDIO•TOOLS 1000, 118:1, moved cleanly; GENESIS untouched).
- BTC ordinary send (regression): `39798647c297f16de7fbf10fcf89fe075a705f433198f05ec22b5e49d64bd54e`
  (0.1 BTC).
- BTC PSBT send: `a70d99c4df38552bb61aa9c0694b7ec9fa2888789bc6fce4a4e821d78777c417`
  (0.05 BTC, receive[1] → receive[0], fee 1000 sats). Node validation:
  valid, fullySigned, testmempoolaccept allowed. Confirmed: receive[0]
  0 → 0.05 BTC. Operator-level path (same as the manual BTC send): the
  app's fail-closed BTC gate still refuses BTC sends in the UI while no
  BTC ord index exists.
- Two harness bugs found in this run (both MY assertion arithmetic, not
  the wallet): the first two runs expected receive[0] = before + 50 + 5
  KAT / before + 1 + 0.05 BTC, forgetting the funding LEFT receive[0] in
  the ordinary send (change goes to change[0]). Fixed by capturing the
  post-ordinary-send balance as the PSBT baseline. The PSBT transactions
  themselves confirmed in all three runs.

### Browser smoke: `node test/app-smoke.mjs` — PASSED (2026-12-01 ~06:25 EST)
- UI send via the PSBT path: `735efbc2c8e4d7181a23037e4df7359097ee6aaaccd4d55be94d9d5a22b37284`
  (1 KAT, 2/2 inputs signed, fee 426 sats, 2 sat/vB; review line
  "Signed as PSBT (BIP174)" verified; balance dropped by exactly the
  426-sat fee — destination is a wallet address). KAT height 1585, BTC
  height 927.
- Backup verification in a FRESH jsdom instance: wrong answer refused,
  right answer + checkbox opened the wallet. BTC send still blocked by
  the protection gate, as required. Runes tab shows real ord data
  (GENESIS 2 ¤, KILLAH 2000 K, both inscriptions).

## 3. File md5s (after final build)
- src/core.js d1fafd098d0e5435bf36fb73a002cf8f
- src/bridge.js f2c4a4c6a673428fcef827d56258a33b
- app/app.js 6d43dff0aaad545bb85da3c3cae52b81
- app/bundle.js bfa7637aa8770473c8e749f40561e473
- app/kat-wallet-standalone.html 4b8aea0967f84167479940789a877a78

## 4. What is still open / not claimed
- DeWayn's phone playthrough is still owed (verified in jsdom only).
- Third-party security audit REQUIRED before mainnet — not scheduled;
  the NO-GO stands.
- SLIP-0044 coin type 314 is still a placeholder — DeWayn's call,
  blocks testnet.
- The markets build can now use the wallet's PSBT path (buildPsbt /
  signPsbt / validatePsbt are exported from src/core.js; the bridge
  /api/psbt-validate cross-checks against the node).
- /tmp tmpfs full (512 MB, 100%) — environmental; contributor tests need
  TMPDIR redirected until it is cleared. Nothing was deleted.
- Nothing pushed to any repo in this run (build+test only, per task).
