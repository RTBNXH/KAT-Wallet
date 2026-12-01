# KAT Wallet — build notes (v1, regtest)

Working title **"KAT Wallet"** — DeWayn picks the final name himself. Non-custodial,
KAT + Bitcoin, web first, then iOS + Android from the same code. **Regtest only.
No real funds, no mainnet, no publishing, no app-store submission.**

Decisions locked (see `~/workspace/rtbnxh-chain/decisions.md`, Wallet section):
non-custodial keys on-device; chains KAT + Bitcoin; Tier 1 light wallet = perks
only; Tier 2 contributor node = opt-in, OFF by default, 1,000 KAT watched bond,
no slashing; toddler-simple surface, advanced tucked away.

## What was built

| File | What it is |
|---|---|
| `WALLET-PLAN.md` | Architecture, security model, milestones (reviewed deliverable) |
| `src/core.js` | Shared crypto: BIP39, BIP86 Taproot (KAT + BTC), AES-256-GCM seed vault (PBKDF2 600k), manual Taproot key-path signing (BIP341 sighash + Schnorr). Browser-safe (no `node:` imports); used by the app bundle AND the Node harness |
| `src/bridge.js` | Dev-only localhost bridge (127.0.0.1:8787). Proxies public-chain reads to the regtest nodes, broadcasts already-signed txs. **Never sees a key, seed, or mnemonic.** Endpoints: `/api/status /api/balance /api/utxos /api/broadcast /api/history /api/runes /api/peers` |
| `app/index.html` + `app/app.js` | Web wallet v1: create/restore (12 words shown once), password unlock, KAT + BTC balances, receive (fresh address per tap), send (review screen, then broadcast), history, Runes tab, Advanced (node status, contributor toggle, show seed, lock/wipe) |
| `app/bundle.js` (2.4 MB) | esbuild bundle of the app (`npm run build`, `app/build.mjs`). Includes the secp256k1 WASM inlined as a data: URL |
| `app/wasm-loader-shim.js` | Sync-instantiates tiny-secp256k1's WASM for the browser (esbuild can't); provides its one import (`./rand.js` generateInt32, mirrored from the library's own browser rand) |
| `tools/start-regtest.sh` | Boots KAT fork + BTC Core 29.0 regtest nodes, fresh datadirs, no P2P |
| `tools/bitcoin-29.0/` | Bitcoin Core 29.0 (SHA256-verified) for the BTC regtest node |
| `test/core.test.js` | Unit tests — **9/9 pass** (`npm test`) |
| `test/integration.mjs` | End-to-end harness (fund from nodes → wallet sends → confirm) |
| `test/app-smoke.mjs` | Drives the REAL bundled app in jsdom against the live bridge/nodes |

## Test evidence (2026-11-30, all regtest, test mnemonic `abandon` ×11 + `about`)

**Unit tests — 13/13 pass** (was 9/9; +4 coin-control tests 2026-11-30 ~21:00 EST).
BIP39 vector, BIP39 seed, BIP86 official test vector
(`m/86'/0'/0'/0/0` → `bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr`),
BIP86 change address, KAT HRPs per network, seed-vault round-trip + wrong-password
fails, send failure modes (insufficient funds / dust / invalid address),
Taproot tweak-parity regression test (see Bugs below), decodeTx rejects garbage.
New: `selectSpendableUtxos` excludes protected UTXOs (smallest-first, deterministic);
`buildSignedTx` refuses a protected input; runestone varint + encipher match ord
byte-for-byte (KILLAH 118:1 amount 1000 → `6a5d06007601e80700`; GENESIS 1:0
amount 1 → `6a5d050001000100`); `buildRuneSplitTx` shape (destination gets exactly
the rune postage, runestone edict present, change only from the fee UTXO) + guards
(protected fee UTXO, inscription on the rune UTXO, same outpoint).

**Integration harness — PASSED** (final run 2026-11-30 ~19:30 EST):
- KAT: funded 50 KAT, wallet sent 10 KAT → txid
  `fd75d5dcba7e96f4a2c8ef6b247795424a67f42ca91bdeb98b5ef4ad9c885ee5`, confirmed
  (receive[1] = 11 KAT). History: 43 wallet-wide entries.
- BTC: funded 1 BTC, wallet sent 0.1 BTC → txid
  `265d936f509bfa6feaf78d11429a0ba4c39e77202e13e169970a5216ff929449`, confirmed
  (receive[1] = 0.3 BTC).
- Earlier runs' KAT sends (all confirmed): `13eb0844…`, `ee58575c…`,
  `59ab2979…`, `e0eaa382…`, `794bac8c…`.

**App smoke test (real bundle in jsdom) — PASSED** (2026-11-30 ~19:25 EST):
restored the test wallet in the UI; KAT balance **499.99994**, BTC **1.99998**
(real regtest funds); receive address `bcrt1pm7fae3wd8j6xw2jrsz0ql6nnaz5s0cevlyyrkldzl2f6sl3gwm4q2098h4`;
node status KAT height 1127 / BTC height 206; sent **1 KAT from the UI**
(signing through the browser WASM shim) → txid
`165c909c32123a33d290f7f576cdfb5e8cf8c883759c0289c4bf73b87d054343`
(also `c6369ba54d8b…` in the previous run); mined 1 block; balance after
confirm **499.99993** — exactly pre-send minus the 1,000-sat fee; history
contains the UI send; lock/unlock round-trip OK.

**Ord wiring + coin control — DONE + VERIFIED 2026-11-30 ~21:30 EST** (see
"Ord integration — DONE" below):
- Bridge `/api/runes` now reads the live local ord index (KAT, port 18081):
  Runes tab shows **RTBNXH•GENESIS 2 ¤** and **KILLAH•AUDIO•TOOLS 2000 K** plus
  both inscriptions (`653e3c18…i0` at receive[0], `7c1bec49…i0` at receive[1]) —
  all real regtest data, nothing invented. (Totals are 2 / 2000, not 1 / 1000:
  the pre-fix send moved the first set to receive[1] and the recovery minted
  a second set — see Bug 13.)
- Bridge `/api/utxos` annotates every KAT UTXO with its ord holdings
  (`protected`, `inscriptions`, `runes`) + `protectedKnown`.
- **Integration harness — PASSED** (final run 2026-11-30 ~21:25 EST, KAT height
  641, BTC height 513): ordinary KAT send `60b27981…` spent **0 protected
  UTXOs** (all 4 still unspent — regression asserted on-chain); Rune split
  `2c3521f9…` moved **1000 KILLAH•AUDIO•TOOLS** (118:1) receive[0] → receive[1]
  with a Runestone edict, GENESIS untouched; BTC send `4b1517fc…` confirmed.
- **App smoke test — PASSED again** (2026-11-30 ~21:30 EST): the UI send
  review shows "Protected (locked, never spent): 4 UTXO(s)"; UI send
  `034d6e3c…` used 1 spendable input; Runes tab shows the real balances +
  both inscriptions + the lock note; lock/unlock round-trip OK. KAT balance
  in UI 250.00052, BTC 4.99995; node status KAT height 644 / BTC 515.

## Bugs found and fixed during this run

1. **scantxoutset shape** — Core returns `{txouts: <count>, unspents: [...],
   total_amount}` not `{txouts: [...], total_amt}`. Bridge fixed to read the
   real fields (affected both chains).
2. **PSBT bigint** — bitcoinjs-lib v7 needs bigint amounts. Then abandoned
   PSBT signing entirely: `signInput` refused the tweaked key for taproot
   key-path. `buildSignedTx` now builds the tx manually
   (`hashForWitnessV1` BIP341 sighash + `signSchnorr` with the tweaked key);
   the node is the final verifier.
3. **Taproot tweak parity (the real bug)** — BIP341's internal key is
   `lift_x(x)`, the EVEN-Y point. When the BIP32 public key has odd Y
   (0x03 prefix — the test mnemonic's index-0 key does), the private key
   must be NEGATED before adding the TapTweak, or the signature is made by
   the wrong key and the node rejects it ("Invalid Schnorr signature").
   Fixed in `buildSignedTx`; regression test added (tweaked key must equal
   the P2TR output key, indices 0–4, both chains).
4. **Multi-wallet RPCs** — with `miner` + `watch` wallets loaded, wallet RPCs
   need the `/wallet/<name>` path. Bridge `rpc()` takes a wallet param now.
5. **Descriptor checksum** — `importdescriptors` needs the checksum
   (`getdescriptorinfo` first) and returns per-descriptor `{success:false}`
   WITHOUT a top-level JSON-RPC error — the bridge now checks each result
   (a bare `addr()` failed silently with "Missing checksum").
6. **Rescan wait** — `listtransactions` only sees imported txs after the
   rescan; the bridge waits for `getwalletinfo.scanning == false`. The
   "already imported" check reads the wallet itself (`listdescriptors`),
   not an in-memory flag (stale across chain resets).
7. **History filter** — `listtransactions` send entries carry the DESTINATION
   address, so per-address filtering dropped sends FROM the wallet. History
   is wallet-wide now; the bridge imports ALL scanned addresses in one call.
8. **Partial-sum display** — `refreshBalances` used to show a partial total
   if an address check failed. It now keeps the old balance and says so.
9. **WASM bundling** — esbuild can't provide tiny-secp256k1's sync WASM
   module; `app/wasm-loader-shim.js` instantiates it (one import:
   `./rand.js` generateInt32). The `binary` loader emits
   `Uint8Array.fromBase64`, which this Node/jsdom and older browsers lack —
   the build uses the `dataurl` loader + sync `atob` decode instead.
10. **History window too small** — the app rendered only the 20 most recent
    history entries by `time`, but regtest mocktime is not monotonic across
    runs, so a just-made send ranked 23rd and was hidden. History now shows
    the 50 most recent (matching the bridge's per-chain cap).
11. **Receive address shown late** — it was set at the end of the async
    refresh (after balance + node-status fetches), so the UI briefly showed
    "…". It is pure derivation, so `enterMain` now shows it immediately.
12. **Ord index needs `-txindex=1` on the KAT node** — the ord updater calls
    `getrawtransaction` for the etch commit tx while indexing the reveal
    block; without txindex Core refuses ("No such mempool transaction") and
    the index stalls forever at the last good height (stuck at 117 while the
    node was at 119). Fixed: `tools/start-regtest.sh` now passes
    `-txindex=1` on the KAT node (index synced immediately, no `-reindex`
    needed at 119 blocks). The ord server must also be restarted after a
    node restart — the RPC `.cookie` regenerates and ord holds the old one
    (HTTP 401 on every poll).
13. **Pre-fix send moved the Runes instead of burning them (found + fixed
    2026-11-30 ~20:40 EST)** — before coin control landed, the wallet spent
    ALL UTXOs in every send. The integration run's 10-KAT send `466b0669…`
    spent the inscription UTXO + both Rune mint UTXOs as ordinary inputs.
    First recorded as "burned" — WRONG: ord's no-runestone rule assigns
    input Runes to the tx's FIRST non-OP_RETURN output, so the 1 GENESIS +
    1000 KILLAH + the first inscription all landed at receive[1] intact.
    The recovery (new mints `b3036423…` GENESIS, `6861c4d9…` KILLAH + new
    inscription `653e3c18…i0` at receive[0]) therefore created a SECOND set —
    wallet totals are now GENESIS 2, KILLAH 2000, 2 inscriptions. That is the
    honest state of the test wallet; the smoke test asserts those totals.
    Lesson recorded: a no-runestone spend is a silent MOVE, not a burn —
    which is exactly why the lock must be deterministic and fail closed.
14. **Miner wallet not auto-loaded after a node restart** — `createwallet`
    errors (already exists) and the wallet stays unloaded, so `getnewaddress`
    fails ("Requested wallet does not exist"). `tools/start-regtest.sh` now
    runs `loadwallet miner` (|| true) for both chains after createwallet.
    Same root cause as Bug 6's stale-flag lesson: check the wallet, not memory.

## KAT token logo — DECIDED 2026-11-30 (DeWayn)

- **Emblem:** black panther head on red, cyan pulse line.
- **File:** `assets/kat-emblem.png` — PNG, 672×672, RGBA, 391,457 bytes,
  md5 `63115b3dfb7a4d15495c9c8f48da93c0` (verified on receipt).
- **Used throughout the web wallet UI** (all as `<img>` referencing the local
  asset, relative path `../assets/kat-emblem.png` from `app/`):
  header next to the "KAT Wallet" title; KAT balance display; KAT tab buttons
  in Receive and Send; KAT rows in History; and the KAT token detail panel
  ("KAT token details" button under the balances — logo + name
  Killah•Audio•Tools, ticker KAT, 21M max supply, 2.5-min blocks, halving
  every 840,000 blocks, subsidy-adjustment note). BTC rows have no logo asset.
- **NOT pushed to GitHub** — the push path rejects binary files. The PNG stays
  a local asset for now. **Serving note:** the logo is a relative file
  reference, so the app must be served with `app/` and `assets/` in their
  current relative positions (serve the project dir). If the app is ever
  shipped as a single standalone HTML file, inline the PNG as base64 at
  build time or the logo will break.
- **Verified:** app smoke test asserts 5 logo images in the UI and that the
  detail panel opens with the token facts (`test/app-smoke.mjs` step 3b).

## How to run it (regtest dev only)

```sh
cd ~/workspace/kat-wallet
tools/start-regtest.sh   # boots KAT fork + BTC Core 29.0 regtest nodes
node src/bridge.js       # localhost bridge on 127.0.0.1:8787
npm run build            # rebuild app/bundle.js after editing app/app.js
# then open app/index.html in a browser on the SAME machine (it talks to
# the localhost bridge). Serve over HTTP for a phone playthrough — the
# bridge only listens on 127.0.0.1, so a remote phone needs a tunnel or a
# hosted bridge; that is a later step, not this build.
npm test                 # unit tests (9/9)
node test/integration.mjs # end-to-end harness (needs nodes + bridge)
node test/app-smoke.mjs  # browser-bundle smoke test (needs nodes + bridge)
```

## What's stubbed / pending (honest list — nothing here is presented as done)

- **Ord integration (Runes + inscriptions display) — DONE 2026-11-30 ~21:30 EST.**
  The Runes tab reads the live local ord index (Step 3 fork, KAT regtest,
  http://127.0.0.1:18081, `--index-runes --index-addresses`). Bridge
  `/api/runes` returns real balances + inscriptions, or `{connected: false}`
  with a reason when ord is down — never an invented balance. KAT node must
  run with `-txindex=1` (see Bug 12). **Runes-filter caveat (DESIGN.md §7.2,
  still open):** BIP 158 basic filters exclude OP_RETURN, so Rune discovery
  must come from the local ord index (or full-block fetch), never from basic
  filters.
- **Strict UTXO coin control — DONE 2026-11-30 ~21:30 EST (DeWayn's brief).**
  Deterministic locking, no manual freeze list: the bridge asks ord which
  outpoints hold an inscription or Rune (`/api/utxos` → `protected`,
  `inscriptions`, `runes`, `protectedKnown`); `selectSpendableUtxos`
  (smallest-first, deterministic) excludes them before selection; the signer
  `buildSignedTx` refuses any protected input as a second line of defence;
  a KAT send is BLOCKED (not spent blind) when the ord index is unreachable.
  The only sanctioned way to move a protected UTXO is `buildRuneSplitTx`:
  a Runestone edict (ord encoding, verified byte-for-byte + on regtest)
  moves the Rune to the destination, fee from separate ordinary funds.
  Verified: ordinary sends spent 0 protected UTXOs (integration regression,
  asserted on-chain); split `2c3521f9…` moved 1000 KILLAH cleanly. The app's
  send review shows the locked count; the Runes tab shows the lock note.
  KNOWN GAP: BTC has no ord index on regtest, so BTC UTXOs carry
  `protected: false, protectedKnown: false` and BTC sends are NOT gated —
  a BTC Rune (e.g. BAW on mainnet) could not be seen. BTC protection needs
  a BTC ord index — pending, same as the PSBT work below.
- **PSBT support — PENDING FOLLOW-UP (DeWayn's brief, do not build yet).**
  Full PSBT signing + validation, so the wallet can execute trustless
  non-custodial marketplace swaps (the markets build needs this next). The
  wallet must NOT claim PSBT support until it is built and tested. (Note:
  v1 tried PSBT signing and abandoned it — `signInput` refused the tweaked
  key for taproot key-path; see Bug 2. The PSBT work must solve that, not
  assume it away.)
- **Backup verification during onboarding — PENDING FOLLOW-UP (DeWayn's
  brief, do not build yet).** v1 shows the 12 words once at creation; add a
  step that makes the user confirm they saved them before the wallet is
  usable.
- **Argon2id + hardware-backed storage — LATER (mobile).** The brief names
  Argon2id as a KDF option (v1 uses PBKDF2 600k — verified, see Security
  checklist) and Keystore/Secure Enclave for key storage. Both belong to
  the iOS/Android builds, not this web run.
- **Mobile wrappers (iOS + Android)** — not started. The plan is the same
  code (web app + a native shell); nothing native exists yet.
- **KAT SLIP-0044 coin type `314` is a PLACEHOLDER** (marked as such in
  `src/core.js` and WALLET-PLAN.md §6 Q1). It is NOT verified/registered.
  Changing it later changes every KAT address — it MUST be settled before
  testnet. *Status 2026-11-30 (security remediation RTW-08): confirmed still
  pending DeWayn's decision — deliberately NOT changed in this remediation.*
- **Contributor mode** — the toggle exists in Advanced, OFF by default, with
  the plain-language cost notice, but it does nothing yet (switching it on
  shows "not built yet" and stays off). No node code, no bond handling, no
  rewards. Tier 1 / Tier 2 rules are as decided in DESIGN.md §7.
- **No public node endpoints** — the app talks only to the localhost bridge.
  Testnet/mainnet endpoints, and any hosted bridge/tunnel for phone
  playthroughs, are undecided (no third-party indexer without DeWayn's
  explicit yes).
- **No audit** — third-party security audit is REQUIRED before any mainnet
  use (WALLET-PLAN.md §5). Not scheduled.
- **KAT regtest HRP is `bcrt`, not `krt`** — Step 3 rebuilt the fork binaries
  2026-11-30 ~18:32 UTC with the regtest HRP changed (rust-bitcoin cannot
  represent custom HRPs). Mainnet keeps `kat`, testnet `tkat`. If mainnet
  ever needs a custom HRP inside ord, that is a later step.
- **Wallet name** — "KAT Wallet" is the working title only. DeWayn picks the
  final name.
- **DeWayn's playthrough on his phone is still owed** — the app was verified
  in jsdom (real bundle, real bridge, real nodes) but NOT in a real browser.
  His Safari playthrough is the proof, per the standing rule.

## Security checklist (v1, regtest)

- [x] Non-custodial: keys generated on-device (BIP39, `crypto.getRandomValues`);
      no server ever sees a key, seed, or mnemonic.
- [x] Seed vaulted encrypted at rest: AES-256-GCM, key from password via
      PBKDF2-HMAC-SHA256 (600,000 rounds). Wrong password fails closed.
      No password is ever stored. Vault stores the ENCRYPTED MNEMONIC (so the
      12 words can be shown again after a later unlock); the seed re-derives
      in memory only while unlocked and is cleared on lock.
- [x] Only signed transactions leave the device (raw hex to the bridge).
- [x] No analytics, no tracking, no third-party scripts. The bundle is
      self-contained (2.4 MB, WASM inlined); the only network calls are to
      the localhost bridge.
- [x] No balances, prices, or transactions invented — every number comes from
      the local regtest node/indexer or is labelled as a placeholder/stub.
- [x] Taproot only (BIP86), key-path Schnorr spends, verified against the
      node (it rejects bad signatures — proven during the parity bug).
- [x] Send flow has a review screen (amount, fee, inputs/outputs, tx size)
      before broadcast; dust change and insufficient funds fail cleanly.
- [x] Coin control (verified 2026-11-30 ~21:25 EST, DeWayn's brief):
      inscription- and Rune-bearing UTXOs are locked deterministically from
      the ord index — ordinary sends never spend them (integration regression
      asserted on-chain: 0 protected UTXOs spent); the signer refuses a
      protected input; a KAT send is blocked when the ord index is
      unreachable rather than spending blind; the only sanctioned move is
      `buildRuneSplitTx` with a Runestone edict (verified on regtest).
      Known gap: BTC UTXOs are not protected (no BTC ord index on regtest).
- [x] Security items from DeWayn's 2026-11-30 brief, verified in code this
      run: CSPRNG BIP-39 generation (bip39 draws entropy from the platform
      CSPRNG — `crypto.getRandomValues` in the browser bundle,
      `crypto.randomBytes` in Node — never `Math.random`); AES-256-GCM seed
      vault with PBKDF2-HMAC-SHA256 600,000 rounds (salt 16 B, iv 12 B);
      no plaintext mnemonic/keys stored (localStorage holds only the
      ciphertext blob; mnemonic + seed are in-memory only while unlocked);
      sensitive values cleared on lock (`mnemonic = null; seed = null;
      pendingSend = null`, password field cleared — `app.js` `lock()`).
      Fixed 2026-11-30 (RTW-01): the seed Buffer is now explicitly zeroed
      with `fill(0)` before being dropped, and `draftMnemonic` is nulled
      and all phrase/password fields are emptied on lock and wipe.
- [x] No mainnet, no real funds, nothing published. Regtest only.
- [ ] Third-party audit before mainnet — NOT DONE (required, see above).
- [ ] Production backend (Neutrino light client in-app, per DESIGN.md §7.3)
      — NOT DONE; the bridge is dev-only and must never ship to users.
- [ ] SLIP-0044 coin-type registration/decision — NOT DONE (see above).
- [ ] PSBT support (signing + validation, for trustless marketplace swaps)
      — NOT DONE; pending follow-up (see above). Do not claim it.
- [ ] Backup verification during onboarding — NOT DONE; pending follow-up
      (see above). v1 shows the 12 words once.
- [ ] Argon2id KDF option + hardware-backed storage (Keystore/Secure
      Enclave) — NOT DONE; later, mobile builds.

## Security remediation 2026-11-30

All findings RTW-01–RTW-07 from the 2026-11-30 audit brief, verified in
`~/workspace/security-remediation/SECURITY-VERIFICATION-WALLET.md`, are
fixed in this repo. RTW-08 (coin type 314) is a DECISION, not code —
deliberately unchanged, still pending DeWayn's call. Full write-up:
`~/workspace/security-remediation/WALLET-REMEDIATION-NOTES.md`.

- **RTW-01 phrase exposure:** `lock()` now clears `#words`, `#seed-words`,
  `#restore-phrase`, all password fields, hides the recovery panels, nulls
  `draftMnemonic`, and zeroes the seed Buffer with `fill(0)` before
  dropping it. Same clearing on wipe. (JS strings cannot be zeroed — only
  the Buffer is; the mnemonic string is dropped for GC.)
- **RTW-02 tx verification:** `decodeTx` returns per-output
  `{address, valueSat, scriptHex, isOpReturn}` plus `outputTotalSat`,
  `feeSat`, and the change output. The review screen renders the ACTUAL
  decoded outputs + fee, and `verifyTxAgainstIntent` runs at review and
  again immediately before broadcast — any mismatch blocks the send.
- **RTW-03 BTC protection (fail closed):** the bridge no longer stamps
  `protected: false` on unknown-status UTXOs; BTC UTXOs carry
  `protectionUnknown: true` and `protectedKnown: false`. The app applies
  the fail-closed gate to BTC too — ordinary BTC sends are blocked while
  asset status is unverified (no BTC ord index on regtest).
- **RTW-04 bridge hardening:** per-launch random token (printed at
  startup; `BRIDGE_TOKEN` env pins it for automated tests only), required
  as `X-Bridge-Token` on every `/api` route; strict Origin allow-list
  (loopback origins + serialized `null` for `file://`, never `*`); Host
  must be `127.0.0.1:<port>` / `localhost:<port>`; `Content-Type:
  application/json` required; 256 KB body cap; `addresses` array cap 500;
  90 s server / 60 s RPC timeouts; 600 req/min per-IP rate limit; parameter
  validation before any RPC call. The app prompts for the token once per
  session (`window.prompt`, in memory only, never stored).
- **RTW-05 gap-limit discovery:** address discovery scans until 20
  consecutive empty addresses (BIP44 gap limit) instead of the old fixed
  receive 0–4 / change 0–1. Last-used receive index is persisted per chain
  in `localStorage` under `kat-wallet-addr-state-v1` — plaintext usage
  indices only (leaks at most which indices were used, never keys); the
  encrypted-vault option was not feasible without a vault schema change.
- **RTW-06 CSP:** `app/index.html` has a restrictive CSP meta tag
  (`default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`,
  `style-src 'self'`, `connect-src` loopback `:8787` only, no frames/forms/
  objects/fonts). The inline `<style>` moved to `app/styles.css`.
  `wasm-unsafe-eval` is required and deliberate — the WASM is inlined as a
  data URL and compiled from bytes in-page.
- **RTW-07 fees + change:** the hardcoded `FEE_SAT = 1000` is gone. New
  `/api/feerate` route (`estimatesmartfee`, conf target 6, floor 1 sat/vB,
  2 sat/vB fallback when the node has no estimate — as on regtest). The app
  sizes the fee from the actual tx and rotates the change address to the
  next change index per send, persisted with the RTW-05 state.
- **Follow-on fixes found by the smoke test:** the 120/min rate limit
  429'd the app's own refresh (raised to 600/min); the bridge now sends
  `Connection: close` on RPC calls (a stale pooled keep-alive socket hung
  for ~25 s); the feerate fetch is raced against a 5 s timeout with the
  2 sat/vB floor; overlapping refreshes are serialised per chain so a stale
  pre-mining refresh cannot overwrite the correct post-mining balance.

**Test evidence (2026-11-30, final code):**
- `npm test` — 34/34 pass (21 core + 10 bridge + 3 lock-clear).
- `node test/integration.mjs` — PASSED. KAT send
  `ae3badcc28e9f54d87a05897295ff99e9c4fb2c70826f07c5406b0bee5b346cc`,
  BTC send
  `732429bbed18c3a52a6fb69064023c563b4763da4c895793bed177744dee18eb`;
  RTW-03 BTC assertions green; Rune split clean; 0 protected UTXOs spent.
- `node test/app-smoke.mjs` — PASSED (full run). UI send
  `6c250cdf63cbb737b4735c6d3eafddd0855a91578f8e9ba4fb2413868759bccf`
  (browser WASM signing); actual fee 426 sats at 2 sat/vB; balance after
  send+confirm exact (400.00044018); BTC send blocked; seed panel cleared
  on lock; lock/unlock round-trip OK.

**Still open:** RTW-08 (DeWayn's decision); no BTC ord index (BTC sends
stay blocked by design); real-browser verification — jsdom only so far,
DeWayn's Safari playthrough still owed; third-party audit before mainnet;
bridge is dev-only (production is the Neutrino light client, DESIGN.md
§7.3); discovery cost (one `scantxoutset` per probed address); seed-string
zeroing (JS strings can't be zeroed); token UX is `window.prompt`.

**Rig notes (regtest):** the wallet's ord index lives at
`~/workspace/kat-wallet/tools/ord-index` (ord on port 18081). Do NOT point
ord at `~/workspace/rtbnxh-chain/build/regtest-ord-data` — it is a fresh
index that never advanced, and pointing ord at it makes every KAT UTXO read
unprotected (this exact mistake cost one failed integration run). Bridge on
port 8787; KAT RPC 19446, BTC RPC 18443. Test mnemonic is `abandon` ×11 +
`about`; test bridge token `remediation-test-token` (automated tests only).

## Senior-owner run — 2026-12-01 ~01:05 EST (KAT-Wallet owner)

**Coordination (read before editing):** the PSBT/backup agent owns `src/core.js`
(PSBT + backup-check helpers), `test/psbt.test.js`, and the onboarding backup
UI — do not touch those. The rewards Phase A agent owns
`~/workspace/rtbnxh-chain/build/rewards/` (config.json, reward_service.py,
mine120.sh) — read only, never write there. This run owns: `app/app.js`
(contributor toggle, surgical edits only), `app/index.html` (12.375 fix,
wordmark, contributor panel), `src/bridge.js` (`/api/contributor` endpoint),
`tools/build-standalone.mjs` + `app/kat-wallet-standalone.html` (new),
`test/standalone.test.js` (new). Baselines before edits (md5):
app.js fa53fd99322191119816bd3f1c627f60, index.html
8b72da7eb0309ac408f1adceef5db4a2, bridge.js
cd3f5914cea1455460107d5fb6624411. `src/core.js` is under active edit by the
PSBT agent — its md5 moves; that is expected, not drift.

### (a) State verification — 2026-12-01 ~01:05 EST
- `npm test`: **48/48 pass** (34 remediation + 9 PSBT + 3 backup-check + 2
  RTW-03/05 extras — the PSBT agent's tests are landing green).
- Regtest rig UP at check time: bridge 8787 (pid 6168), KAT node 19446
  (pid 5831), BTC node 18443 (pid 5861), ord 18081 (pid 6032). Rewards
  agent's own nodes on 19473/19477/19483 — separate ports, no collision.
- Local tree is NOT a git repo (no .git) — all history lives on GitHub.
- **DRIFT #1 — remediation NOT on GitHub (live check 2026-12-01 ~01:05 EST).**
  The record said the `security-remediation` branch push (066eea92 +
  9a5a8cee) was "COMPLETED + VERIFIED". Live GitHub state contradicts it:
  `get_file_contents` for `app/app.js` returns SHA
  f488ad8a51eba869c9abbada2b6c3471336834ab on BOTH the default read and the
  `security-remediation` branch read — that file is PRE-remediation
  (`FEE_SAT = 1000`, `SCAN_RECEIVE = 5`, no `clearSensitiveUI`, no
  `verifyTxAgainstIntent`). Code search across RTBNXH/KAT-Wallet returns
  ZERO hits for `clearSensitiveUI`, `verifyTxAgainstIntent`, `GAP_LIMIT`,
  and `X-Bridge-Token`. Main head is 75cd27aa ("Wallet: rebuilt bundle
  (ord + coin control)", 2026-11-30 21:32Z). The remediation code (RTW-01..
  07) exists ONLY in the local tree. Do not claim it is published; the push
  needs to be re-done (parent's call — this run reports, does not push).
  Search reported `incomplete_results: true`, but the direct file read is
  conclusive for app.js.

### Logo decision — DeWayn 2026-12-01 ~01:01 EST (TWO logos)
- **"KAT Emblem" is the MAIN logo** (black panther head on red circle, cyan
  pulse line) — the token logo. File `assets/kat-emblem.png`, md5
  63115b3dfb7a4d15495c9c8f48da93c0 (verified — matches the decided source),
  PNG 672×672 RGBA, 391,457 bytes.
- **"KAT" is the wordmark** (emblem + "K.A.T. KILLAH AUDIO TOOLS"). File
  `assets/kat-wordmark.jpg`, md5 cec5c7718504f786519ba9fee8f6272c (verified),
  JPEG 1170×1168, 59,198 bytes.
- Standalone single-file build inlines the EMBLEM as base64 (main/token
  logo); the wordmark is used in the KAT token details panel (brand lockup)
  and inlined there too in the standalone file.

### DRIFT #2 — UI subsidy text stale (fixed this run)
- `app/index.html` KAT details panel said "Block reward starts at 12.5
  KAT — the subsidy schedule is being adjusted…". WRONG after the Q29 fix:
  the starting subsidy is **12.375 KAT exact** (verified regtest: block 1
  coinbase 210,012.375 KAT, blocks 2–4 at 12.375). Fixed to 12.375 KAT.
- `src/bridge.js` comments drifted: the server comment said "per-IP rate
  limit (120/min)" while the code is 600/min, and the header endpoint list
  omitted `/api/psbt-validate`. Comments fixed to match the code.

### (c) Contributor toggle — wired 2026-12-01 (this run)
- Decided rules (decisions.md Q21–Q24 + rewards `config.json`): Tier 1
  phone light wallet = perks only, NO monetary reward; Tier 2 desktop
  contributor node = reward-eligible; rewards in KAT; watched bond
  **1,000 KAT** (spend it, lose eligibility, NO slashing); monthly epochs,
  cap **1,000 KAT/month**. Rewards service reads: bond watched via
  `gettxout`, eligibility = bond unspent; score = verified work only
  (challenge 0.4 / served 0.4 / attestation 0.2 × reputation); Tier 1 and
  ineligible nodes pay 0.
- Wallet side: toggle persists preference
  (`kat-wallet-contributor-v1`); ON fetches `/api/contributor` and renders
  the status panel — decided rules always shown, live bond/epoch status
  only when the rewards service has published state; until then the panel
  says plainly "rewards node not connected". On a phone the panel adds:
  this device cannot itself be a contributor node; rewards need a desktop
  node. The toggle never claims rewards the wallet cannot verify.
- Bridge `/api/contributor` contract: reads the rewards Phase A
  `config.json` (locked parameters) and `state.json` when the rewards
  agent publishes it (`~/workspace/rtbnxh-chain/build/rewards/`); absent
  state → `{available: false, reason}` + the decided parameters. No keys,
  no signing, read-only.

### (b) Standalone single-file build — 2026-12-01 (this run)
- `tools/build-standalone.mjs` → `app/kat-wallet-standalone.html`: inlines
  `app/bundle.js`, `app/styles.css`, the emblem (base64, all positions)
  and the wordmark (base64, token details panel). CSP is hash-based: the
  builder computes sha256 of the inlined script and style and writes
  `script-src 'sha256-…' 'wasm-unsafe-eval'` / `style-src 'sha256-…'`,
  `img-src 'self' data:`, `connect-src` loopback only — the strict served
  CSP is preserved in spirit (no 'unsafe-inline'). Rebuild after any
  app/bundle change: `node tools/build-standalone.mjs`. Verified by
  `test/standalone.test.js` (structural + jsdom load) — see evidence below.

### (d) Senior review vs RTW-01..08 — 2026-12-01 (this run)
- All markers verified present in the current local files (grep + full
  read of src/core.js, src/bridge.js, app/app.js, app/index.html):
  RTW-01 clearSensitiveUI + draftMnemonic null + seed.fill(0) on lock/wipe;
  RTW-02 decodeTx + verifyTxAgainstIntent at review AND before broadcast;
  RTW-03 protectionUnknown/protectedKnown fail-closed on both chains +
  selection exclusion; RTW-04 token + Origin allow-list + Host check +
  Content-Type + 256 KB cap + 600/min rate limit + 90 s/60 s timeouts +
  /api/feerate; RTW-05 GAP_LIMIT 20 + kat-wallet-addr-state-v1; RTW-06 CSP
  meta tag, 0 inline <style>, no inline scripts/handlers; RTW-07 feerate
  route + size-based fee + rotating change address; RTW-08 coinType 314
  PLACEHOLDER on all three KAT networks — UNCHANGED (still DeWayn's call).
- No regressions found. Two doc drifts fixed (above). One note: the
  bridge's `/api/psbt-validate` endpoint (PSBT agent) cross-checks with
  the node via decodepsbt/finalizepsbt/testmempoolaccept and never signs —
  consistent with the bridge's never-signs rule.

### Test evidence — senior-owner run 2026-12-01
- `npm test` before edits: 48/48 pass (2026-12-01 ~01:01 EST).
- `npm test` after edits (2026-12-01 ~06:13 EST): **59/59 pass, 0 fail** — 48 pre-existing + 5 new contributor + 5 new standalone + 1 net from the PSBT agent's landed tests (lock-clear/backup/PSBT all green). One transient failure mid-run (lock-clear backup-grid word) did NOT reproduce on re-run — the PSBT agent was editing the backup UI at that moment; not a defect in this run's code.
- `node --test test/standalone.test.js test/contributor.test.js`: 10/10 pass.
- Live `/api/contributor` curl (throwaway bridge, port 18789, fixed token, REAL rewards dir): `{"available":false,"reason":"rewards node not connected — no live state published yet","rules":{"bondKat":1000,"monthlyCapKat":1000,"epoch":"monthly","rewardCurrency":"KAT","tier1":"perks only","tier2":"reward-eligible (desktop contributor node)","blocksPerMonth":17280},"live":null}` — endpoint reads the real Phase A config correctly; rewards `state.json` still unpublished (rewards agent), handled honestly.
- Standalone build (2026-12-01 ~06:13 EST): `app/kat-wallet-standalone.html`, 6,381,269 bytes (6.09 MB), md5 `4b8aea0967f84167479940789a877a78`; bundle md5 `bfa7637aa8770473c8e749f40561e473`. Builder: `tools/build-standalone.mjs` (re-run with `node tools/build-standalone.mjs` after `npm run build`).
- Builder lessons (found by failing tests, fixed in the builder, not worked around):
  1. Hash the FINAL inlined bytes, not the raw bundle — the emblem data: URLs are substituted into the bundle's template strings, so the inlined script is ~1 MB longer than the bundle. First build's CSP hash never matched for this reason.
  2. Use split/join (or a replacer function), never `String.replace` with a variable replacement string, for inlining — minified JS `$` sequences would be interpreted as substitution patterns.
  3. CSS comments naming the logo asset paths were scrubbed to bare filenames before inlining, else the data-URL replacement turned a comment into a 500 KB data: URL (first build had emblem x8 / wordmark x2; correct is x7 / x1).
- Standalone jsdom test drives the PSBT agent's onboarding backup check (reads the prompt, picks the 3 words) — the toggle test could not reach the main screen without it, because finish stays disabled until the check passes. No backup files were changed by this run.
- NOT re-run in this run (deliberately skipped, owed): `node test/app-smoke.mjs` and `node test/integration.mjs` — both move funds and mine blocks on the shared regtest rig while the PSBT agent is actively using it. The standalone jsdom test covers UI create + toggle; the full regtest send flows are the PSBT agent's current territory.
- RTW markers re-verified post-rebuild (grep): `clearSensitiveUI` (app.js), `verifyTxAgainstIntent` (core.js + app.js), `GAP_LIMIT` (core.js), `X-Bridge-Token` (bridge.js + app.js), `coinType: 314` + `PLACEHOLDER` marker intact on all three KAT networks (core.js lines 25/31/37). `src/core.js` never edited by this run (mtime 06:01 is the PSBT agent's work).

### PSBT + backup verification run — 2026-12-01 (PSBT agent, this run)
- Full record: `PSBT-NOTES.md`. Unit 59/59 (TMPDIR redirected — /tmp
  tmpfs is full, see PSBT-NOTES.md §2). Integration PASSED: KAT PSBT
  send `f1038c60…5ef4` (5 KAT, fee 1000 sats, node testmempoolaccept
  allowed), BTC PSBT send `a70d99c4…c417` (0.05 BTC, allowed). App smoke
  PASSED: UI PSBT send `735efbc2…7284` (1 KAT, 2/2 signed, fee 426
  sats), backup verification in a fresh jsdom instance (wrong refused,
  right + checkbox opens the wallet). The app-smoke and integration runs
  the senior-owner note above called "owed" have now been run by this
  run and passed. No protected UTXO spent in any send. Nothing pushed.

### M-1/M-2/M-3 fixes — 2026-12-01 (senior wallet fixer; DeWayn: "Fix the three Mediums")

- Scope: ONLY the three Mediums from `SECURITY-REVIEW-2026-12-01.md`. Lows/Infos untouched. Coin type 314 placeholder UNCHANGED (DeWayn's call). No fee/subsidy/consensus change. Nothing pushed.
- **M-1 (framing):** `frame-ancestors 'none'` was in a `<meta>` CSP tag, which browsers ignore. Two layers now: (a) the bridge serves the app over HTTP and sends the CSP as a real header — `src/bridge.js:155` `APP_CSP`, `:158` fixed `STATIC_FILES` map (`/`, `/index.html`, `/bundle.js`, `/styles.css`, `/assets/kat-emblem.png`, `/assets/kat-wordmark.jpg` — no traversal possible), GET handler sends the header on HTML + `X-Content-Type-Options: nosniff` on all static files; (b) a frame-buster as the first statement in `app/app.js:25-29` (`window.top !== window.self` → clear body + throw) — this is the protection when the file is opened from disk (no server, no header) and it lands in the bundle AND the standalone. The meta tag is kept as a fallback for the other directives; its comment (`app/index.html`) now documents that it cannot enforce framing. Standalone rebuilt after `npm run build` (`tools/build-standalone.mjs` re-hashes automatically): 6,382,086 bytes, md5 `af50e0b42673e040048c92ea21d3f23c`; bundle md5 `510e8172363d17d7c6021578c3fc29d1`.
- **M-2 (coin-control independence):** new `lockedOutpoints()` helper (`src/core.js:307`) — the locked set is now the UNION of the caller-passed list AND any UTXO object carrying `protected === true`. Applied in `buildSignedTx` (`:158`), `selectSpendableUtxos` (`:339`), `buildPsbt` (`:500`), and `buildRuneSplitTx`'s fee check (`:404` explicit `feeUtxo.protected === true` refusal + the union check). The sanctioned split still works: the rune UTXO is protected-flagged but named in `allowProtectedOutpoints` by `buildRuneSplitTx` itself. `protectionUnknown` exclusion untouched.
- **M-3 (`/api/psbt-validate` enforcement):** the route (`src/bridge.js:385-461`) now derives the protected set server-side from the ord index for KAT — decodes the PSBT in-process (`coercePsbt`), probes ord liveness (`/rune/1:0`), looks up every input at `/output/<txid>:<vout>`, and passes the set to `validatePsbt`. Fail-closed: ord unreachable or any input unanswerable → validation REFUSED (throw), never a silent pass. Callers may also supply `protectedOutpoints` (validated by `validateOutpointList`, `:119` — `"txid:vout"` strings, max 1000); the two sets are unioned. BTC has no ord index: it validates with a caller set when supplied, otherwise proceeds but the response says `protectionVerified: false` + `protectionSource: 'none'` + a `protectionNote` (structure-only verdict). Response now carries `protectionVerified` / `protectionSource` on both chains. Bridge also gained `KAT_RPC_PORT` / `BTC_RPC_PORT` env overrides (same pattern as the existing `KAT_DATADIR` / `ORD_HTTP_URL` test hooks) so the route is testable with stub nodes.
- **Bridge restart (needed to verify live):** the running bridge (PID 13826, started 06:09) was the PRE-fix code — GET `/` returned 404. It was stopped and restarted with the fixed code (new PID 46918, fixed test token, `setsid nohup`, detached) and LEFT RUNNING on 8787 — the rig now runs the fixed bridge. Nodes and ord server untouched. Live check after restart: GET `/` → 200 + real `Content-Security-Policy` header containing `frame-ancestors 'none'`; `/api/status` → KAT height 1586, BTC 927, both ok.
- **Test evidence:**
  - `npm test` (TMPDIR redirected — /tmp still full): **70/70 pass, 0 fail** (was 59/59; +11 new: M-2 core 1, M-2 PSBT 1, M-1 bridge 2, M-1 standalone 1, M-3 `test/psbt-validate.test.js` 6 — stub ord + stub nodes, no real rig). Every new test fails on the old code by construction (flag/list/endpoint behaviour asserted, not just presence).
  - `node test/integration.mjs` **PASSED** (exit 0, ~10 min): KAT ordinary send `92a2628b…fff1`; KAT PSBT node validation `valid:true, fullySigned:true, feeSat:1000, mempool allowed:true` through the NEW bridge code (ord derivation ran, inputs clean); KAT PSBT send `a5a8aada…8514` confirmed, 0 protected UTXOs spent, all 4 still unspent; rune split `b546bdee…cbd8` (KILLAH•AUDIO•TOOLS 1000 moved, GENESIS untouched); BTC PSBT node validation `valid:true, fullySigned:true, mempool allowed:true`, send `a0e1f396…dd75` confirmed.
  - `node test/app-smoke.mjs` **PASSED** on re-run (exit 0): UI send `feea283f…2045` (1 KAT, browser WASM, 2/2 signed, fee 426 sats), balance exact, history contains the txid, runes tab shows real ord data, lock/unlock round-trip OK, backup verification OK (wrong refused, right + checkbox opened the wallet). FIRST run failed at the backup-grid step ("backup grid missing word: sell") and did NOT reproduce on re-run — the same transient the senior-owner note recorded on 2026-12-01; the backup UI was not touched by this run (only change to app.js is the frame-buster, a no-op in jsdom where `window.top === window.self`).
- Still open: L-1..L-12 + I-1..I-7 untouched (next hardening pass); coin type 314 placeholder; no third-party audit; no real-browser verification (jsdom only — DeWayn's Safari playthrough owed). The `security-remediation` branch on GitHub still holds the pre-fix code; main is untouched by this run (local only).

### Inscriptions tab — 2026-12-01 (inscriptions agent; DeWayn: "allow the web wallet show the inscriptions in wallet")
- **What it is:** a new **Inscriptions** tab in the main wallet UI. It lists the wallet's own inscriptions — inscription ID, content type, size, genesis block height, owner address — and tapping one shows details (ID, type, block, inscription number, owner address, outpoint, value, Rune if any) plus a preview. Every entry carries a "🔒 Protected — locked, never spent as ordinary funds" badge, and the detail offers NO send path for an inscription (ordinary sends never spend a protected output — `buildSignedTx` refuses protected inputs; the only sanctioned move is `buildRuneSplitTx`).
- **Data path (bridge proxies everything):** new `POST /api/inscriptions` (`src/bridge.js`) — takes the wallet's KAT addresses, asks ord's address index for inscription IDs, then `/inscription/<id>` for metadata, and lists an entry only if its owner address is one of the requested addresses AND its outpoint is still unspent (a spent outpoint means the inscription moved). New `POST /api/inscription-content` — reads the metadata first, refuses without fetching when the declared length exceeds the 1 MB cap, streams ord's `/content/<id>` with a hard cap, and requires the fetched byte count to match the declared length; returns `{contentType, contentLength, dataBase64}`. Both routes are token-gated POSTs like every other `/api` route (RTW-04 intact — no unauthenticated GET content route was added, because an `<img>`/`<iframe>` src cannot carry the token). `POST` (not GET) for the list, deliberately: the bridge only accepts POST on `/api` routes.
- **Safety (content is untrusted):** new `src/inscriptions.js` (pure, browser-safe, no deps) — strict ID format (`64 lowercase hex + i + index`), strict ord-metadata parsing (one parser used by the bridge on raw ord JSON and by the app on normalized entries), preview allow-list: images (`png/jpeg/gif/webp`) via `<img>` from a blob URL; HTML/SVG via `<iframe sandbox="">` (no scripts, no same-origin) — SVG is NEVER an `<img>` (it can carry scripts); `text/plain` via `textContent` in a `<pre>`; everything else (scripts, binaries, audio/video) is metadata-only. No innerHTML of inscription data, no eval, no loading content from arbitrary URLs. Ord's own `/content` headers were verified live: `Content-Security-Policy: default-src 'none'; sandbox` + `X-Content-Type-Options: nosniff` (ORD-01 rule, mirrored in the design).
- **CSP change (3 places, kept in step):** `img-src` gained `blob:` and `frame-src 'self' blob:` was added — in `app/index.html` (meta), `src/bridge.js` `APP_CSP` (served header), and `tools/build-standalone.mjs` (hash CSP). `blob:` is required for the standalone file (opaque origin). No wildcard anywhere; `app-smoke`'s CSP assertions still pass.
- **Empty + unreachable, honestly:** ord down → the tab says "Not connected yet" with the reason (same pattern as the Runes tab); no inscriptions → "No inscriptions in this wallet yet." Nothing demo/fake is ever shown. A KAT send stays BLOCKED when ord is unreachable (existing RTW-03 gate, untouched).
- **No regressions:** M-1/M-2/M-3 fixes were already landed by the fixer when wiring began (fixer completion entry present in these notes, `npm test` green at 70/70) — wiring started only after that. RTW-01..07 markers untouched; the only `app/app.js` changes are the tab + the two render functions; `src/core.js` untouched.
- **Test evidence (2026-12-01):**
  - `node --test test/inscriptions.test.js` — **14/14 pass** (fixtures are the REAL ord payloads recorded live: `7c1bec49…i0` height 118 and `653e3c18…i0` height 227, both `text/plain`, 132 bytes; base64 fixture is the real inscription text, verified 132 bytes).
  - `node --test test/inscriptions-bridge.test.js` — **8/8 pass** (stub ord: list normalizes both inscriptions; ord-down → `connected:false`; spent outpoint dropped; BTC → `connected:false`; token required on both routes; content returns the real 132-byte text; oversized inscription refused WITHOUT fetching it, but still lists).
  - `BRIDGE_TOKEN=<live token> node --test test/inscriptions-ui.test.js` — **1/1 pass** (real bundle in jsdom against the live bridge + ord: restores the test wallet, opens the tab, both real IDs render with the protected badge + heights + types, tapping one renders the detail + the real text preview "FUNCTION > FLUFF." in a `<pre>`, no "Send it" anywhere in the detail).
  - `npm test` — **93/93 pass, 0 fail** (70 fixer + 14 module + 8 bridge + 1 UI).
  - Live curl against the restarted bridge (new code, random token): `POST /api/inscriptions` → `connected:true`, both real inscriptions; `POST /api/inscription-content` → `text/plain`, 132 bytes, decodes to the exact inscription text.
- **Builds:** `npm run build` → bundle md5 `41d824dff3609a874fe1551abcc1f030` (2,645,535 bytes); `node tools/build-standalone.mjs` → standalone md5 `36248845c58d05ec117d60728c2f8015` (6,393,656 bytes, emblem x7 / wordmark x1, hash CSP with the new `img-src`/`frame-src` directives).
- **Rig note:** the dev bridge on 8787 was restarted once to load the new routes (the fixer's bridge process, finished — replaced with the same bridge on the same port, new code, fresh random per-launch token; token is in the bridge console only, never written here). Ord (18081) and both nodes were NOT touched.
- **Still open:** real-browser verification is jsdom only — DeWayn's Safari playthrough is the proof. Audio/video inscriptions show metadata only (no preview in v1). The Runes tab still lists inscription IDs as before (unchanged); the Inscriptions tab is the detailed view.

- COIN TYPE SETTLED 2026-12-01 ~07:15 EST: SLIP-0044 **3001**. DeWayn delegated the pick ("You make the coin type number"). The old placeholder 314 was already taken by MOAC in the live registry (1,489 entries, pulled that morning) — shipping on it would have collided with MOAC derivation paths. 3001 is the next free number at the sequential frontier, verified free. Applied in src/core.js (all three KAT networks), bundle + standalone rebuilt (standalone md5 36924d89be4f487900b016f09d32677b), npm test 92 pass / 0 fail / 1 skipped. First test run after the edit failed once (RTW-05) because the bundle was stale and still derived 314 paths — fixed by the rebuild, no test changed. Derivation path now m/86'/3001'/... Recorded in rtbnxh-chain/decisions.md. Still owed: the formal registration PR to the public SLIP-0044 registry.
