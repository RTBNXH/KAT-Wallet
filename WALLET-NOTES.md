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

**Unit tests — 9/9 pass.** BIP39 vector, BIP39 seed, BIP86 official test vector
(`m/86'/0'/0'/0/0` → `bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr`),
BIP86 change address, KAT HRPs per network, seed-vault round-trip + wrong-password
fails, send failure modes (insufficient funds / dust / invalid address),
Taproot tweak-parity regression test (see Bugs below), decodeTx rejects garbage.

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

- **Ord integration (Runes + inscriptions display)** — the Runes tab is an
  honest stub: "ord index not connected". It waits on Step 3 (ord fork).
  The bridge `/api/runes` returns `{connected: false, runes: []}` — never an
  invented balance. **Runes-filter caveat (DESIGN.md §7.2, still open):**
  BIP 158 basic filters exclude OP_RETURN, so Rune discovery must come from
  the local ord index (or full-block fetch), never from basic filters.
- **Mobile wrappers (iOS + Android)** — not started. The plan is the same
  code (web app + a native shell); nothing native exists yet.
- **KAT SLIP-0044 coin type `314` is a PLACEHOLDER** (marked as such in
  `src/core.js` and WALLET-PLAN.md §6 Q1). It is NOT verified/registered.
  Changing it later changes every KAT address — it MUST be settled before
  testnet.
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
- [x] No mainnet, no real funds, nothing published. Regtest only.
- [ ] Third-party audit before mainnet — NOT DONE (required, see above).
- [ ] Production backend (Neutrino light client in-app, per DESIGN.md §7.3)
      — NOT DONE; the bridge is dev-only and must never ship to users.
- [ ] SLIP-0044 coin-type registration/decision — NOT DONE (see above).
