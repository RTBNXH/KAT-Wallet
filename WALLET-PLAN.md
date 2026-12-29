# KAT Wallet — Plan (working title "KAT Wallet"; DeWayn picks the final name)

UniSat-style wallet for the Killah•Audio•Tools ecosystem. Web first, then iOS +
Android from the same code. Written 2026-11-30. Status: v1 in progress (regtest only).

> **Phase A gate (2026-12-29, KAT-2026-011/015/017/022):** before any
> testnet (non-regtest) send/buy/broadcast ships from this plan, the
> client must fresh-probe gateway1/2/3 and proceed only when both RAK
> Ed25519 witnesses are VERIFIED and bound exactly to status + primary
> height/hash (UNVERIFIED/fetch-fail/stale/disagreement = blocked), and
> coin selection must exclude rare-sat-only and unclassified UTXOs
> fail-closed. TV/console surfaces stay QR-paired watch-only: no seed,
> password, or signing on TV. Mainnet NO-GO; hardware proof pending.


## 0. Decisions already locked (do not re-decide)

- **Non-custodial (2026-11-30).** Keys are generated and held on the user's own
  device/browser only. No server ever sees private keys or seed phrases. No
  custodial accounts, no password-reset path that touches keys.
- **Chains: KAT + Bitcoin.** KAT is native; Bitcoin because his people hold BTC
  assets like BAW too.
- **Platforms: iOS + Android + web.** Build order: web first (browser-native, like
  his other tools), then mobile from the same code.
- **Security standing line (DeWayn):** very secure — no cracks, no leaks, no
  holes, no back doors. This is people's money.
- **Tiers (DESIGN.md §7):** Tier 1 phone light wallet = perks only, NO monetary
  reward. Tier 2 contributor node (desktop, opt-in, OFF by default, plain-language
  cost notice) = reward-eligible, 1,000 KAT watched bond, no slashing. Do not pay
  light wallets.
- **Design rule:** toddler-simple surface, advanced tucked away (node status,
  peers, filters, contributor stats, inscription/Rune tools).
- **Source of truth:** `~/workspace/rtbnxh-chain/decisions.md` (Wallet section),
  `DESIGN.md §7` (wallet as a light node), `PHASE2-PLAN.md` Step 4.

## 1. Architecture

### 1.1 What the wallet is
A single-page web app (`kat-wallet.html`, one file, no build step for the user to
run) plus a small local bridge server used ONLY for regtest development
(`src/bridge.js`). The app itself never talks to a server that could see keys:
all key operations happen in the browser; the bridge only proxies public-chain
reads (balances, UTXOs, chain height) and broadcasts already-signed transactions.

```
┌──────────────────────────────────────────────────────────────┐
│  Browser: kat-wallet.html (single file, bundled JS)          │
│  ┌────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Key store  │  │ Address der. │  │ Tx builder + signer  │  │
│  │ (AES-GCM,  │  │ BIP39→BIP86  │  │ (PSBT, Taproot)      │  │
│  │ PBKDF2)    │  │ KAT + BTC    │  │ signs locally only   │  │
│  └────────────┘  └──────────────┘  └──────────────────────┘  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ UI: create/restore · balances · send/receive · history │  │
│  │ Runes/inscriptions tab · contributor toggle (off)     │  │
│  └────────────────────────────────────────────────────────┘  │
└───────────────────────────────┬──────────────────────────────┘
                                │ HTTP (localhost only, regtest)
                                ▼
┌──────────────────────────────────────────────────────────────┐
│  Bridge (dev only): src/bridge.js — proxies RPC, never keys │
└───────────────────────────────┬──────────────────────────────┘
                                │ JSON-RPC (cookie auth)
                ┌───────────────┴───────────────┐
                ▼                               ▼
   KAT forked node (regtest)        Bitcoin Core 29.0 (regtest)
   build/core/build/bin/            tools/bitcoin-29.0/bin/
```

### 1.2 Key generation and storage (client-side only)
- **Mnemonic:** BIP39, 12 words, 128-bit entropy from `crypto.getRandomValues`
  (browser) / `crypto.randomBytes` (Node harness). Shown ONCE at creation; the
  user writes it down. The app never displays it again and never stores it in
  plaintext.
- **Seed:** BIP39 PBKDF2-HMAC-SHA512 (2048 rounds, empty passphrase). No extra
  passphrase in v1 (recorded as a future option, not silently added).
- **Derivation:** BIP86 Taproot only — `m/86'/coin'/0'/0/index` (receive) and
  `.../1/index` (change). Coin types: KAT `0x8000004B`? NO — see §1.3. KAT uses
  SLIP-0044 coin type **314** (registered for Killah Audio Tools? NOT verified —
  see open question §6). Until verified, v1 uses coin type 314 as a placeholder
  constant `KAT_COIN_TYPE` with a loud comment, and the derivation is tested
  against the forked node (addresses must be accepted by `sendtoaddress`).
  Bitcoin uses coin type 0 (standard BIP86).
- **Storage:** seed encrypted at rest with AES-256-GCM; key from the user's
  password via PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt,
  per-wallet). Stored in `localStorage` as `{salt, iv, ciphertext}` only.
  Unlocking requires the password every session; there is no "remember me" and
  no server-side recovery. Wrong password = no access, by design.
- **Signing:** Taproot key-path Schnorr (BIP340/341) via `bitcoinjs-lib` +
  `tiny-secp256k1`. The private key is derived in memory, used, and the memory
  is cleared on lock. The bridge never receives a private key, a seed, or an
  unsigned PSBT with key material — only the final signed raw transaction hex
  for broadcast.

### 1.3 Networks (verified against source, not guessed)
| Chain | Network | bech32 HRP | Purpose |
|---|---|---|---|
| KAT | mainnet | `kat` | live later; no node yet — derivation only |
| KAT | testnet | `tkat` | live later; derivation only |
| KAT | regtest | `bcrt` (current binaries, rebuilt Step 3) | v1 testing. Regtest uses Bitcoin's regtest format because rust-bitcoin (ord) cannot represent custom HRPs — mainnet keeps `kat`. |
| Bitcoin | mainnet | `bc1p` | live later; derivation only |
| Bitcoin | regtest | `bcrt` | v1 testing (Core 29.0 binary, SHA256-verified) |

KAT mainnet base58: pubkey 75 (`K`), script 63; xpub `0x0a4b4154`, xprv
`0x0a4b4155` (from `build/core/src/kernel/chainparams.cpp`, verified 2026-11-30).
Taproot addresses are bech32m (witness v1) on both chains.

### 1.4 Backends
- **Balances / UTXOs (v1):** bridge calls `scantxoutset` with the wallet's
  descriptors against the local regtest node. No address-index server, no
  third-party API. The bridge is dev scaffolding: it is replaced by a Neutrino
  (BIP 157/158) light client in the production wallet (DESIGN.md §7.3).
- **Broadcast:** bridge `sendrawtransaction` to the local node only.
- **Runes / inscriptions (v1):** STUBBED. The ord index (Step 3, ord fork) is
  still building; there is no ord binary yet. The wallet's Runes tab shows
  "ord index not connected" and no invented balances. When the ord fork lands,
  the wallet reads Rune balances from the local ord index (`ord wallet` / ord
  API), never from a third-party server.
- **Runes-filter caveat (DESIGN.md §7.2, OPEN):** BIP 158 basic filters exclude
  OP_RETURN, so Rune discovery from basic filters alone is unproven. The wallet
  MUST NOT claim to find Runes from basic filters. v1 resolves Rune balances
  from the local ord index only. If a Neutrino-only path is ever claimed, it
  must first pass the Step 4 filter test (full-block fetch on match vs. new
  filter type vs. indexer server).

## 2. Security model

### 2.1 Threat model (what we defend against)
1. **Server compromise / malicious server:** there is no custodial server and
   no key material ever leaves the device, so a compromised server cannot take
   funds. The bridge (dev only) holds no keys and cannot sign.
2. **Network eavesdropper / MITM:** regtest traffic is localhost-only in v1.
   Production sync goes over the P2P network (Neutrino) or the user's own node;
   no plaintext key material ever transits any network, so interception yields
   nothing spendable.
3. **XSS / malicious page script:** the app is a single self-contained file
   with no third-party scripts, no analytics, no tracking pixels, no external
   fonts/CDNs. A compromised dependency cannot be injected at runtime because
   there are no runtime dependencies. Build-time dependencies are pinned
   (`package-lock.json`) and the bundle is reproducible from source.
4. **Device theft / unlocked browser:** the seed is encrypted at rest; the
   password is required every session. An attacker with the device but without
   the password gets ciphertext only. (The seed phrase on paper is the user's
   responsibility — the UI says so plainly at creation.)
5. **Clipboard / shoulder surfing:** the seed phrase is shown once, with a
   warning, and the UI discourages screenshots and clipboard copies. Addresses
   shown for receive are safe to share.
6. **Malicious transaction / address swap:** the send screen shows the full
   destination address, amount, and fee, and requires explicit confirmation.
   The app never auto-fills or changes a destination.
7. **Supply-chain (build):** dependencies are pinned; the bundle is built from
   source with esbuild; `npm audit` is run before each release and the result
   recorded. No dependency is allowed to touch key material — key code is
   hand-written in `src/core.js` and reviewed, not delegated to a black box.

### 2.2 What is explicitly NOT done
- No custodial accounts, no server-side key storage, no password reset that
  touches keys. Losing the password AND the seed phrase means losing the wallet
  — the UI says this in plain language before the user proceeds.
- No analytics, no tracking, no telemetry, no crash reporting. No third-party
  requests of any kind from the app.
- No auto-update that can silently swap code. Updates are explicit and the
  user re-verifies.
- No "cloud backup" of seeds. No email/SMS recovery.
- No balance/price data from third-party APIs. Every number shown comes from
  the local node/indexer or is honestly labelled as a placeholder.
- No claiming security that has not been tested. The security checklist (§4)
  is public in WALLET-NOTES.md, including what is NOT yet verified.

### 2.3 Audit readiness (before real money touches it)
- Code is open for review (it will live in the RTBNXH/Killah-Audio-Tools repo
  family when DeWayn says so — not pushed anywhere by this build).
- Third-party audit is REQUIRED before mainnet use. This is a gate, not a
  nicety: no mainnet, no real funds until an audit is done and its findings
  are fixed or explicitly accepted by DeWayn.
- Test vectors: BIP39 (official vectors), BIP86 (official vectors), Taproot
  sighash (BIP341 vectors) — all must pass in `npm test` before any release.

## 3. UI — toddler-simple surface, advanced tucked away
- **Home:** two big numbers (KAT balance, BTC balance), Send, Receive. Nothing
  else on the first screen.
- **Create wallet:** one screen — "Write these 12 words down" → confirm by
  tapping 3 words in order → set password → done. No jargon on the main path.
- **Restore wallet:** paste/type the 12 words → set password → done.
- **Send:** paste address, amount, fee shown, one confirm screen with the full
  address and amount in large type.
- **Receive:** one address per chain, big and copyable, with a QR code.
- **History:** list of transactions (from the local node), newest first.
- **Runes:** one tab per chain. Until the ord index connects: "ord index not
  connected — Rune balances unavailable" and nothing else. No invented numbers.
- **Advanced (tucked away):** node status (height, peers), contributor-mode
  toggle, derivation paths, network switch (regtest/testnet/mainnet — mainnet
  and testnet are disabled until a node exists for them).
- **Contributor mode (Tier 2):** OFF by default. Turning it on shows a
  plain-language cost notice FIRST: "This uses your internet and battery while
  it is on. It does NOT make your phone a full node or a miner. It does NOT
  earn rewards by itself — rewards need a desktop contributor node with a
  1,000 KAT bond." The toggle does nothing on a phone in v1 except record the
  preference (the real contributor node is a desktop full node — DESIGN.md §7.3).

## 4. Milestones

### M1 — Web wallet v1 (this run, regtest only)
- [x] Plan written (this file).
- [ ] Core crypto verified: BIP39 vectors, BIP86 vectors, Taproot sighash.
- [ ] Web app: create/restore, encrypted storage, KAT + BTC Taproot addresses.
- [ ] Bridge: balances/UTXOs/broadcast against local regtest nodes (KAT fork +
      Bitcoin Core 29.0).
- [ ] Real KAT regtest send (txid shown) + real BTC regtest balance.
- [ ] Contributor toggle in UI (off by default, cost notice).
- [ ] WALLET-NOTES.md with test evidence, stubs, security checklist.
- Exit: DeWayn opens it in a browser and uses it himself (his playthrough is
  the proof — no harness result substitutes).

### M1b — PSBT + backup verification (2026-12-01, DONE — see PSBT-NOTES.md)
- [x] Full PSBT support in src/core.js: buildPsbt / signPsbt (Taproot
      key-path via the parity-adjusted TWEAKED keypair — the Bug 2 fix) /
      validatePsbt / finalizePsbt, for KAT and BTC on the shared code path.
- [x] Bridge POST /api/psbt-validate: node cross-check via decodepsbt +
      finalizepsbt + testmempoolaccept; never signs.
- [x] App send flow switched to build→sign→validate→finalize, review
      screen states "Signed as PSBT (BIP174)".
- [x] Explicit backup verification in onboarding: 3-word tap check from
      a shuffled grid; finish gated on checkbox AND check.
- [x] Evidence: unit 59/59, integration PASSED (KAT + BTC PSBT sends
      confirmed on regtest), app smoke PASSED (UI PSBT send + fresh-jsdom
      create-flow backup check). Txids in PSBT-NOTES.md.

### M2 — ord integration (waits on Step 3)
- Wire the local ord fork index in for Rune + inscription balances and history.
- Resolve the Runes-filter question (Step 4 test): basic filters vs. full-block
  fetch on match vs. indexer server. Do not claim Rune discovery from basic
  filters until tested.

### M3 — Mobile wrappers (iOS + Android)
- Same web code wrapped (Capacitor or equivalent — decision at build time).
- Native key storage: iOS Keychain / Android Keystore for the encrypted seed
  (the password still required; the keystore holds the ciphertext, not the key).
- App-store submission only on DeWayn's explicit go-ahead. No submission in
  this run.

### M4 — Audit readiness + testnet
- `npm audit` clean (or findings recorded), test vectors green, code review.
- Public testnet with the wallet; two weeks stable; DeWayn's playthrough.
- Third-party audit commissioned before any mainnet use.

## 5. Testing (regtest only, nothing live)
- **Unit:** `npm test` — BIP39 vectors, BIP86 vectors, address encoding for all
  five networks (kat/tkat/krt/bc1p/bcrt), PSBT build/sign/verify round-trip.
- **Integration (Node harness, same code as the app):** create wallet from a
  fixed test mnemonic → derive KAT regtest address → fund from the KAT node →
  balance via bridge → build + sign + broadcast a real regtest tx → confirm in
  a mined block → show txid. Same for BTC regtest (Core 29.0 binary).
- **Browser:** the single-file app loads with no console errors; create/restore
  works; the UI never shows a number that did not come from the node (or a
  clearly-labelled placeholder). Verified by DeWayn's playthrough, not by a
  harness alone.
- **Negative tests:** wrong password does not unlock; tampered ciphertext does
  not decrypt; an address for the wrong network is rejected by the send form;
  a send with insufficient funds fails cleanly with a plain-language message.

## 6. Open questions (DeWayn's call, not decided here)
1. **KAT SLIP-0044 coin type.** BIP86 derivation needs a coin type for KAT.
    `314` is used as a clearly-marked placeholder in v1. The correct value
    (register one, or reuse an existing assignment) is DeWayn's call — changing
    it later changes all addresses, so it must be settled before testnet.
    *Status 2026-11-30 (security remediation RTW-08): STILL PENDING
    DeWayn's decision — deliberately NOT changed in this remediation; the
    code keeps `coinType: 314` with the PLACEHOLDER marker in `src/core.js`.*
2. **Final wallet name.** Working title "KAT Wallet". DeWayn picks the final
    name himself.
3. **Rune display source** (M2): local ord index (planned) vs. anything else.
    No third-party indexer without his explicit yes.
4. **Testnet/mainnet node endpoints** for the production wallet: user's own
    node vs. a seed node run by RTBNXH. No public default until decided.
5. **KAT regtest HRP flip (krt → bcrt): DONE 2026-11-30.** Step 3 changed it in
    source and rebuilt the binaries (~18:32 UTC); the wallet's regtest constant
    now matches (`bcrt`), verified by the node accepting a derived `bcrt1p`
    address. The earlier `krt1p` derivation failed node validation — that was
    the stale-HRP symptom, fixed by the flip, not a bug in the wallet.

## Build evidence
v1 built 2026-11-30 — see `WALLET-NOTES.md` for what was built, full test
evidence (unit 9/9, integration passed, browser-bundle smoke passed with
real regtest txids), bugs found and fixed, and the honest stubbed/pending
list (ord integration, mobile wrappers, audit, SLIP-0044 coin type).
PSBT + backup verification built 2026-12-01 — see `PSBT-NOTES.md`
(unit 59/59, integration PASSED, app smoke PASSED, KAT + BTC PSBT sends
confirmed on regtest with txids).
