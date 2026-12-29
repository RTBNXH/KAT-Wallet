# KAT Wallet

A UniSat-style wallet for the RTBNXH ecosystem — non-custodial, open, and built for people's money.

> **Status — 2026-12-29:** KAT testnet is live; check current height/peers at https://gateway.8ie8ieengine.xyz/api/status and explore at https://8ie8ieengine.xyz. Testnet KAT has no value. KAT mainnet is NOT live and remains NO-GO until independent review. CPU-only RandomX; AuxPoW inert; 12.375 KAT/block; 150-second target. Build functional technology that lasts.

## Latest — newest first

- **2026-12-29 — KATRUNES / Katoshi terminology:** KAT fungible assets display as **KATRUNES** (singular **KatRune**), inscriptions as **Katordinals**, smallest unit **Katoshi** (1 KAT = 100,000,000 Katoshi), fees **Katoshi/vB** (BTC keeps sat), **Rare KATs** (`rare-sats` API aliases kept). Asset selector: KAT / KatRunes / Katordinals / KATLAS / characters / domains (.kat/.kom/.rom/.8ie), protected UTXOs, PSBT safety, TV watch-only. Display only — `/runes` canonical, `/katrunes` alias pending gateway deploy. Spec: [KATRUNES.md](https://github.com/RTBNXH/Killah-Audio-Tools/blob/main/KATRUNES.md). Testnet live, no value; **mainnet NO-GO** until independent review.

- **2026-12-16 — vault lifecycle + auto-lock:** fail-closed expiry, heartbeat/visibility lock, auto-lock selector with Never warning, Lock Now, seed zero-fill on lock; lifecycle tests 10/10, suite 115 pass. Standalone HTML excluded from push (size), regenerate via builder.

- **2026-12-14 — Standalone setup redesign (real KAT):** UniSat-style welcome/create/import/dashboard/settings, BIP39 phrase verification, kat1/tkat/bcrt previews, account/network switching, legacy vaults still unlock; tests 105 pass / 0 fail / 1 skipped. Standalone single-file HTML (6.4 MB) exceeds push limits — regenerate with the standalone builder; source/bundle/tests pushed. Pre-audit, no real funds.
- **2026-12-01 — Security fixes M-1/M-2/M-3 verified; Inscriptions tab; SLIP-0044 coin type 3001 (was placeholder 314); tests 92 pass.**
- **2026-12-01 — Security fixes + PSBT + standalone land on main:** RTW-01..07 fixes (phrase clearing, signed-tx verify-against-intent, fail-closed BTC, hardened bridge, gap-limit 20, CSP, fee estimation + rotating change); full PSBT build/sign/validate for KAT + BTC (Taproot key-path via tweaked keypair) + backup verification in onboarding; contributor toggle wired to the locked rewards rules (1,000 KAT watched bond, monthly epochs, 1,000 KAT/month cap); standalone single-file wallet (6.09 MB, emblem inlined, hash-based CSP). Tests 59/59, integration + UI smoke passed on regtest. Coin type 314 still a placeholder — DeWayn's call. No audit yet; DeWayn's phone playthrough owed.
- **2026-11-30 — Web wallet v1 done (regtest):** create/restore (12 words), KAT + BTC balances, send/receive, history, Runes tab live on real ord data + strict UTXO coin control, contributor toggle (off, not built yet), KAT emblem throughout. Unit tests 13/13, integration + UI smoke tests passed on regtest. No audit yet; DeWayn's phone playthrough owed.
- **2026-11-30 — Repo created.** Wallet in build: plan, core key/address code, and regtest integration tests landing.
- **2026-11-30 — Decisions locked:** non-custodial (keys never leave the user's device), KAT + Bitcoin, web first then iOS/Android.

## What it is

- **Non-custodial:** keys are generated and held on the user's own device/browser only. No server ever sees private keys or seed phrases. No custodial accounts.
- **Chains:** KAT (Killah•Audio•Tools — DeWayn's own Bitcoin fork) + Bitcoin.
- **Tiers:** Tier 1 light wallet (perks only, no money); Tier 2 contributor node (opt-in, off by default, 1,000 KAT watched bond, reward-eligible) — see `WALLET-PLAN.md`.
- **Security standard:** no cracks, no leaks, no holes, no back doors. Code open for anyone to check; third-party audit before real money touches it.

## Files

- **`WALLET-PLAN.md`** — architecture, security model, milestones.
- **`src/`** — core wallet code (keys, addresses, chain logic).
- **`test/`** — unit + regtest integration tests.
- **`tools/start-regtest.sh`** — starts the local regtest nodes used for testing.

License: AGPLv3.
