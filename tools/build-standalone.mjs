// Standalone single-file build for the KAT Wallet web app.
// Reads app/index.html + app/bundle.js + app/styles.css + the two logo
// assets and emits ONE self-contained HTML file:
//   app/kat-wallet-standalone.html
// - The EMBLEM (main/token logo) is inlined as base64 everywhere it
//   appears (header, balance, tabs, detail panel, and the history/runes
//   template strings inside the bundle). The WORDMARK is inlined as
//   base64 in the token details panel.
// - CSP is HASH-based, not 'unsafe-inline': the builder computes sha256
//   of the exact inlined script and style bytes and writes
//   script-src 'sha256-…' 'wasm-unsafe-eval' / style-src 'sha256-…'.
//   The strict served CSP is preserved in spirit; only img-src gains
//   data: (for the inlined logos). A browser enforces the hashes — if
//   the file is hand-edited afterwards the script/style will NOT run.
// - Rebuild after any app/bundle change: node tools/build-standalone.mjs
//   (run `npm run build` first so the bundle is current).
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url)) + '/..';
const sha256b64 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');

const htmlPath = path.join(root, 'app/index.html');
const bundlePath = path.join(root, 'app/bundle.js');
const cssPath = path.join(root, 'app/styles.css');
const emblemPath = path.join(root, 'assets/kat-emblem.png');
const wordmarkPath = path.join(root, 'assets/kat-wordmark.jpg');
const outPath = path.join(root, 'app/kat-wallet-standalone.html');

let html = fs.readFileSync(htmlPath, 'utf8');
const bundle = fs.readFileSync(bundlePath, 'utf8');
const css = fs.readFileSync(cssPath, 'utf8');
const emblemB64 = fs.readFileSync(emblemPath).toString('base64');
const wordmarkB64 = fs.readFileSync(wordmarkPath).toString('base64');

// A literal </script inside the bundle (or </style inside the CSS) would
// break out of the inline tag — fail loudly instead of shipping a broken file.
if (/<\/script/i.test(bundle)) throw new Error('bundle contains a literal </script — cannot inline safely');
if (/<\/style/i.test(css)) throw new Error('styles contain a literal </style — cannot inline safely');

// The CSS comments name the logo asset paths (../assets/…) — scrub those
// to bare filenames BEFORE inlining, so the data-URL replacement below
// (which targets src="…" only) never turns a comment into a 500 KB
// data: URL. The style hash is computed on the CSS exactly as inlined.
const cssInline = css
  .split('../assets/kat-emblem.png').join('kat-emblem.png')
  .split('../assets/kat-wordmark.jpg').join('kat-wordmark.jpg');

const cspRe = /<meta http-equiv="Content-Security-Policy" content="[^"]*">/;
if (!cspRe.test(html)) throw new Error('CSP meta tag not found in app/index.html — refusing to emit a standalone file without one');
// NOTE: every substitution below uses split/join, NEVER String.replace
// with a variable replacement string — the bundle is minified JS, and
// replace() would interpret any `$&`/`$'`/`$`` sequences in a replacement
// string as substitution patterns and corrupt the inlined code.

if (!html.includes('<link rel="stylesheet" href="./styles.css">')) throw new Error('styles.css link not found in app/index.html');
html = html.split('<link rel="stylesheet" href="./styles.css">').join(`<style>${cssInline}</style>`);

if (!html.includes('<script src="./bundle.js"></script>')) throw new Error('bundle.js script tag not found in app/index.html');
html = html.split('<script src="./bundle.js"></script>').join(`<script>${bundle}</script>`);

const emblemDataUrl = `data:image/png;base64,${emblemB64}`;
const wordmarkDataUrl = `data:image/jpeg;base64,${wordmarkB64}`;
// Replace ONLY src="…" references (markup + the bundle's template
// strings). CSS comments were scrubbed above and must not be touched.
const emblemCount = (html.match(/src="\.\.\/assets\/kat-emblem\.png"/g) || []).length;
const wordmarkCount = (html.match(/src="\.\.\/assets\/kat-wordmark\.jpg"/g) || []).length;
html = html.split('src="../assets/kat-emblem.png"').join(`src="${emblemDataUrl}"`);
html = html.split('src="../assets/kat-wordmark.jpg"').join(`src="${wordmarkDataUrl}"`);

html = html.split('<title>KAT Wallet — regtest</title>').join('<title>KAT Wallet — standalone single file (regtest)</title>');

// CSP LAST: the hashes must cover the FINAL inlined bytes. The emblem
// data: URLs are substituted into the bundle's template strings above,
// so the inlined script is ~1 MB longer than the raw bundle — hashing
// the raw bundle gave a hash that never matched (found 2026-12-01).
// Hash the assembled <script>/<style> contents directly.
const finalScript = html.match(/<script>([\s\S]*?)<\/script>/);
const finalStyle = html.match(/<style>([\s\S]*?)<\/style>/);
if (!finalScript || !finalStyle) throw new Error('assembled HTML is missing the inlined script or style');
const scriptHash = sha256b64(finalScript[1]);
const styleHash = sha256b64(finalStyle[1]);
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${scriptHash}' 'wasm-unsafe-eval'`,
  `style-src 'sha256-${styleHash}'`,
  "img-src 'self' data:",
  'connect-src http://127.0.0.1:8787 http://localhost:8787',
  "font-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');
html = html.replace(cspRe, () => `<meta http-equiv="Content-Security-Policy" content="${csp}">`);

// Final guards: no local-asset or external-file references may survive.
if (html.includes('../assets/')) throw new Error('local asset reference survived inlining');
if (html.includes('./bundle.js') || html.includes('./styles.css')) throw new Error('external file reference survived inlining');
// Remote-fetch guard: no fetched resource may point off-device. Inert
// documentation URLs inside bundled library comments (e.g. feross.org,
// github.com/bitcoin/bips in bip32) are strings, never fetched — the
// guard only looks at positions that can cause a fetch: src/href
// attributes, import/from, and fetch( calls.
const fetchable = html.match(/(?:src|href)\s*=\s*["']https?:\/\/[^"']*|(?:import\s*\(|from\s+|fetch\s*\()\s*["']https?:\/\/[^"']*/g) || [];
if (fetchable.length) throw new Error('remote fetchable URL survived inlining: ' + fetchable.slice(0, 3).join(', '));

fs.writeFileSync(outPath, html, 'utf8');
console.log('standalone built: app/kat-wallet-standalone.html');
console.log(`  size: ${(Buffer.byteLength(html) / 1024 / 1024).toFixed(2)} MB (bundle ${(Buffer.byteLength(bundle) / 1024 / 1024).toFixed(2)} MB, emblem x${emblemCount}, wordmark x${wordmarkCount})`);
console.log(`  script sha256: ${scriptHash}`);
console.log(`  style  sha256: ${styleHash}`);
