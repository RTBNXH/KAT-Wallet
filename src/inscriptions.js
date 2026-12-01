// KAT Wallet — inscriptions view (regtest).
//
// Pure, browser-safe helpers for the Inscriptions tab. No `node:` imports,
// no network calls of its own: the app passes an injected `bridgeCall`
// (its authed POST to the bridge), so this module is testable without a
// node, a bridge, or an ord index.
//
// SECURITY MODEL — inscription content is UNTRUSTED (anyone can inscribe
// anything). Nothing in this module executes it:
//  - The bridge proxies both the list and the content (the wallet page
//    cannot reach ord's port directly, and must never be pointed at it).
//  - Images render only through <img> with a bridge-verified content-type
//    (allow-list below). SVG is NOT an image here — it can carry scripts —
//    it renders only in a sandboxed iframe, like HTML.
//  - HTML/SVG render only in <iframe sandbox=""> (no allow-scripts, no
//    allow-same-origin) fed by a blob URL from bridge-fetched bytes.
//  - Text renders as textContent in a <pre> — never innerHTML.
//  - No innerHTML of inscription data, no eval, no loading content from
//    arbitrary URLs. The bridge checks the content-type and enforces the
//    size cap server-side; this module checks both again client-side.
//  - Every inscription shown is a PROTECTED UTXO (isProtected() is always
//    true by construction). The view never offers to send an inscription
//    as ordinary funds — the only sanctioned move is buildRuneSplitTx,
//    and buildSignedTx refuses protected inputs (core.js).
//
// DATA SHAPE — the bridge's POST /api/inscriptions returns normalized
// entries (see parseInscriptionEntry); the bridge itself parses ord's raw
// /inscription/<id> JSON with parseInscriptionMeta (one parser, both sides).
// If ord is unreachable the bridge answers {connected:false, reason} and
// this module passes that through honestly — never an invented list.

export const MAX_PREVIEW_BYTES = 1_000_000; // 1 MB cap on proxied preview content
export const MAX_ADDRESSES = 500; // mirrors the bridge's addresses cap (RTW-04)

// Canonical ord inscription id: 64 lowercase hex chars, 'i', index.
export const INSCRIPTION_ID_RE = /^[0-9a-f]{64}i\d+$/;

export function validateInscriptionId(id) {
  if (typeof id !== 'string' || !INSCRIPTION_ID_RE.test(id)) {
    throw new Error('invalid inscription id: ' + String(id));
  }
  return id;
}

// Bare media type, e.g. "text/plain;charset=utf-8" -> "text/plain".
export function bareContentType(contentType) {
  if (typeof contentType !== 'string') throw new Error('content type must be a string');
  const bare = contentType.split(';')[0].trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(bare)) {
    throw new Error('invalid content type: ' + String(contentType));
  }
  return bare;
}

// Preview policy. 'image' = <img> (no scripts can run from an <img>).
// 'html' = sandboxed <iframe sandbox=""> (SVG included — SVG can carry
// scripts, so it is never an <img>). 'text' = textContent in a <pre>.
// 'none' = metadata only, no preview (scripts, binaries, audio/video in v1).
export const PREVIEW_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
export const PREVIEW_HTML_TYPES = new Set(['image/svg+xml', 'text/html']);
export const PREVIEW_TEXT_TYPES = new Set(['text/plain']);

export function previewKind(contentType) {
  const bare = bareContentType(contentType);
  if (PREVIEW_IMAGE_TYPES.has(bare)) return 'image';
  if (PREVIEW_HTML_TYPES.has(bare)) return 'html';
  if (PREVIEW_TEXT_TYPES.has(bare)) return 'text';
  return 'none';
}

// --- ord raw JSON -> normalized entry (used by the bridge) ---

function requireNonNegInt(value, field) {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`inscription ${field} must be a non-negative integer, got: ${String(value)}`);
  }
  return value;
}

// ord's satpoint is "txid:vout:offset" — the outpoint is the first two parts.
export function outpointFromSatpoint(satpoint) {
  if (typeof satpoint !== 'string') throw new Error('satpoint must be a string');
  const parts = satpoint.split(':');
  if (parts.length !== 3 || !/^[0-9a-f]{64}$/.test(parts[0])
    || !/^\d+$/.test(parts[1]) || !/^\d+$/.test(parts[2])) {
    throw new Error('invalid satpoint: ' + satpoint);
  }
  return `${parts[0]}:${parts[1]}`;
}

export function parseInscriptionMeta(json) {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    throw new Error('inscription metadata must be a JSON object');
  }
  const id = validateInscriptionId(json.id);
  const contentType = bareContentType(json.content_type);
  const effectiveContentType = json.effective_content_type == null
    ? null
    : bareContentType(json.effective_content_type);
  const contentLength = requireNonNegInt(json.content_length, 'content_length');
  const height = requireNonNegInt(json.height, 'height');
  if (typeof json.address !== 'string' || json.address.length === 0 || json.address.length > 128) {
    throw new Error('inscription address must be a non-empty string (max 128 chars)');
  }
  const outpoint = outpointFromSatpoint(json.satpoint);
  const valueSat = requireNonNegInt(json.value, 'value');
  const number = requireNonNegInt(json.number, 'number');
  const rune = json.rune == null ? null : String(json.rune);
  return parseInscriptionEntry({
    id, contentType, effectiveContentType, contentLength, height,
    address: json.address, outpoint, valueSat, number, rune,
  });
}

// --- normalized bridge entry -> validated entry (used by the app) ---

export function parseInscriptionEntry(entry) {
  if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
    throw new Error('inscription entry must be an object');
  }
  const id = validateInscriptionId(entry.id);
  const contentType = bareContentType(entry.contentType);
  const effectiveContentType = entry.effectiveContentType == null
    ? null
    : bareContentType(entry.effectiveContentType);
  const contentLength = requireNonNegInt(entry.contentLength, 'contentLength');
  // NOTE: no size cap here — a large inscription is still a real holding
  // and must LIST. The 1 MB cap is enforced at content-fetch time only
  // (fetchInscriptionContent + the bridge's /api/inscription-content).
  const height = requireNonNegInt(entry.height, 'height');
  if (typeof entry.address !== 'string' || entry.address.length === 0 || entry.address.length > 128) {
    throw new Error('inscription address must be a non-empty string (max 128 chars)');
  }
  if (typeof entry.outpoint !== 'string' || !/^[0-9a-f]{64}:\d+$/.test(entry.outpoint)) {
    throw new Error('invalid inscription outpoint: ' + String(entry.outpoint));
  }
  const valueSat = requireNonNegInt(entry.valueSat, 'valueSat');
  const number = requireNonNegInt(entry.number, 'number');
  const rune = entry.rune == null ? null : String(entry.rune);
  return { id, contentType, effectiveContentType, contentLength, height, address: entry.address, outpoint: entry.outpoint, valueSat, number, rune };
}

// The content-type the preview decision uses: ord's verified effective
// type when the bridge has one, else the declared type.
export function previewContentType(entry) {
  return entry.effectiveContentType || entry.contentType;
}

// Every inscription in the view is a protected UTXO, by construction.
// There is no "unprotected inscription" state in this module.
export function isProtected(/* entry */) {
  return true;
}

// --- bridge request / response handling (app side) ---

export function inscriptionsRequestBody(addresses) {
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error('addresses must be a non-empty array');
  }
  if (addresses.length > MAX_ADDRESSES) {
    throw new Error(`addresses array too large (max ${MAX_ADDRESSES})`);
  }
  for (const a of addresses) {
    if (typeof a !== 'string' || a.length === 0) throw new Error('addresses must be strings');
  }
  return { chain: 'kat', addresses };
}

export function sortInscriptions(entries) {
  return [...entries].sort((a, b) =>
    (b.height - a.height) || (b.number - a.number) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

export function dedupeInscriptions(entries) {
  const seen = new Set();
  return entries.filter((e) => {
    if (seen.has(e.id)) return false;
    seen.add(e.id);
    return true;
  });
}

// bridgeCall(path, body) is the app's authed POST (token header, JSON).
// Returns {connected, reason, inscriptions} — connected:false passes
// through honestly; a connected:true payload with a bad shape throws.
export async function fetchInscriptions(bridgeCall, addresses) {
  const res = await bridgeCall('/api/inscriptions', inscriptionsRequestBody(addresses));
  if (res === null || typeof res !== 'object' || Array.isArray(res)) {
    throw new Error('malformed /api/inscriptions response: expected an object');
  }
  if (res.connected === false) {
    return { connected: false, reason: String(res.reason || 'ord index not connected'), inscriptions: [] };
  }
  if (res.connected !== true) {
    throw new Error('malformed /api/inscriptions response: connected must be true or false');
  }
  if (!Array.isArray(res.inscriptions)) {
    throw new Error('malformed /api/inscriptions response: inscriptions must be an array');
  }
  const parsed = dedupeInscriptions(res.inscriptions.map(parseInscriptionEntry));
  return { connected: true, reason: null, inscriptions: sortInscriptions(parsed) };
}

// --- proxied content (app side) ---

// Pure base64 decoder (no Buffer/atob dependency — works in browser + Node).
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
export function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    throw new Error('invalid base64 data');
  }
  const bytes = [];
  for (let i = 0; i < b64.length; i += 4) {
    const vals = [...b64.slice(i, i + 4)].map((c) => (c === '=' ? -1 : B64_ALPHABET.indexOf(c)));
    if (vals[0] < 0 || vals[1] < 0 || vals[2] < -1 || vals[3] < -1) throw new Error('invalid base64 data');
    if (vals[2] === -1 && vals[3] !== -1) throw new Error('invalid base64 padding');
    const n = (vals[0] << 18) | (vals[1] << 12) | ((vals[2] < 0 ? 0 : vals[2]) << 6) | (vals[3] < 0 ? 0 : vals[3]);
    bytes.push((n >> 16) & 0xff);
    if (vals[2] >= 0) bytes.push((n >> 8) & 0xff);
    if (vals[3] >= 0) bytes.push(n & 0xff);
  }
  return new Uint8Array(bytes);
}

export function decodeContentText(dataBase64, contentType) {
  const bytes = base64ToBytes(dataBase64);
  if (previewKind(contentType) !== 'text') {
    throw new Error('decodeContentText is only for text/plain content, got: ' + String(contentType));
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

// bridgeCall(path, body) is the app's authed POST. The bridge returns
// {contentType, contentLength, dataBase64} — the app checks the size and
// the decoded length against the declared length, so a lying bridge (or a
// truncated response) cannot smuggle oversized or mismatched content in.
export async function fetchInscriptionContent(bridgeCall, id) {
  validateInscriptionId(id);
  const res = await bridgeCall('/api/inscription-content', { id });
  if (res === null || typeof res !== 'object' || Array.isArray(res)) {
    throw new Error('malformed /api/inscription-content response: expected an object');
  }
  const contentType = bareContentType(res.contentType);
  const contentLength = requireNonNegInt(res.contentLength, 'contentLength');
  if (contentLength > MAX_PREVIEW_BYTES) {
    throw new Error(`inscription content too large to preview (${contentLength} bytes, max ${MAX_PREVIEW_BYTES})`);
  }
  const bytes = base64ToBytes(res.dataBase64);
  if (bytes.length !== contentLength) {
    throw new Error(`inscription content length mismatch: declared ${contentLength} bytes, decoded ${bytes.length}`);
  }
  return { id, contentType, contentLength, dataBase64: res.dataBase64, bytes };
}
