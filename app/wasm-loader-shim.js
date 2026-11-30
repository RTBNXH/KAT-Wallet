// Sync WASM loader shim for tiny-secp256k1 in the browser bundle.
//
// The stock browser loader (wasm_loader.browser.js) expects the bundler to
// hand it a synchronously instantiated WASM module; esbuild cannot do that,
// so this shim instantiates it directly. The .wasm bytes arrive as a data:
// URL (see build.mjs `dataurl` loader) and are decoded synchronously with
// atob — no Buffer needed here, because this module evaluates before app.js
// sets globalThis.Buffer. The module needs exactly one import —
// './rand.js' generateInt32 — mirrored from the library's own
// rand.browser.js (4 random bytes, big-endian, signed int32). It seeds the
// rust-secp256k1 context; Schnorr aux randomness is supplied explicitly by
// our signing code, so this only feeds context initialisation.
import wasmDataUrl from '../node_modules/tiny-secp256k1/lib/secp256k1.wasm';

const b64 = wasmDataUrl.split(',', 2)[1];
const bin = atob(b64);
const wasmBytes = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) wasmBytes[i] = bin.charCodeAt(i);

function generateInt32() {
  const array = new Uint8Array(4);
  crypto.getRandomValues(array);
  return (array[0] << 24) + (array[1] << 16) + (array[2] << 8) + array[3];
}

const instance = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {
  './rand.js': { generateInt32 },
});
export default instance.exports;
