// Build script for the KAT Wallet web app.
// Bundles app/app.js -> app/bundle.js (single IIFE for the browser).
// The tiny-secp256k1 WASM loader is intercepted and replaced with
// app/wasm-loader-shim.js (see that file for why); the .wasm bytes are
// inlined as a data: URL (NOT the `binary` loader — it emits
// Uint8Array.fromBase64, which this Node/jsdom and older browsers lack)
// so the bundle stays self-contained.
import * as esbuild from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url)) + '/..';

await esbuild.build({
  entryPoints: [path.join(root, 'app/app.js')],
  bundle: true,
  outfile: path.join(root, 'app/bundle.js'),
  format: 'iife',
  platform: 'browser',
  loader: { '.wasm': 'dataurl' },
  logLevel: 'info',
  plugins: [
    {
      name: 'kat-wasm-shim',
      setup(build) {
        build.onResolve({ filter: /wasm_loader\.js$/ }, (args) => ({
          path: path.join(root, 'app/wasm-loader-shim.js'),
        }));
      },
    },
  ],
});
console.log('bundle built: app/bundle.js');
