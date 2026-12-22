// Leave a .br and a .gz copy next to each text file of a frontend build, for
// rmail_common::static_files to serve. Part of `bun run build`, so the copies
// are packaged with the rest of dist/.
//
// Usage: bun precompress.mjs <dist directory>
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

const dist = process.argv[2];
if (!dist) throw new Error('usage: precompress.mjs <dist directory>');

let before = 0;
let after = 0;
for (const name of readdirSync(dist, { recursive: true })) {
  if (!/\.(html|js|css|svg)$/.test(name)) continue;
  const file = join(dist, name);
  const body = readFileSync(file);
  // Not worth a header (and another file) below this.
  if (body.length < 1024) continue;
  const brotli = brotliCompressSync(body, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: body.length } });
  const gzip = gzipSync(body, { level: 9 });
  if (brotli.length < body.length) writeFileSync(`${file}.br`, brotli);
  if (gzip.length < body.length) writeFileSync(`${file}.gz`, gzip);
  before += body.length;
  after += Math.min(brotli.length, body.length);
}
console.log(`precompressed ${Math.round(before / 1024)} kB of text to ${Math.round(after / 1024)} kB (brotli)`);
