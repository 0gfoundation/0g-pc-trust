// The examples run as documented, and fail the way they say: with the reason, on one line.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { readFileSync, readdirSync } from 'node:fs';

const example = (name) => fileURLToPath(new URL(`../examples/${name}`, import.meta.url));

test('examples/proxy.mjs: a proxy that would bypass the check is refused with its reason, not a stack trace', () => {
  const r = spawnSync(process.execPath, [example('proxy.mjs')], {
    env: { ...process.env, PROXY: 'socks5://127.0.0.1:1080', ZG_API_KEY: 'x' },
    encoding: 'utf8',
    timeout: 30_000,
  });
  assert.equal(r.status, 1, r.stderr);
  assert.equal(r.stderr, 'proxy socks5:// is not supported: only an HTTP CONNECT proxy is (a SOCKS proxy would bypass the check)\n');
  assert.equal(r.stdout, '');
});

// The check runs only where the dispatcher is used, and the OpenAI client v4 has no
// fetchOptions (its default fetch, node-fetch, ignores a dispatcher). So every OpenAI
// client shown is given a fetch (createGatewayFetch), and none a dispatcher alone.
test('every OpenAI client in the examples, the README and the package header is given fetch, not fetchOptions', () => {
  const root = new URL('../', import.meta.url);
  const files = ['README.md', 'src/index.js', ...readdirSync(new URL('examples/', root)).map((f) => `examples/${f}`)];
  let clients = 0;
  for (const f of files) {
    const text = readFileSync(new URL(f, root), 'utf8');
    for (const m of text.matchAll(/new OpenAI\(\{([\s\S]*?)\}\)/g)) {
      clients++;
      const body = m[1].replace(/(^|\s)\/\/.*$/gm, '');
      assert.match(body, /(^|[\s{,])fetch\s*[,}:]|(^|[\s{,])fetch\s*$/, `${f}: an OpenAI client without a fetch`);
      assert.doesNotMatch(body, /fetchOptions/, `${f}: an OpenAI client given fetchOptions, which the OpenAI client v4 ignores`);
    }
  }
  assert.ok(clients >= 4, `${clients} OpenAI clients found`);
});
