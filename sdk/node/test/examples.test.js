// The examples run as documented, and fail the way they say: with the reason, on one line.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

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
