// The Node version package.json promises covers what the dependencies need: npm only
// warns about a dependency's engines, so a wrong promise surfaces as a runtime failure.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url)));
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));

// The lowest version a ">=X.Y.Z" range admits, as [X, Y, Z]; anything else is not a
// range this check understands.
function floor(range) {
  const m = /^>=\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(range.trim());
  assert.ok(m, `engines range ${JSON.stringify(range)} is not ">=X.Y.Z"`);
  return [1, 2, 3].map((i) => Number(m[i] ?? 0));
}
const atLeast = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

test('engines.node is at least every runtime dependency needs', () => {
  const ours = floor(pkg.engines.node);
  assert.deepEqual(floor(lock.packages[''].engines.node), ours, 'package-lock.json agrees with package.json');
  for (const [path, p] of Object.entries(lock.packages)) {
    if (!path || p.dev || !p.engines?.node) continue;
    assert.ok(atLeast(ours, floor(p.engines.node)) >= 0, `${path} needs node ${p.engines.node}; package.json promises ${pkg.engines.node}`);
  }
});
