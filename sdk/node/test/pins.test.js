// The pinned copies under src/*/pins, and the domain list, must equal their sources:
// the SDK, the site and pcverify must judge by the same deployments, OS images and
// domains.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { REPO_ROOT, E2EE_DIR, skipWithoutE2ee } from './e2ee.js';
import { DOMAIN_ENVIRONMENTS } from '../src/gateway/domains.js';

const pin = (p) => readFileSync(new URL(`../src/${p}`, import.meta.url));

test('src/attest/pins/deployments.json equals contracts/deployments.json', () => {
  const want = readFileSync(resolve(REPO_ROOT, 'contracts/deployments.json'));
  assert.ok(pin('attest/pins/deployments.json').equals(want), 'differs: run npm run sync-pins');
});

test('src/dstack/pins/osimages.json equals 0g-pc-e2ee client/evidence/osimages.json', { skip: skipWithoutE2ee }, () => {
  const want = readFileSync(resolve(E2EE_DIR, 'client/evidence/osimages.json'));
  assert.ok(pin('dstack/pins/osimages.json').equals(want), 'differs: run npm run sync-pins');
});

test('DOMAIN_ENVIRONMENTS is web/src/lib/domains.json inverted', () => {
  const site = JSON.parse(readFileSync(resolve(REPO_ROOT, 'web/src/lib/domains.json'), 'utf8'));
  const inverted = Object.fromEntries(Object.entries(site).map(([env, domain]) => [domain, env]));
  assert.deepEqual(DOMAIN_ENVIRONMENTS, inverted);
});
