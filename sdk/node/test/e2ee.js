// 0g-pc-e2ee, which two tests need: the gateway-evidence vectors
// (protocol/testdata/gateway-evidence) and the OS-image allowlist pcverify embeds
// (client/evidence/osimages.json). CI checks it out at the commit web.yml pins as
// PCVERIFY_REF, the pcverify whose conclusions the site shows, so the SDK is held to
// the same rules. Locally: PC_E2EE_DIR=<checkout> npm test, or check it out into .e2ee
// at the repository root.
//
// Without it those tests are skipped; under CI they fail instead. A vector suite
// that silently stops running is how two verifiers drift apart.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const E2EE_DIR = resolve(process.env.PC_E2EE_DIR || resolve(REPO_ROOT, '.e2ee'));
export const VECTORS = resolve(E2EE_DIR, 'protocol/testdata/gateway-evidence');

const missing = existsSync(VECTORS) ? '' : `no 0g-pc-e2ee checkout at ${E2EE_DIR}: set PC_E2EE_DIR (see sdk/node/README.md)`;
const ci = !['', '0', 'false'].includes(String(process.env.CI ?? '').toLowerCase());
if (missing && ci) throw new Error(missing);

// node:test's skip option for a test that reads 0g-pc-e2ee.
export const skipWithoutE2ee = missing || false;

/** A vector file's content: a blob by its digest, or base64. */
export function content(v) {
  if (v.startsWith('sha256:')) {
    const h = v.slice(7);
    const b = readFileSync(join(VECTORS, 'blobs', h));
    assert.equal(createHash('sha256').update(b).digest('hex'), h, `blob ${h} does not hash to its name`);
    return b;
  }
  return Buffer.from(v, 'base64');
}
