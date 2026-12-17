// Runs 0g-pc-e2ee protocol/testdata/gateway-evidence (GATEWAY-EVIDENCE.md §9) through
// the Node verifier, offline, with the real DCAP verifier and each record's own
// collateral: the same vectors its client/evidence TestGatewayEvidenceVectors runs.
// test/e2ee.js says where the checkout comes from.
//
// ONE DEVIATION, test-only: the Sigstore timestamp (§5.4) is not cryptographically
// verified here. unverifiedTimestamp below accepts a bundle whose messageDigest is
// SHA-256(quote.json) and reads its integratedTime. That exercises every rule this
// prototype implements around timestamps (which file counts, which is earliest, a
// timestamp over another quote not counting), not the Sigstore chain itself. The
// live check does not use timestamps: it evaluates the quote against collateral
// fetched now.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { verifyArchivedCert } from '../src/gateway/archive.js';
import { STEPS } from '../src/gateway/record.js';
import { DirStore, MapStore } from '../src/gateway/store.js';
import { ReleaseList } from '../src/gateway/releases.js';
import { iso } from '../src/attest/dcap.js';
import { VECTORS, content, skipWithoutE2ee } from './e2ee.js';
import { cases, vectorFiles } from './evidence-cases.js';

export function unverifiedTimestamp(digest, bundle) {
  const b = JSON.parse(bundle.toString('utf8'));
  const md = b?.messageSignature?.messageDigest;
  if (md?.algorithm !== 'SHA2_256' || !Buffer.from(md.digest, 'base64').equals(digest)) {
    throw new Error('the bundle is not over this quote.json');
  }
  const t = Number(b.verificationMaterial?.tlogEntries?.[0]?.integratedTime);
  if (!Number.isFinite(t)) throw new Error('no integratedTime');
  return { time: t, signer: 'UNVERIFIED (test stub)' };
}

export function vectorInput(v) {
  const files = new Map();
  for (const r of v.records || []) {
    for (const [p, val] of Object.entries(r.files)) files.set(`${r.dir.cert_sha256}/${r.dir.quote_sha256}/${p}`, content(val));
  }
  for (const [h, val] of Object.entries(v.app_compose || {})) files.set(`app-compose/${h}.json`, content(val));
  const cfg = {
    verifyTimestamp: unverifiedTimestamp,
    releases: v.approval.releases.map((r) => ({ label: r.tag, content: content(r.docker_compose_release_yml) })),
    osImages: v.approval.os_images,
  };
  return { store: new MapStore(files), cfg };
}

if (skipWithoutE2ee) test('gateway-evidence vectors', { skip: skipWithoutE2ee }, () => {});

for (const f of skipWithoutE2ee ? [] : readdirSync(VECTORS).filter((n) => n.endsWith('.json')).sort()) {
  const v = JSON.parse(readFileSync(join(VECTORS, f), 'utf8'));
  test(v.name, { skip: v.online && 'online vector' }, async () => {
    const { store, cfg } = vectorInput(v);
    const res = await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg);
    const detail = res.records.map((r) => r.steps.map((s, i) => `${STEPS[i]} ${s.outcome}: ${s.detail}`).join('\n')).join('\n--\n');
    assert.equal(res.status, v.expect.status, detail);
    const wantRecords = v.expect.records || [];
    assert.equal(res.records.length, wantRecords.length);
    wantRecords.forEach((want, i) => {
      const dir = v.records[i].dir;
      const got = res.records.find((r) => r.certSha256 === dir.cert_sha256 && r.quoteSha256 === dir.quote_sha256);
      assert.ok(got, `record ${i} not verified`);
      assert.equal(got.outcome, want.outcome, detail);
      STEPS.forEach((name, k) => assert.equal(got.steps[k].outcome, want.steps[name], `record ${i} ${name}: ${got.steps[k].detail}`));
      const check = (field, g, w) => w && assert.equal(g, w, `record ${i} ${field}`);
      check('compose_hash', got.composeHash, want.compose_hash);
      check('release', got.release, want.release);
      check('os_image', got.osImage, want.os_image);
      if (want.dcap_time) check('dcap_time', iso(got.dcapTime), want.dcap_time);
      if (want.timestamp) check('timestamp', iso(got.timestamp), want.timestamp);
      if (want.mr_config_version) assert.equal(got.mrConfigVersion, want.mr_config_version);
    });
  });
}

// 0g-pc-e2ee client/evidence TestArchiveNamesTheCVM: the CVM's identity, from the
// replayed log.
for (const [vector, appId, instanceId] of [
  ['positive-staging-side-b.json', '62bf10ab42d908e263d7b291927932ac02813908', 'c5dbd4a35b636065944983b73b93de6b175409ea'],
  ['positive-staging-side-c.json', 'fd91232bc71f507da914e8fce70b9c7e3d291cd0', '6eda4d855e1d9e299d714ce0f02a70509b5fa7b4'],
  ['v5-event-log-edited.json', undefined, undefined],
]) {
  test(`names the CVM: ${vector}`, { skip: skipWithoutE2ee }, async () => {
    const v = JSON.parse(readFileSync(join(VECTORS, vector), 'utf8'));
    const { store, cfg } = vectorInput(v);
    const r = (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records[0];
    assert.equal(r.appId, appId);
    assert.equal(r.instanceId, instanceId);
  });
}

// A long-running verifier keeps its release list (live.js). A compose released after
// the list was read must not be called unreleased: the list is read again first.
test('stand-in V6: a release newer than the kept list is found by reading the list again', { skip: skipWithoutE2ee }, async () => {
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-mainnet-side-b.json'), 'utf8'));
  const want = v.expect.records[0].release;
  const run = async (reloadReleases) => {
    const { store, cfg } = vectorInput(v);
    const full = cfg.releases;
    const stale = [...full.filter((r) => r.label !== want), { label: 'release-older', content: 'services: {}\n' }];
    Object.assign(cfg, { releases: undefined, loadReleases: async () => stale, reloadReleases: reloadReleases && (() => reloadReleases(full, stale)) });
    return (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records[0];
  };

  const found = await run(async (full) => full);
  assert.equal(found.steps[5].outcome, 'pass', found.steps[5].detail);
  assert.equal(found.release, want);

  const unreadable = await run(async () => {
    throw new Error('GitHub is down');
  });
  assert.equal(unreadable.steps[5].outcome, 'incomplete', unreadable.steps[5].detail);
  assert.match(unreadable.steps[5].detail, /GitHub is down/);

  // reloadReleases gives a list read since the check began: one without it is final.
  const sameList = await run(async (full, stale) => stale);
  assert.equal(sameList.steps[5].outcome, 'fail', sameList.steps[5].detail);

  const noReload = await run(undefined);
  assert.equal(noReload.steps[5].outcome, 'fail', 'without reloadReleases (archive mode) the list read is final');
});

// The same with the verifier's own ReleaseList: a list read before a check began is not
// grounds to call its compose unreleased, however the re-read went.
test('stand-in V6: a list read before the check, with no newer one to be had, gives incomplete, not fail', { skip: skipWithoutE2ee }, async () => {
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-mainnet-side-b.json'), 'utf8'));
  const want = v.expect.records[0].release;
  const full = vectorInput(v).cfg.releases;
  const stale = [...full.filter((r) => r.label !== want), { label: 'release-older', content: 'services: {}\n' }];
  const gh = { t: 0, list: stale, down: false, reads: 0 };
  const list = new ReleaseList({
    refreshMs: 60_000,
    now: () => gh.t,
    fetch: async () => {
      gh.reads++;
      if (gh.down) throw new Error('GitHub is down');
      return gh.list;
    },
  });
  const check = async () => {
    const began = gh.t;
    const { store, cfg } = vectorInput(v);
    Object.assign(cfg, { releases: undefined, loadReleases: () => list.get(), reloadReleases: () => list.refresh(began) });
    return (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records[0].steps[5];
  };

  await list.get(); // read at 0, for another gateway; the release comes out after
  gh.list = full;
  gh.down = true;
  gh.t = 70_000; // A: reads again, and GitHub fails
  const a = await check();
  assert.equal(a.outcome, 'incomplete', a.detail);
  gh.t = 72_000; // B, 2 s later: no read allowed yet
  const b = await check();
  assert.equal(b.outcome, 'incomplete', b.detail);
  assert.match(b.detail, /may be older than its release, and no newer list is available: reading the list failed 2 s ago \(GitHub is down\); it is read again in 3 s/);

  gh.down = false;
  gh.t = 74_000; // C: GitHub is back, but a read is still not allowed
  assert.equal((await check()).outcome, 'incomplete');
  gh.t = 75_000; // D: read again, 5 s after the failure, and found
  const d = await check();
  assert.equal(d.outcome, 'pass', d.detail);
  assert.equal(gh.reads, 3);

  // A compose in no release of a list read since the check began: fail.
  const fresh = new ReleaseList({ refreshMs: 60_000, now: () => gh.t, fetch: async () => stale });
  const { store, cfg } = vectorInput(v);
  const began = (gh.t = 200_000);
  Object.assign(cfg, { releases: undefined, loadReleases: () => fresh.get(), reloadReleases: () => fresh.refresh(began) });
  const e = (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records[0].steps[5];
  assert.equal(e.outcome, 'fail', e.detail);
});

// A collateral or timestamp file that is listed but cannot be read is noted and passed
// over, as pcverify does; it does not fail the record.
test('an unreadable collateral or timestamp file is passed over', { skip: skipWithoutE2ee }, async () => {
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-staging-side-b.json'), 'utf8'));
  const { store, cfg } = vectorInput(v);
  const root = mkdtempSync(join(tmpdir(), 'pcgv-'));
  try {
    for (const [p, b] of store.files) {
      mkdirSync(dirname(join(root, p)), { recursive: true });
      writeFileSync(join(root, p), b);
    }
    const d = join(root, v.records[0].dir.cert_sha256, v.records[0].dir.quote_sha256);
    const [cap] = readdirSync(join(d, 'collateral'));
    const [stamp] = readdirSync(join(d, 'timestamps'));
    const v2 = async () => (await verifyArchivedCert(new DirStore(root), v.domain, v.cert_sha256, cfg)).records[0].steps[1];

    // Another, unreadable file next to each readable one: the readable one decides.
    symlinkSync(join(root, 'nowhere'), join(d, 'collateral/00000000T000000Z.json'));
    symlinkSync(join(root, 'nowhere'), join(d, 'timestamps/00000000T000000Z.sigstore.json'));
    let s = await v2();
    assert.equal(s.outcome, 'pass', s.detail);

    // Only the unreadable timestamp: V2 runs, without a time for the quote.
    unlinkSync(join(d, 'timestamps', stamp));
    s = await v2();
    assert.equal(s.outcome, 'incomplete', s.detail);
    assert.match(s.detail, /00000000T000000Z\.sigstore\.json: could not be read/);

    // Only the unreadable capture: incomplete, not fail.
    unlinkSync(join(d, 'collateral', cap));
    s = await v2();
    assert.equal(s.outcome, 'incomplete', s.detail);
    assert.equal(s.detail, '00000000T000000Z.json: could not be read');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// A link in the archive is not a directory: pcverify reads the tree through os.DirFS,
// whose entries report a symlink as a symlink, so a linked record directory is not a
// record. Here the link points at a real record, which would otherwise be counted twice.
test('a linked record directory is not a record', { skip: skipWithoutE2ee }, async () => {
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-staging-side-b.json'), 'utf8'));
  const { store, cfg } = vectorInput(v);
  const root = mkdtempSync(join(tmpdir(), 'pcgv-'));
  try {
    for (const [p, b] of store.files) {
      mkdirSync(dirname(join(root, p)), { recursive: true });
      writeFileSync(join(root, p), b);
    }
    const cert = join(root, v.records[0].dir.cert_sha256);
    symlinkSync(join(cert, v.records[0].dir.quote_sha256), join(cert, 'f'.repeat(64)), 'dir');
    const res = await verifyArchivedCert(new DirStore(root), v.domain, v.cert_sha256, cfg);
    assert.deepEqual(res.records.map((r) => r.quoteSha256), [v.records[0].dir.quote_sha256]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// pcverify's V1 fails a certificate file that holds a certificate that does not parse,
// any of them, before it compares the file with the manifest (archive.go,
// parseCertChain). The gateway writes that file, manifest and quote included.
test('V1 fails a certificate file whose intermediate does not parse', { skip: skipWithoutE2ee }, async () => {
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-staging-side-b.json'), 'utf8'));
  const { store, cfg } = vectorInput(v);
  const d = v.records[0].dir;
  const { pem, quoteJson } = vectorFiles();
  store.files.set(`${d.cert_sha256}/${d.quote_sha256}/bundle/cert-${v.domain}.pem`, cases(pem, quoteJson).get('cert_intermediate_truncated'));
  const [r] = (await verifyArchivedCert(store, v.domain, v.cert_sha256, cfg)).records;
  assert.equal(r.steps[0].outcome, 'fail', r.steps[0].detail);
  assert.match(r.steps[0].detail, new RegExp(`^cert-${v.domain.replaceAll('.', '\\.')}\\.pem: parse certificate 2: `));
});
