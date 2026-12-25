// Has the CA revoked the certificate (GATEWAY-EVIDENCE.md §6.4): the cases of
// sdk/testdata/revocation, for which pcverify's own conclusions are recorded, then what
// they leave out (the download's bounds) and what a verdict makes of the result.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import tls from 'node:tls';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import * as undici8 from 'undici';
import * as undici6 from 'undici6';
import * as undici7 from 'undici7';
import { checkRevocation, defaultRoots } from '../src/attest/crl.js';
import { fetchCollateral } from '../src/attest/dcap.js';
import { directFetch } from '../src/attest/fetch.js';
import { Rpc } from '../src/attest/registry.js';
import { GatewayNotAttested, liveStatus } from '../src/gateway/live.js';
import { fetchReleases } from '../src/gateway/releases.js';
import { vectorCapture } from './capture-cases.js';
import { REPO_ROOT, skipWithoutE2ee } from './e2ee.js';

const { now, cases } = JSON.parse(readFileSync(join(REPO_ROOT, 'sdk/testdata/revocation/cases.json'), 'utf8'));
const der = (b) => Buffer.from(b, 'base64');
const byName = (name) => cases.find((c) => c.name === name);

// Where this verifier is stricter than pcverify, in both SDKs. No public CA signs with SHA-1.
const DIVERGES = { 'signed with SHA1-RSA': { state: 'unknown' } };

function check(c, fetch, more) {
  return checkRevocation(c.chain.map(der), { roots: (c.roots ?? []).map((b) => new X509Certificate(der(b))), now: Date.parse(now), ways: [fetch], ...more });
}

for (const c of cases) {
  test(`revocation: ${c.name}`, async () => {
    const asked = [];
    const got = await check(c, async (url, init) => {
      asked.push(url);
      assert.equal(init.redirect, 'manual');
      return new Response(der(c.crl ?? ''), { status: c.status, headers: c.status === 302 ? { location: 'http://crl.example/elsewhere.crl' } : {} });
    });
    const { fetched, ...recorded } = c.want;
    const want = DIVERGES[c.name] ?? recorded;
    assert.equal(got.state, want.state, got.detail);
    assert.ok(got.detail);
    assert.equal(asked.length, fetched, 'requests made');
    if (c.name in DIVERGES) return;
    assert.equal(got.url, want.url);
    assert.equal(got.reason, want.reason);
    assert.equal(got.revokedAt, want.revoked_at);
    assert.equal(got.thisUpdate, want.this_update);
    assert.equal(got.nextUpdate, want.next_update);
  });
}

async function serve(handler) {
  const srv = http.createServer(handler);
  await new Promise((r) => srv.listen(0, 'localhost', r));
  after(() => (srv.closeAllConnections(), srv.close()));
  return srv.address().port;
}
const from = (port) => (url, init) => fetch(`http://localhost:${port}/`, init);

test('a CA that does not answer, or not in time, leaves the result unknown', async () => {
  const c = byName('not listed');
  const refused = await check(c, from(1));
  assert.equal(refused.state, 'unknown');
  assert.match(refused.detail, /CRL not obtained/);

  const port = await serve((req, res) => res.writeHead(200).write('0')); // and the rest never comes
  const t0 = performance.now();
  const stalled = await check(c, from(port), { timeoutMs: 200 });
  assert.equal(stalled.state, 'unknown', stalled.detail);
  assert.match(stalled.detail, /CRL not obtained/);
  assert.ok(performance.now() - t0 < 2000);
});

test('a slow connection has longer than a silent CA', async () => {
  const c = byName('not listed');
  const body = der(c.crl);
  const port = await serve((req, res) => {
    res.writeHead(200).write(body.subarray(0, 100));
    setTimeout(() => res.end(body.subarray(100)), 3300);
  });
  const got = await check(c, from(port));
  assert.equal(got.state, 'not_revoked', got.detail);
});

test('a way that does not get a CRL that decides leaves it to the next', async () => {
  const c = byName('listed, reason 1');
  const says = (body) => async () => new Response(body);
  const fails = async () => Promise.reject(new Error('refused'));
  const [good, stale, page] = [says(der(c.crl)), says(der(byName('stale').crl)), says('<html>blocked</html>')];
  for (const ways of [[page, good], [stale, good], [fails, page, stale, good], [good, page]]) {
    assert.equal((await check(c, null, { ways })).state, 'revoked');
  }
  const none = await check(c, null, { ways: [page, stale, fails, fails] });
  assert.equal(none.state, 'unknown');
  assert.match(none.detail, /^CRL does not parse: .*; CRL is stale: .*; CRL not obtained from http:\/\/crl\.example\/90\.crl: refused$/);
  const { nextUpdate } = await check(c, null, { ways: [stale] });
  for (const ways of [[page, stale], [stale, page]]) assert.equal((await check(c, null, { ways })).nextUpdate, nextUpdate);

  // One that does not answer, or answers and then stalls, does not hold up the next.
  const slow = from(await serve((req, res) => setTimeout(() => res.end(der(c.crl)), 200)));
  const silent = from(await serve(() => {}));
  const stalling = from(await serve((req, res) => res.writeHead(200).write('x')));
  const t0 = performance.now();
  const got = await Promise.all([check(c, null, { ways: [silent, slow] }), check(c, null, { ways: [stalling, slow], timeoutMs: 1000 })]);
  for (const r of got) assert.equal(r.state, 'revoked', r.detail);
  assert.ok(performance.now() - t0 < 1500);
});

test('a slow way has the whole time to answer, whatever other ways there are', async () => {
  const c = byName('listed, reason 1');
  const slow = from(await serve((req, res) => setTimeout(() => res.end(der(c.crl)), 1800)));
  const silent = from(await serve(() => {}));
  const fails = async () => Promise.reject(new Error('refused'));
  const got = await Promise.all([[slow, fails, fails], [slow, silent, silent], [silent, slow, fails], [silent, silent, slow]].map((ways) => check(c, null, { ways })));
  for (const r of got) assert.equal(r.state, 'revoked', r.detail);
  const t0 = performance.now();
  const none = await check(c, null, { ways: [silent, silent, silent] });
  assert.match(none.detail, /: timed out$/);
  assert.ok(performance.now() - t0 < 4000);
});

test('the next way is not asked while one that answers is being read', async () => {
  const c = byName('listed, reason 1');
  const body = der(c.crl);
  const slow = from(await serve((req, res) => {
    res.writeHead(200).write(body.subarray(0, 100));
    setTimeout(() => res.end(body.subarray(100)), 600);
  }));
  let asked = false;
  const next = async () => ((asked = true), Promise.reject(new Error('refused')));
  assert.equal((await check(c, null, { ways: [slow, next] })).state, 'revoked');
  assert.equal(asked, false);
});

test('once one way has decided, the others are ended', async () => {
  const c = byName('listed, reason 1');
  const ended = [];
  const waiting = (begin) => async (req, res) => (ended.push(once(res, 'close', { signal: AbortSignal.timeout(2000) })), begin(res));
  const silent = from(await serve(waiting(() => {})));
  const stalling = from(await serve(waiting((res) => res.writeHead(200).write('x'))));
  const good = async () => new Response(der(c.crl));
  for (const way of [silent, stalling]) assert.equal((await check(c, null, { ways: [way, good], timeoutMs: 1500 })).state, 'revoked');
  const t0 = performance.now();
  assert.equal((await Promise.all(ended)).length, 2);
  assert.ok(performance.now() - t0 < 500);
});

// Next.js 14 replaces globalThis.fetch with one that keeps what it read, on disk, whatever
// the method, and in places against cache: 'no-store'.
test("nothing is read with a replaced globalThis.fetch, whichever undici's global dispatcher is set", async () => {
  const c = byName('not listed');
  const native = globalThis.fetch;
  const legacy = Symbol.for('undici.globalDispatcher.1');
  const had = globalThis[legacy];
  let asked = 0;
  const port = await serve((req, res) => (asked++, res.writeHead(500).end()));
  const base = `http://localhost:${port}`;
  const reads = [
    () => new Rpc(base).chainId(),
    ...(skipWithoutE2ee ? [] : [() => fetchCollateral(vectorCapture().raw, { pccsUrl: base })]),
    () => directFetch(base).then((r) => assert.equal(r.status, 500)),
  ];
  try {
    globalThis.fetch = async () => assert.fail('globalThis.fetch was used');
    for (const read of reads) await read().catch((e) => assert.match(e.message, /HTTP 500/));
    assert.equal(asked, reads.length);
    assert.doesNotMatch((await checkRevocation(c.chain.map(der), { roots: c.roots.map((r) => new X509Certificate(der(r))), now: Date.parse(now) })).detail, /globalThis/);
    await assert.rejects(fetchReleases({ repo: 'x/y', timeoutMs: 1 }), (e) => !/globalThis/.test(e.message));

    // An application's undici 6 or 7 with a global dispatcher of its own: that is used.
    for (const [name, undici] of Object.entries({ undici6, undici7 })) {
      const used = [];
      class Its extends undici.Agent {
        dispatch(opts, handler) {
          used.push(opts.method);
          return super.dispatch(opts, handler);
        }
      }
      undici.setGlobalDispatcher(new Its());
      const zeros = Buffer.alloc(3 << 20);
      let sent = 0;
      let closed;
      const its = await serve(async (req, res) => {
        if (req.url === '/gzip') return res.writeHead(200, 'Fine', { 'content-encoding': 'gzip', 'x-a': 'é' }).end(gzipSync(zeros));
        if (req.url === '/echo') return req.pipe(res);
        if (req.url === '/moved') return res.writeHead(302, { location: '/echo' }).end();
        if (req.url === '/cut') return res.writeHead(200, { 'content-length': 9 }).write('x', () => res.destroy());
        if (req.url === '/silent') return (closed = once(res, 'close', { signal: AbortSignal.timeout(2000) }));
        while (!res.destroyed && sent < 64) if ((sent++, !res.write(zeros.subarray(0, 1 << 20)))) await Promise.race([once(res, 'drain'), once(res, 'close')]);
        res.end();
      });
      const at = (path, init) => directFetch(`http://localhost:${its}${path}`, init);
      const r = await at('/gzip');
      assert.deepEqual([r.status, r.statusText, r.headers.get('x-a')], [200, 'Fine', 'é'], name);
      assert.ok(Buffer.from(await r.arrayBuffer()).equals(zeros));
      assert.equal(await (await at('/echo', { method: 'POST', body: '{"id":1}' })).text(), '{"id":1}');
      assert.equal((await at('/moved', { redirect: 'manual' })).status, 302);
      await assert.rejects(at('/cut').then((r) => r.text()));
      await assert.rejects(at('/silent', { signal: AbortSignal.timeout(100) }), { name: 'TimeoutError' });
      await closed;
      const unread = await at('/endless');
      await new Promise((r) => setTimeout(r, 300));
      assert.ok(sent < 40, `${name}: ${sent} MB taken in, unread`); // what sockets hold, and no more
      await unread.body.cancel();
      sent = 0;
      const endless = await check(c, (url, init) => at('/endless', init));
      assert.match(endless.detail, /larger than/);
      assert.ok(sent < 64, `${name}: ${sent} MB sent`);
      assert.deepEqual(used, ['GET', 'POST', 'GET', 'GET', 'GET', 'GET', 'GET']);
    }
  } finally {
    globalThis.fetch = native;
    globalThis[legacy] = had;
  }
});

test('a CRL, or anything else read, does not come from a cache', async () => {
  const c = byName('not listed');
  let crl = der(c.crl);
  const seen = [];
  const port = await serve((req, res) => {
    seen.push(req.headers);
    // As Let's Encrypt serves its CRLs.
    const headers = { expires: new Date(Date.now() + 1800e3).toUTCString(), 'cache-control': 'stale-if-error=600', etag: `"${crl?.length}"` };
    crl ? res.writeHead(200, headers).end(crl) : res.writeHead(503).end();
  });
  const legacy = Symbol.for('undici.globalDispatcher.1');
  const had = globalThis[legacy];
  const own = undici8.getGlobalDispatcher();
  const through = (url, init) => directFetch(`http://localhost:${port}/`, init);
  try {
    for (const undici of [undici8, undici7]) {
      const cached = new undici.Agent().compose(undici.interceptors.cache());
      undici.setGlobalDispatcher(cached);
      crl = der(c.crl);
      for (let i = 0; i < 2; i++) assert.equal((await check(c, through)).state, 'not_revoked');
      crl = der(byName('listed, reason 1').crl);
      assert.equal((await check(c, through)).state, 'revoked');
      crl = null; // the CA fails: the copy does not stand in for it
      assert.equal((await check(c, through)).state, 'unknown');
    }
  } finally {
    undici8.setGlobalDispatcher(own);
    globalThis[legacy] = had;
  }
  // Nor from that of a proxy, which goes by the same headers; and those a caller sends stay.
  seen.length = 0;
  await check(c, from(port));
  await through('', { headers: { authorization: 'Bearer x' } });
  for (const h of seen) assert.deepEqual([h['cache-control'], h.pragma], ['no-cache, no-store', 'no-cache']);
  assert.deepEqual(seen.map((h) => h.authorization), [undefined, 'Bearer x']);
});

test('a CRL that does not end is not read to the end', async () => {
  const mb = Buffer.alloc(1 << 20);
  let sent = 0;
  const port = await serve((req, res) => {
    const more = () => {
      while (!res.destroyed && sent < 64 && (sent++, res.write(mb)));
      if (sent >= 64) res.end();
    };
    res.on('drain', more);
    more();
  });
  const got = await check(byName('not listed'), from(port));
  assert.equal(got.state, 'unknown');
  assert.match(got.detail, /larger than/);
  assert.ok(sent < 64, `${sent} MB sent`);
});

test('a certificate file full of certificates named like the CA is given up on', async () => {
  const c = byName("another key under the issuer's identifier before the real one");
  const [leaf, other, real] = c.chain;
  const t0 = performance.now();
  const got = await check({ ...c, chain: [leaf, ...Array(2000).fill(other), real] }, async () => new Response(der(byName('listed, reason 5').crl)));
  assert.equal(got.state, 'unknown');
  assert.match(got.detail, /does not chain/); // though the real one is there, after 2000 others
  assert.ok(performance.now() - t0 < 3000);
});

test('the default roots include Mozilla\'s', () => {
  assert.ok(defaultRoots().some((r) => r.subject.includes('ISRG Root X1')));
});

test('on Node 23.0 to 23.9, which has no tls.getCACertificates, Mozilla\'s roots still count', async () => {
  const had = tls.getCACertificates;
  tls.getCACertificates = undefined;
  try {
    const old = await import('../src/attest/crl.js?without-getCACertificates');
    assert.ok(old.defaultRoots().some((r) => r.subject.includes('ISRG Root X1')));
  } finally {
    tls.getCACertificates = had;
  }
});

test('roots that cannot be read leave the result unknown: nothing is thrown', async () => {
  const had = tls.getCACertificates;
  tls.getCACertificates = () => {
    throw new Error('no roots here');
  };
  try {
    const { checkRevocation: check } = await import('../src/attest/crl.js?failing-roots');
    const got = await check(byName('not listed').chain.map(der), { now: Date.parse(now) });
    assert.equal(got.state, 'unknown');
    assert.match(got.detail, /no roots here/);
  } finally {
    tls.getCACertificates = had;
  }
});

test('the verdict: only a certificate known not to be revoked is attested', () => {
  assert.equal(liveStatus('pass', { state: 'not_revoked' }), 'attested');
  assert.equal(liveStatus('pass', { state: 'revoked' }), 'revoked');
  for (const rc of [{ state: 'unknown' }, { state: 'expired' }, null, undefined]) assert.equal(liveStatus('pass', rc), 'attestation_incomplete');
  // Evidence that fails, or is not complete, is not made to look better or worse by the CA.
  for (const state of ['not_revoked', 'revoked', 'unknown']) {
    assert.equal(liveStatus('fail', { state }), 'attestation_failed');
    assert.equal(liveStatus('incomplete', { state }), 'attestation_incomplete');
  }
});

test('GatewayNotAttested says that the certificate is revoked, or why that is not known', () => {
  const steps = [{ outcome: 'pass', detail: 'ok' }];
  const revoked = new GatewayNotAttested('d', { certSha256: 'aa', status: 'revoked', steps, revocation: { state: 'revoked', detail: 'revoked by the CA at T (keyCompromise)' } });
  assert.match(revoked.message, /not attested \(revoked\): revoked by the CA at T \(keyCompromise\)$/);
  const unknown = new GatewayNotAttested('d', { certSha256: 'aa', status: 'attestation_incomplete', steps, revocation: { state: 'unknown', detail: 'CRL not obtained: x' } });
  assert.match(unknown.message, /whether its CA revoked it is not known: CRL not obtained: x$/);
});
