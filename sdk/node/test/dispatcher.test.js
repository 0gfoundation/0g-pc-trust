// The verify-before-send property, against local TLS servers: a connection whose
// certificate is not attested carries no request byte, and the OpenAI client sees the
// refusal as a connection error. The verifier is stubbed here; the steps it runs are
// covered by vectors.test.js and registry.test.js.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { fetch, Agent, Pool, EnvHttpProxyAgent, Request, buildConnector, errors } from 'undici';
import OpenAI from 'openai';
import { createGatewayDispatcher, createGatewayFetch, verifiedConnect, verifiedFactory, GatewayVerifier, GatewayNotAttested, GatewayCheckTimeout } from '../src/gateway/live.js';
import { DOMAIN_ENVIRONMENTS } from '../src/gateway/domains.js';

// Two self-signed certificates for localhost, made per run (no key is checked in).
const tmp = mkdtempSync(join(tmpdir(), 'pcgv-'));
after(() => rmSync(tmp, { recursive: true, force: true }));
function selfSigned(name) {
  const [key, cert] = [join(tmp, `${name}.key`), join(tmp, `${name}.pem`)];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { cert: readFileSync(cert), key: readFileSync(key) };
}
const certSha = (pem) => createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const GOOD = selfSigned('good');
const BAD = selfSigned('bad');
const ca = [GOOD.cert, BAD.cert];

const COMPLETION = JSON.stringify({
  id: 'x', object: 'chat.completion', created: 0, model: 'm',
  choices: [{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'hi' } }],
});

// A TLS server that records every application byte it receives and answers any
// request with a chat completion (a request for /evidences/, with 404).
async function server(creds) {
  const s = tls.createServer(creds, (sock) => {
    sock.on('data', (d) => {
      s.received.push(d);
      if (d.includes('\r\n\r\n')) {
        if (d.includes(' /evidences/')) sock.write('HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
        else sock.write(`HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: ${COMPLETION.length}\r\nconnection: close\r\n\r\n${COMPLETION}`);
        sock.end();
      }
    });
    sock.on('error', () => {});
  });
  s.received = [];
  await new Promise((r) => s.listen(0, 'localhost', r));
  after(() => s.close());
  return { s, url: `https://localhost:${s.address().port}` };
}

function stubVerifier(allowed) {
  const calls = [];
  return {
    calls,
    async ensure(domain, sha) {
      calls.push([domain, sha]);
      if (sha !== allowed) throw new GatewayNotAttested(domain, { certSha256: sha, status: 'attestation_failed', steps: [{ outcome: 'fail', detail: 'stub' }] });
      return { status: 'attested' };
    },
  };
}

test('an attested certificate: the request goes through', async () => {
  const { s, url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  const res = await fetch(`${url}/v1/models`, { dispatcher });
  assert.equal(res.status, 200);
  await res.text();
  assert.deepEqual(verifier.calls, [['localhost', certSha(GOOD.cert)]]);
  assert.ok(s.received.length > 0);
  await dispatcher.close();
});

test('a certificate that is not attested: the connection carries no request byte', async () => {
  const { s, url } = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  await assert.rejects(fetch(`${url}/v1/chat/completions`, { dispatcher, method: 'POST', body: 'secret prompt' }), (e) => {
    assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(s.received).length, 0);
  await dispatcher.close();
});

test('a host that is not a configured gateway, or plain http: refused before connecting', async () => {
  const { s, url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['gateway.example'], verifier, ca });
  const cause = (re) => (e) => (assert.match(String(e.cause?.message), re), true);
  await assert.rejects(fetch(`${url}/`, { dispatcher }), cause(/not a configured gateway/));
  const plain = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  await assert.rejects(fetch(`http://localhost:${s.address().port}/`, { dispatcher: plain }), cause(/must be https/));
  assert.equal(verifier.calls.length, 0);
  await Promise.all([dispatcher.close(), plain.close()]);
});

test('the OpenAI client: works through the dispatcher, and reports a refusal as a connection error', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  const client = (url) => new OpenAI({ baseURL: `${url}/v1`, apiKey: 'sk-test', fetch, fetchOptions: { dispatcher }, maxRetries: 0 });

  const ok = await client(good.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(ok.choices[0].message.content, 'hi');

  await assert.rejects(client(bad.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'secret' }] }), (e) => {
    assert.equal(e.constructor.name, 'APIConnectionError');
    assert.ok(e.cause?.cause instanceof GatewayNotAttested || e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await dispatcher.close();
});

test('GatewayVerifier: one check per certificate, shared by concurrent callers, and only attested verdicts cached', async () => {
  const v = new GatewayVerifier({ env: 'staging' });
  let runs = 0;
  let verdict = 'attestation_failed';
  v.verify = async (domain, sha) => {
    runs++;
    await new Promise((r) => setTimeout(r, 10));
    const result = { domain, certSha256: sha, status: verdict, steps: [] };
    if (verdict === 'attested') v.cache.set(`${domain} ${sha}`, { result, until: Date.now() + 60_000 });
    return result;
  };
  await Promise.all([1, 2, 3].map(() => assert.rejects(v.ensure('d', 'aa'), GatewayNotAttested)));
  assert.equal(runs, 1);
  await assert.rejects(v.ensure('d', 'aa'), GatewayNotAttested);
  assert.equal(runs, 2, 'a failed verdict is checked again');
  verdict = 'attested';
  await v.ensure('d', 'aa');
  await v.ensure('d', 'aa');
  assert.equal(runs, 3, 'an attested verdict is reused');
  await v.ensure('d', 'bb').catch(() => {});
  assert.equal(runs, 4, 'another certificate is checked on its own');
});

test('GatewayVerifier: an option given as undefined keeps its default', () => {
  const v = new GatewayVerifier({ ttlMs: undefined, timeoutMs: undefined, releasesRefreshMs: undefined, env: undefined });
  assert.equal(v.o.ttlMs, 10 * 60_000);
  assert.equal(v.o.timeoutMs, 30_000);
  assert.equal(v.o.releasesRefreshMs, 60_000);
});

test('GatewayVerifier: an expired verdict is dropped, not kept', () => {
  const v = new GatewayVerifier({ env: 'staging' });
  v.cache.set('d aa', { result: { status: 'attested' }, until: Date.now() - 1 });
  assert.equal(v.cached('d', 'aa'), null);
  assert.equal(v.cache.has('d aa'), false);
});

test('domains are compared case-insensitively', async () => {
  const { url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['LocalHost'], verifier, ca });
  const res = await fetch(`${url}/v1/models`, { dispatcher });
  assert.equal(res.status, 200);
  await res.text();
  await dispatcher.close();

  const v = new GatewayVerifier({ env: 'staging' });
  const seen = [];
  v.verify = async (domain, sha) => (seen.push(domain), { domain, certSha256: sha, status: 'attested', steps: [] });
  await v.ensure('Router-API-Staging.0g.ai', 'aa');
  assert.deepEqual(seen, ['router-api-staging.0g.ai']);
});

// ---- the check keeps to the connect timeout ----

// undici's connect timeout ends with the TLS handshake; the check after it is given what
// is left of it, from the start of the connection.
function timingVerifier(allowed) {
  const v = stubVerifier(allowed);
  v.timeouts = [];
  const ensure = v.ensure;
  v.ensure = (domain, sha, { timeoutMs } = {}) => (v.timeouts.push(timeoutMs), ensure(domain, sha));
  return v;
}

test('the check is given what is left of the connect timeout, however the dispatcher is built', async () => {
  const { url } = await server(GOOD);
  const port = new URL(url).port;
  const { url: proxy } = await tunnelProxy();
  const verifier = timingVerifier(certSha(GOOD.cert));
  const get = async (dispatcher, u = url) => {
    const res = await fetch(`${u}/v1/models`, { dispatcher });
    await res.text();
    await dispatcher.close();
  };
  await get(createGatewayDispatcher({ domains: ['localhost'], verifier, ca, connectTimeout: 4000 }));
  await get(createGatewayDispatcher({ domains: ['localhost'], verifier, ca }));
  await get(createGatewayDispatcher({ domains: ['localhost'], verifier, ca, connectTimeout: 0 }));
  await get(createGatewayDispatcher({ domains: ['localhost'], verifier, ca, connectTimeout: 3000, proxy }), `https://localhost:${port}`);
  await get(new Agent({ connectTimeout: 2000, connect: { ca, maxCachedSessions: 0 }, factory: verifiedFactory({ domains: ['localhost'], verifier }) }));
  await get(new Pool(url, { connect: verifiedConnect({ ca, maxCachedSessions: 0, timeout: 5000 }, { domains: ['localhost'], verifier }) }));
  const own = buildConnector({ ca, maxCachedSessions: 0 });
  await get(new Pool(url, { connect: verifiedConnect(own, { domains: ['localhost'], verifier, connectTimeout: 6000 }) }));
  const [t4, t10, none, t3, t2, t5, t6] = verifier.timeouts;
  const near = (t, ms) => assert.ok(t > ms - 1000 && t <= ms, `${t} for a ${ms} ms connect timeout`);
  near(t4, 4000);
  near(t10, 10_000);
  assert.equal(none, undefined);
  near(t3, 3000);
  near(t2, 2000);
  near(t5, 5000);
  near(t6, 6000);
});

function slowVerifier(ms) {
  const v = new GatewayVerifier({ env: 'staging' });
  v.runs = 0;
  v.verify = async (domain, sha) => {
    v.runs++;
    await new Promise((r) => setTimeout(r, ms));
    const result = { domain, certSha256: sha, status: 'attested', steps: [] };
    v.cache.set(`${domain} ${sha}`, { result, until: Date.now() + 60_000 });
    return result;
  };
  return v;
}

test('a check slower than the connect timeout fails the request within it, sends nothing, and a retry uses its verdict', async () => {
  const { s, url } = await server(GOOD);
  const verifier = slowVerifier(1500);
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, connectTimeout: 500 });
  const t0 = performance.now();
  await assert.rejects(fetch(`${url}/v1/chat/completions`, { dispatcher, method: 'POST', body: 'secret prompt' }), (e) => {
    assert.ok(e.cause instanceof GatewayCheckTimeout, String(e.cause));
    assert.ok(e.cause instanceof errors.ConnectTimeoutError);
    assert.equal(e.cause.code, 'UND_ERR_CONNECT_TIMEOUT');
    return true;
  });
  const took = performance.now() - t0;
  assert.ok(took < 1200, `the request took ${took} ms with a 500 ms connect timeout`);
  assert.equal(Buffer.concat(s.received).length, 0);
  await new Promise((r) => setTimeout(r, 1500));
  const res = await fetch(`${url}/v1/models`, { dispatcher });
  assert.equal(res.status, 200);
  await res.text();
  assert.equal(verifier.runs, 1, 'the retry used the verdict of the check that went on');
  await dispatcher.close();
});

test('a handshake timeout of undici\'s own is not a GatewayCheckTimeout', () => {
  const plain = new errors.ConnectTimeoutError('Connect Timeout Error');
  assert.ok(!(plain instanceof GatewayCheckTimeout));
  assert.ok(plain instanceof errors.ConnectTimeoutError);
  const ours = new GatewayCheckTimeout('d', 5);
  assert.ok(ours instanceof GatewayCheckTimeout);
  assert.ok(ours instanceof errors.ConnectTimeoutError);
  assert.ok(ours instanceof Error);
  class Sub extends GatewayCheckTimeout {}
  assert.ok(new Sub('d', 5) instanceof GatewayCheckTimeout);
  assert.ok(!(ours instanceof Sub));
});

test('GatewayVerifier: a wait that times out leaves the check to the next caller', async () => {
  const v = slowVerifier(300);
  const t0 = performance.now();
  await assert.rejects(v.ensure('d', 'aa', { timeoutMs: 50 }), GatewayCheckTimeout);
  assert.ok(performance.now() - t0 < 250);
  assert.equal((await v.ensure('d', 'aa')).status, 'attested');
  assert.equal(v.runs, 1, 'the second call waited for the first one\'s check');
  await assert.rejects(slowVerifier(100).ensure('d', 'aa', { timeoutMs: -5 }), GatewayCheckTimeout);
});

// ---- your own dispatcher, and proxies ----

async function listen(srv) {
  await new Promise((r) => srv.listen(0, 'localhost', r));
  after(() => srv.close());
  return `http://localhost:${srv.address().port}`;
}

// An HTTP CONNECT proxy that only relays bytes: the TLS handshake inside is the client's.
// `to` sends every tunnel to that local port (so https://localhost/ reaches a test server).
async function tunnelProxy({ to } = {}) {
  const p = http.createServer((req, res) => res.writeHead(405).end());
  p.connects = [];
  p.on('connect', (req, client, head) => {
    p.connects.push(req.url);
    const i = req.url.lastIndexOf(':');
    const up = net.connect(to ?? Number(req.url.slice(i + 1)), req.url.slice(0, i), () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) up.write(head);
      up.pipe(client).pipe(up);
    });
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy());
  });
  return { p, url: await listen(p) };
}

// A proxy that opens TLS itself (a corporate TLS-inspection box) with its own
// certificate for the name, which the client's machine trusts (it is in `ca`).
async function interceptingProxy(creds) {
  const p = http.createServer((req, res) => res.writeHead(405).end());
  p.seen = [];
  p.on('connect', (req, client) => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    const inner = new tls.TLSSocket(client, { isServer: true, ...creds });
    inner.on('data', (d) => p.seen.push(d));
    inner.on('error', () => {});
    client.on('error', () => {});
  });
  return { p, url: await listen(p) };
}

test('domains default to the known gateway domains; an empty list is refused', async () => {
  const { url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ verifier, ca });
  await assert.rejects(fetch(`${url}/`, { dispatcher }), (e) => (assert.match(String(e.cause?.message), /localhost is not a configured gateway/), true));
  assert.equal(verifier.calls.length, 0);
  await dispatcher.close();
  assert.throws(() => createGatewayDispatcher({ domains: [], verifier }), /no gateway domains/);
  assert.throws(() => verifiedConnect(undefined, { domains: [], verifier }), /no gateway domains/);
  assert.ok(Object.keys(DOMAIN_ENVIRONMENTS).length >= 2);
});

test('verifiedConnect: the check in a Pool of your own', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const pool = (url) => new Pool(url, { connect: verifiedConnect({ ca }, { domains: ['localhost'], verifier }) });

  const ok = pool(good.url);
  const res = await fetch(`${good.url}/v1/models`, { dispatcher: ok });
  assert.equal(res.status, 200);
  await res.text();

  const no = pool(bad.url);
  await assert.rejects(fetch(`${bad.url}/v1/chat/completions`, { dispatcher: no, method: 'POST', body: 'secret prompt' }), (e) => e.cause instanceof GatewayNotAttested);
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await Promise.all([ok.close(), no.close()]);
});

test('through an HTTP CONNECT proxy: TLS still ends at the gateway, and is checked there', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const { p, url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy });

  const res = await fetch(`${good.url}/v1/models`, { dispatcher });
  assert.equal(res.status, 200);
  await res.text();
  assert.deepEqual(verifier.calls[0], ['localhost', certSha(GOOD.cert)], 'the certificate checked is the gateway\'s, through the tunnel');
  assert.ok(good.s.received.length > 0);

  await assert.rejects(fetch(`${bad.url}/v1/chat/completions`, { dispatcher, method: 'POST', body: 'secret prompt' }), (e) => e.cause instanceof GatewayNotAttested);
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  assert.deepEqual(p.connects, [`localhost:${good.s.address().port}`, `localhost:${bad.s.address().port}`]);
  await dispatcher.close();
});

test('through a TLS-intercepting proxy: refused, and neither the proxy nor the gateway sees the request', async () => {
  const good = await server(GOOD);
  const { p, url: proxy } = await interceptingProxy(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy });
  await assert.rejects(fetch(`${good.url}/v1/chat/completions`, { dispatcher, method: 'POST', body: 'secret prompt' }), (e) => e.cause instanceof GatewayNotAttested);
  assert.deepEqual(verifier.calls, [['localhost', certSha(BAD.cert)]], 'what is checked is the certificate the proxy presented');
  assert.equal(Buffer.concat(p.seen).length, 0);
  assert.equal(Buffer.concat(good.s.received).length, 0);
  await dispatcher.close();
});

test('verifiedFactory: an EnvHttpProxyAgent of your own, through the proxy and around it', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const { p, url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  const factory = verifiedFactory({ domains: ['localhost'], verifier });

  const proxied = new EnvHttpProxyAgent({ httpsProxy: proxy, noProxy: '', proxyTunnel: true, requestTls: { ca, maxCachedSessions: 0 }, factory });
  const res = await fetch(`${good.url}/v1/models`, { dispatcher: proxied });
  assert.equal(res.status, 200);
  await res.text();
  await assert.rejects(fetch(`${bad.url}/x`, { dispatcher: proxied, method: 'POST', body: 'secret' }), (e) => e.cause instanceof GatewayNotAttested);
  assert.equal(p.connects.length, 2);

  const direct = new EnvHttpProxyAgent({ httpsProxy: proxy, noProxy: 'localhost', proxyTunnel: true, requestTls: { ca, maxCachedSessions: 0 }, factory });
  await assert.rejects(fetch(`${bad.url}/x`, { dispatcher: direct, method: 'POST', body: 'secret' }), (e) => e.cause instanceof GatewayNotAttested);
  assert.equal(p.connects.length, 2, 'NO_PROXY: direct, and still checked');
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await Promise.all([proxied.close(), direct.close()]);
});

test('GatewayVerifier: reads the certificate, and fetches evidence, through the proxy', async () => {
  const good = await server(GOOD);
  const { p, url: proxy } = await tunnelProxy();
  for (const via of [undefined, proxy]) {
    const v = new GatewayVerifier({ env: 'staging', port: good.s.address().port, ca, proxy: via, timeoutMs: 5000 });
    const seen = [];
    v.verify = async (domain, sha) => (seen.push(sha), { domain, certSha256: sha, status: 'attested', steps: [] });
    await v.ensure('localhost');
    assert.deepEqual(seen, [certSha(GOOD.cert)], `the certificate, ${via ? 'through the proxy' : 'directly'}`);
  }
  assert.equal(p.connects.length, 1);
  assert.equal(Buffer.concat(good.s.received).length, 0, 'reading the certificate sends no request');

  // The evidence: https://localhost/evidences/… through the proxy, on connections that
  // present the certificate being checked.
  const relay = await tunnelProxy({ to: good.s.address().port });
  const v = new GatewayVerifier({ env: 'staging', ca, proxy: relay.url, timeoutMs: 5000 });
  const r = await v.verify('localhost', certSha(GOOD.cert));
  assert.equal(r.status, 'attestation_incomplete');
  assert.match(r.error, /GET \/evidences\/sha256sum.txt returned 404/);
  assert.deepEqual(relay.p.connects, ['localhost:443']);
  assert.match(Buffer.concat(good.s.received).toString(), /^GET \/evidences\/sha256sum.txt /);
});

test('through a proxy, plain http is refused too, not forwarded; SOCKS proxies are refused outright', async () => {
  const good = await server(GOOD);
  const { p, url: proxy } = await tunnelProxy();
  let forwarded = 0;
  p.on('request', () => forwarded++);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy });
  await assert.rejects(fetch(`http://localhost:${good.s.address().port}/x`, { dispatcher, method: 'POST', body: 'secret' }), (e) => (assert.match(String(e.cause?.message), /must be https/), true));
  assert.equal(forwarded, 0);
  assert.equal(p.connects.length, 0);
  await dispatcher.close();
  for (const bad of ['socks5://localhost:1080', { uri: 'socks://localhost:1080' }]) {
    assert.throws(() => createGatewayDispatcher({ verifier, proxy: bad }), /only an HTTP CONNECT proxy/);
    assert.throws(() => new GatewayVerifier({ env: 'staging', proxy: bad }), /only an HTTP CONNECT proxy/);
  }
});

test("proxy: 'env' reads HTTPS_PROXY and NO_PROXY", async (t) => {
  const good = await server(GOOD);
  const { p, url: proxy } = await tunnelProxy();
  const keys = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY'];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  t.after(() => keys.forEach((k) => (saved[k] === undefined ? delete process.env[k] : (process.env[k] = saved[k]))));
  keys.forEach((k) => delete process.env[k]);
  process.env.HTTPS_PROXY = proxy;
  const verifier = stubVerifier(certSha(GOOD.cert));
  const viaProxy = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy: 'env' });
  const res = await fetch(`${good.url}/v1/models`, { dispatcher: viaProxy });
  assert.equal(res.status, 200);
  await res.text();
  assert.equal(p.connects.length, 1);

  process.env.NO_PROXY = 'localhost';
  const around = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy: 'env' });
  const res2 = await fetch(`${good.url}/v1/models`, { dispatcher: around });
  assert.equal(res2.status, 200);
  await res2.text();
  assert.equal(p.connects.length, 1, 'NO_PROXY: direct');
  assert.equal(verifier.calls.length, 2, 'and checked');

  process.env.HTTPS_PROXY = 'socks5://localhost:1080';
  assert.throws(() => createGatewayDispatcher({ verifier, proxy: 'env' }), /only an HTTP CONNECT proxy/);
  await Promise.all([viaProxy.close(), around.close()]);
});

test('resumed TLS sessions: never ours; refused, not waved through, in a connector of your own', async () => {
  const good = await server(GOOD);
  const { url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  // Each response closes its connection, so every request makes a new one.
  for (const opts of [{}, { proxy }]) {
    const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, ...opts });
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${good.url}/v1/models`, { dispatcher: d });
      assert.equal(res.status, 200);
      await res.text();
    }
    await d.close();
  }
  assert.equal(verifier.calls.length, 4);

  const caching = new Pool(good.url, { connect: verifiedConnect(buildConnector({ ca, maxCachedSessions: 100 }), { domains: 'localhost', verifier }) });
  const first = await fetch(`${good.url}/v1/models`, { dispatcher: caching });
  await first.text();
  await assert.rejects(fetch(`${good.url}/v1/models`, { dispatcher: caching }), (e) => (assert.match(String(e.cause?.message), /resumed TLS session/), true));
  await caching.close();
});

test('the default verifier gets the dispatcher\'s ca and proxy', async () => {
  const good = await server(GOOD);
  const relay = await tunnelProxy({ to: good.s.address().port });
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], ca, proxy: relay.url });
  await assert.rejects(fetch('https://localhost/v1/models', { dispatcher }), (e) => {
    assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause));
    assert.match(e.cause.message, /evidence: GET \/evidences\/sha256sum.txt returned 404/);
    return true;
  });
  await dispatcher.close();
});

// Sets the proxy variables for one test, and puts them back after it.
function proxyEnv(t, vars) {
  const keys = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY'];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  t.after(() => keys.forEach((k) => (saved[k] === undefined ? delete process.env[k] : (process.env[k] = saved[k]))));
  keys.forEach((k) => delete process.env[k]);
  Object.assign(process.env, vars);
}

async function twice(url, dispatcher) {
  for (let i = 0; i < 2; i++) {
    const res = await fetch(`${url}/v1/models`, { dispatcher });
    assert.equal(res.status, 200);
    await res.text();
  }
}

test('options given alongside proxy cannot put a SOCKS proxy in its place', async (t) => {
  const good = await server(GOOD);
  const { p, url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  proxyEnv(t, {});
  assert.throws(() => createGatewayDispatcher({ verifier, proxy: 'env', httpsProxy: 'socks5://127.0.0.1:1' }), /only an HTTP CONNECT proxy/);
  const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, proxy, uri: 'socks5://127.0.0.1:1' });
  await twice(good.url, d);
  assert.equal(p.connects.length, 2, 'the proxy named in `proxy` is the one used');
  assert.equal(verifier.calls.length, 2);
  await d.close();
});

test('options given alongside proxy cannot turn TLS session resumption back on', async (t) => {
  const good = await server(GOOD);
  const { url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  proxyEnv(t, { HTTPS_PROXY: proxy });
  for (const opts of [
    { proxy: 'env', connect: { maxCachedSessions: 100 } },
    { proxy: 'env', requestTls: { maxCachedSessions: 100 } },
    { proxy, requestTls: { ca, maxCachedSessions: 100 } },
  ]) {
    const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, ...opts });
    await twice(good.url, d);
    await d.close();
  }
});

test("verifiedFactory keeps the Agent's own TLS options (tls), under the gateway's policy", async () => {
  const good = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const agent = new Agent({ factory: verifiedFactory({ domains: ['localhost'], verifier }), tls: { ca, maxCachedSessions: 100 } });
  await twice(good.url, agent);
  assert.equal(verifier.calls.length, 2, 'two full handshakes, both checked');
  await agent.close();
});

test('domains: null means the default, like leaving it out', async () => {
  const { url } = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const d = createGatewayDispatcher({ domains: null, verifier, ca });
  await assert.rejects(fetch(`${url}/`, { dispatcher: d }), (e) => (assert.match(String(e.cause?.message), /localhost is not a configured gateway/), true));
  await d.close();
});

test("proxy: 'env' judges the proxies undici would use, not every variable set", (t) => {
  const verifier = stubVerifier('x');
  // undici reads https_proxy first, and an empty one means no proxy.
  proxyEnv(t, { https_proxy: '', HTTPS_PROXY: 'socks5://127.0.0.1:1' });
  createGatewayDispatcher({ verifier, proxy: 'env' }).close();
  proxyEnv(t, { http_proxy: 'socks5://127.0.0.1:1' });
  assert.throws(() => createGatewayDispatcher({ verifier, proxy: 'env' }), /only an HTTP CONNECT proxy/);
});

test('without a proxy, a factory given alongside cannot route around the check: refused', async () => {
  const { s, url } = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  // A factory that ignores the connect it is handed would make connections the check never sees.
  const factory = (origin) => new Pool(origin, { connect: { ca } });
  for (const proxy of [undefined, 'http://127.0.0.1:9']) {
    assert.throws(() => createGatewayDispatcher({ domains: ['localhost'], verifier, ca, factory, proxy }), /factory cannot be given here/);
  }
  // And the dispatcher without it refuses the certificate, with no byte sent.
  const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  await assert.rejects(fetch(`${url}/v1/models`, { dispatcher: d }), (e) => (assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause)), true));
  assert.equal(Buffer.concat(s.received).length, 0);
  assert.equal(verifier.calls.length, 1);
  await d.close();
});

test('without a proxy, connect and tls given alongside are kept, under the gateway policy', async () => {
  const good = await server(GOOD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  // The trust roots only in connect, or only in tls: the handshake succeeds only if they are used.
  for (const opts of [{ connect: { ca, timeout: 5000 } }, { tls: { ca } }, { connect: { ca, maxCachedSessions: 100 } }, { tls: { ca, maxCachedSessions: 100 } }]) {
    verifier.calls.length = 0;
    const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ...opts });
    await twice(good.url, d);
    assert.equal(verifier.calls.length, 2, `${JSON.stringify(Object.keys(opts))}: two full handshakes, both checked`);
    await d.close();
  }
  // A connect function of your own is wrapped, not replaced.
  let used = 0;
  const own = buildConnector({ ca, maxCachedSessions: 0 });
  const d = createGatewayDispatcher({ domains: ['localhost'], verifier, connect: (o, cb) => (used++, own(o, cb)) });
  await twice(good.url, d);
  assert.equal(used, 2);
  await d.close();
});

// Node's own fetch runs on the undici Node bundles, which hands a dispatcher handlers of
// the older interface; an undici 8 dispatcher refuses those outright.
test("Node's own fetch: the check applies, directly and through a proxy", async () => {
  assert.notEqual(globalThis.fetch, fetch, "globalThis.fetch is Node's, not undici 8's");
  const good = await server(GOOD);
  const bad = await server(BAD);
  const { p, url: proxy } = await tunnelProxy();
  const verifier = stubVerifier(certSha(GOOD.cert));
  for (const opts of [{}, { proxy }]) {
    const d = createGatewayDispatcher({ domains: ['localhost'], verifier, ca, ...opts });
    const res = await globalThis.fetch(`${good.url}/v1/models`, { dispatcher: d });
    assert.equal(res.status, 200, JSON.stringify(opts));
    await res.text();
    await assert.rejects(globalThis.fetch(`${bad.url}/v1/chat/completions`, { dispatcher: d, method: 'POST', body: 'secret prompt' }), (e) => {
      assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause));
      return true;
    });
    await d.close();
  }
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  assert.equal(p.connects.length, 2);
});

test("the OpenAI client (v5 on) with its default fetch, which is Node's own", async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const dispatcher = createGatewayDispatcher({ domains: ['localhost'], verifier, ca });
  const client = (url) => new OpenAI({ baseURL: `${url}/v1`, apiKey: 'sk-test', fetchOptions: { dispatcher }, maxRetries: 0 });
  const ok = await client(good.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(ok.choices[0].message.content, 'hi');
  await assert.rejects(client(bad.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'secret' }] }), (e) => {
    assert.equal(e.constructor.name, 'APIConnectionError');
    assert.ok(e.cause?.cause instanceof GatewayNotAttested || e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await dispatcher.close();
});

// ---- createGatewayFetch ----

// An HTTPS server that reads the whole request and answers with what it got.
async function echoServer(creds) {
  const srv = https.createServer(creds, async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ method: req.method, url: req.url, header: req.headers['x-test'] ?? null, body }));
  });
  srv.received = 0;
  srv.on('secureConnection', (sock) => sock.on('data', (d) => (srv.received += d.length)));
  await new Promise((r) => srv.listen(0, 'localhost', r));
  after(() => srv.close());
  return { s: srv, url: `https://localhost:${srv.address().port}` };
}

// The OpenAI client v4 has no fetchOptions: it calls its fetch with (url, { method,
// headers, body, signal }) and nothing else, so a dispatcher never reaches it.
const v4Call = (f, url) => f(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-test': 'v4' }, body: '{"secret":1}', signal: new AbortController().signal });

test('createGatewayFetch: checked for a client that only calls fetch(url, init), as the OpenAI client v4 does', async () => {
  const good = await echoServer(GOOD);
  const bad = await echoServer(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const gf = createGatewayFetch({ domains: ['localhost'], verifier, ca });
  const res = await v4Call(gf, `${good.url}/v1/chat/completions`);
  assert.deepEqual(await res.json(), { method: 'POST', url: '/v1/chat/completions', header: 'v4', body: '{"secret":1}' });
  assert.ok(good.s.received > 0, 'the byte count counts'); // so that 0 below means something
  await assert.rejects(v4Call(gf, `${bad.url}/v1/chat/completions`), (e) => (assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause)), true));
  assert.equal(bad.s.received, 0);
  assert.equal(typeof gf.dispatcher.dispatch, 'function');
  await gf.close();
});

test('createGatewayFetch: a dispatcher given with a request cannot route around the check', async () => {
  const bad = await echoServer(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const gf = createGatewayFetch({ domains: ['localhost'], verifier, ca });
  const other = new Agent({ connect: { ca } });
  const direct = await fetch(`${bad.url}/`, { dispatcher: other }); // that dispatcher alone reaches it
  await direct.text();
  assert.ok(bad.s.received > 0);
  bad.s.received = 0;
  await assert.rejects(gf(`${bad.url}/v1/chat/completions`, { dispatcher: other, method: 'POST', body: 'secret prompt' }), (e) => (assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause)), true));
  assert.equal(bad.s.received, 0);
  await Promise.all([gf.close(), other.close()]);
});

test("createGatewayFetch: a Request, undici's or Node's own, is sent whole and checked", async () => {
  const good = await echoServer(GOOD);
  const bad = await echoServer(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const gf = createGatewayFetch({ domains: ['localhost'], verifier, ca });
  for (const R of [globalThis.Request, Request]) {
    const req = new R(`${good.url}/v1/chat/completions`, { method: 'POST', headers: { 'x-test': R.name }, body: 'prompt' });
    const res = await gf(req);
    assert.deepEqual(await res.json(), { method: 'POST', url: '/v1/chat/completions', header: R.name, body: 'prompt' });
    // init still overrides what the Request says, as in fetch
    const res2 = await gf(new R(`${good.url}/a`, { headers: { 'x-test': 'from request' } }), { headers: { 'x-test': 'from init' } });
    assert.equal((await res2.json()).header, 'from init');
    await assert.rejects(gf(new R(`${bad.url}/v1/chat/completions`, { method: 'POST', body: 'secret prompt' })), (e) => (assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause)), true));
  }
  assert.ok(good.s.received > 0);
  assert.equal(bad.s.received, 0);
  await gf.close();
});

test('the OpenAI client given createGatewayFetch: works, and reports a refusal as a connection error', async () => {
  const good = await server(GOOD);
  const bad = await server(BAD);
  const verifier = stubVerifier(certSha(GOOD.cert));
  const gf = createGatewayFetch({ domains: ['localhost'], verifier, ca });
  const client = (url) => new OpenAI({ baseURL: `${url}/v1`, apiKey: 'sk-test', fetch: gf, maxRetries: 0 });
  const ok = await client(good.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(ok.choices[0].message.content, 'hi');
  await assert.rejects(client(bad.url).chat.completions.create({ model: 'm', messages: [{ role: 'user', content: 'secret' }] }), (e) => {
    assert.equal(e.constructor.name, 'APIConnectionError');
    assert.ok(e.cause?.cause instanceof GatewayNotAttested || e.cause instanceof GatewayNotAttested, String(e.cause));
    return true;
  });
  assert.equal(Buffer.concat(bad.s.received).length, 0);
  await gf.close();
});
