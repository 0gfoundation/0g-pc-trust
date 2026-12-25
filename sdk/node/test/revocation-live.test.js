// A whole live check of a gateway whose CA lists, or does not list, its certificate. The
// evidence passes: no test can have a genuine quote for a certificate of its own, so
// gateway/record.js (V1-V6, tested by the vectors) is replaced for this file, which
// node --test runs in a process of its own. Everything else is the SDK's.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { registerHooks } from 'node:module';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sha256hex } from '../src/attest/x509.js';

const passing = "export const verifyRecord = async () => ({ outcome: 'pass', steps: Array(6).fill({ outcome: 'pass', detail: 'stub' }) });";
registerHooks({
  resolve: (specifier, context, next) =>
    specifier === './record.js' ? { url: `data:text/javascript,${encodeURIComponent(passing)}`, format: 'module', shortCircuit: true } : next(specifier, context),
});
const { GatewayNotAttested, GatewayVerifier, createGatewayFetch } = await import('../src/gateway/live.js');

test('GatewayVerifier: a certificate its CA revoked is refused, and so is one it cannot be asked about', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pcgv-crl-'));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const at = (f) => join(dir, f);
  let hits = 0;
  let status = 200;
  // What the CA's host answers directly, what the proxy does when asked to forward to it,
  // and whether it tunnels to it.
  const way = { proxy: 'crl', direct: 'blocked', tunnel: 'blocked' };
  const answer = (what, res) => {
    if (what === 'crl') return hits++, res.writeHead(status).end(readFileSync(at('ca.crl')));
    if (what === 'page') return res.writeHead(200).end('<html>Access to this site is restricted</html>');
    if (what === 'stale') return res.writeHead(200).end(readFileSync(at('stale.crl')));
    if (what === 'blocked') return res.writeHead(405).end();
    // 'silent': no answer at all
  };
  const crls = http.createServer((req, res) => answer(way.direct, res));
  await new Promise((r) => crls.listen(0, 'localhost', r));
  after(() => (crls.closeAllConnections(), crls.close()));
  const crlPort = crls.address().port;
  writeFileSync(at('ca.cnf'), `[ca]
default_ca = d
[d]
database = ${at('index.txt')}
default_md = sha256
default_crl_days = 9
crlnumber = ${at('crlnumber')}
crl_extensions = crl
[crl]
authorityKeyIdentifier = keyid
[req]
distinguished_name = dn
[dn]
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[leaf]
subjectAltName = DNS:localhost
crlDistributionPoints = URI:http://localhost:${crlPort}/ca.crl
`);
  writeFileSync(at('index.txt'), '');
  writeFileSync(at('crlnumber'), '01\n');
  const openssl = (...args) => execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'ignore'] });
  const req = ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-config', at('ca.cnf')];
  openssl(...req, '-subj', '/CN=Test CA', '-extensions', 'root', '-keyout', at('ca.key'), '-out', at('ca.pem'));
  openssl(...req, '-subj', '/CN=localhost', '-extensions', 'leaf', '-CA', at('ca.pem'), '-CAkey', at('ca.key'), '-keyout', at('leaf.key'), '-out', at('leaf.pem'));
  const ca = ['-config', at('ca.cnf'), '-keyfile', at('ca.key'), '-cert', at('ca.pem')];
  const gencrl = () => (openssl('ca', '-gencrl', ...ca, '-out', at('crl.pem')), openssl('crl', '-in', at('crl.pem'), '-outform', 'DER', '-out', at('ca.crl')));

  const cert = readFileSync(at('leaf.pem'));
  const files = { 'cert-localhost.pem': Buffer.concat([cert, readFileSync(at('ca.pem'))]), 'quote.json': Buffer.from('{}') };
  files['sha256sum.txt'] = Buffer.from(`${sha256hex(files['cert-localhost.pem'])}  cert-localhost.pem\n`);
  let posts = 0;
  const gw = https.createServer({ cert, key: readFileSync(at('leaf.key')) }, (r, res) => {
    if (r.method === 'POST') posts++;
    const f = files[r.url.replace('/evidences/', '')];
    res.writeHead(f ? 200 : 404).end(f);
  });
  await new Promise((r) => gw.listen(0, 'localhost', r));
  after(() => (gw.closeAllConnections(), gw.close()));
  // https://localhost/ reaches the gateway through a tunnel to its port.
  const proxy = http.createServer((req, res) => {
    assert.equal(req.url, `http://localhost:${crlPort}/ca.crl`);
    answer(way.proxy, res);
  });
  let unanswered;
  proxy.on('connect', (r, client) => {
    const crl = r.url === `localhost:${crlPort}`;
    if (crl && way.tunnel === 'silent') return (unanswered = client.on('error', () => {}).resume());
    if (crl && way.tunnel === 'blocked') return client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    const up = net.connect(crl ? crlPort : gw.address().port, 'localhost', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      up.pipe(client).pipe(up);
    });
    for (const x of [up, client]) x.on('error', () => (up.destroy(), client.destroy()));
  });
  await new Promise((r) => proxy.listen(0, 'localhost', r));
  after(() => (proxy.closeAllConnections(), proxy.close()));

  const caPem = readFileSync(at('ca.pem'));
  const verifier = new GatewayVerifier({ env: 'staging', ca: caPem, proxy: `http://localhost:${proxy.address().port}`, timeoutMs: 5000 });
  const sha = sha256hex(new X509Certificate(cert).raw);
  const send = async () => {
    const gatewayFetch = createGatewayFetch({ domains: ['localhost'], verifier, ca: caPem });
    try {
      return (await gatewayFetch(`https://localhost:${gw.address().port}/v1/chat/completions`, { method: 'POST', body: 'secret prompt' })).status;
    } finally {
      await gatewayFetch.close();
    }
  };
  const refused = (status, why) => (e) => {
    assert.ok(e.cause instanceof GatewayNotAttested, String(e.cause));
    assert.equal(e.cause.result.status, status);
    assert.match(e.cause.message, why);
    return true;
  };
  // One that has run out.
  openssl('ca', '-gencrl', ...ca, '-crl_lastupdate', '20260101000000Z', '-crl_nextupdate', '20260110000000Z', '-out', at('stale.pem'));
  openssl('crl', '-in', at('stale.pem'), '-outform', 'DER', '-out', at('stale.crl'));
  gencrl();
  status = 503;
  await assert.rejects(send(), refused('attestation_incomplete', /whether its CA revoked it is not known: CRL not obtained from http:\/\/localhost.*: status 503/));
  assert.equal(posts, 0);

  // That verdict was not kept: once the CA answers, the certificate passes, and that is.
  status = 200;
  assert.equal(await send(), 404);
  assert.equal(posts, 1);
  assert.equal(await send(), 404);
  assert.equal(hits, 2, 'an attested verdict is reused');

  openssl('ca', '-revoke', at('leaf.pem'), '-crl_reason', 'keyCompromise', ...ca);
  gencrl();
  assert.equal((await verifier.verify('localhost', sha)).status, 'revoked');
  verifier.cache.clear(); // as after ttlMs
  await assert.rejects(send(), refused('revoked', /\(revoked\): revoked by the CA at .* \(keyCompromise\)$/));
  assert.equal(posts, 2, 'the refused request was not sent');

  // From the environment, where many networks set only HTTPS_PROXY.
  const url = `http://localhost:${proxy.address().port}`;
  const vars = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'no_proxy', 'NO_PROXY'];
  const had = Object.fromEntries(vars.map((k) => [k, process.env[k]]));
  try {
    const dead = 'http://localhost:1';
    for (const [set, viaProxy, direct, state] of [
      [{ HTTPS_PROXY: url }, 'crl', 'blocked', 'revoked'],
      [{ HTTPS_PROXY: url }, 'crl', 'silent', 'revoked'],
      [{ HTTPS_PROXY: url }, 'blocked', 'crl', 'revoked'], // a proxy that only tunnels, http let out directly
      [{ HTTPS_PROXY: url }, 'silent', 'crl', 'revoked'],
      [{ HTTPS_PROXY: url }, 'blocked', 'blocked', 'unknown'],
      [{ HTTPS_PROXY: url, HTTP_PROXY: dead }, 'crl', 'crl', 'unknown'], // the one set for http is the one used
      [{ HTTPS_PROXY: url, HTTP_PROXY: '' }, 'crl', 'blocked', 'unknown'], // set to none
      [{ HTTPS_PROXY: url, NO_PROXY: `localhost:${crlPort}` }, 'crl', 'blocked', 'unknown'],
      [{ HTTPS_PROXY: url, NO_PROXY: `localhost:${crlPort}` }, 'blocked', 'crl', 'revoked'],
    ]) {
      for (const k of vars) delete process.env[k];
      Object.assign(process.env, set);
      Object.assign(way, { proxy: viaProxy, direct });
      const r = await new GatewayVerifier({ env: 'staging', ca: caPem, proxy: 'env', timeoutMs: 1000 }).verify('localhost', sha);
      assert.equal(r.revocation?.state, state, JSON.stringify([set, viaProxy, direct, r.error, r.revocation]));
    }
    // A proxy that answers 200 with something else, or only tunnels, and http let out or not.
    for (const [set, viaProxy, tunnel, direct, state] of [
      [{ HTTPS_PROXY: url }, 'page', 'blocked', 'crl', 'revoked'],
      [{ HTTPS_PROXY: url }, 'stale', 'blocked', 'crl', 'revoked'],
      [{ HTTPS_PROXY: url }, 'blocked', 'open', 'crl', 'revoked'],
      [{ HTTP_PROXY: url, HTTPS_PROXY: url }, 'blocked', 'open', 'crl', 'revoked'],
      [{ HTTP_PROXY: url, HTTPS_PROXY: url }, 'page', 'blocked', 'crl', 'unknown'], // HTTP_PROXY is not gone around
    ]) {
      for (const k of vars) delete process.env[k];
      Object.assign(process.env, set);
      Object.assign(way, { proxy: viaProxy, tunnel, direct });
      const r = await new GatewayVerifier({ env: 'staging', ca: caPem, proxy: 'env', timeoutMs: 1000 }).verify('localhost', sha);
      assert.equal(r.revocation?.state, state, JSON.stringify([set, viaProxy, tunnel, direct, r.error, r.revocation]));
    }
    // A proxy given as such is not gone around, but is asked to tunnel where it does not forward.
    for (const [viaProxy, tunnel, state] of [['blocked', 'blocked', 'unknown'], ['page', 'blocked', 'unknown'], ['blocked', 'open', 'revoked'], ['page', 'open', 'revoked']]) {
      Object.assign(way, { proxy: viaProxy, tunnel, direct: 'crl' });
      for (const p of [url, { uri: url, proxyTunnel: true }]) {
        const r = await new GatewayVerifier({ env: 'staging', ca: caPem, proxy: p, timeoutMs: 1000 }).verify('localhost', sha);
        assert.equal(r.revocation?.state, state, JSON.stringify([viaProxy, tunnel, r.error, r.revocation]));
      }
    }
    // A CONNECT the proxy does not answer is given up, not left open for minutes.
    Object.assign(way, { proxy: 'blocked', tunnel: 'silent' });
    assert.equal((await new GatewayVerifier({ env: 'staging', ca: caPem, proxy: url, timeoutMs: 500 }).verify('localhost', sha)).revocation.state, 'unknown');
    if (!unanswered.readableEnded) await once(unanswered, 'end', { signal: AbortSignal.timeout(1000) });
    way.tunnel = 'blocked';
  } finally {
    for (const k of vars) had[k] === undefined ? delete process.env[k] : (process.env[k] = had[k]);
  }

  // A CA that does not answer is what the refusal names, well within a connect timeout.
  Object.assign(way, { proxy: 'silent', direct: 'silent' });
  verifier.o.timeoutMs = 30_000; // its default
  await assert.rejects(verifier.ensure('localhost', sha, { timeoutMs: 5000 }), (e) => {
    assert.ok(e instanceof GatewayNotAttested, e.message);
    assert.match(e.message, /CRL not obtained from http:.*: Proxy response \(403\).*; then timed out$/);
    return true;
  });

  Object.assign(way, { proxy: 'crl', direct: 'blocked' });
  // A `ca` in a form Node's TLS takes and this check does not read: not a crash.
  const trusted = String(caPem).replaceAll(' CERTIFICATE-----', ' X509 CERTIFICATE-----');
  const other = new GatewayVerifier({ env: 'staging', ca: [trusted], proxy: `http://localhost:${proxy.address().port}`, timeoutMs: 5000 });
  const r = await other.verify('localhost', sha);
  assert.equal(r.status, 'attestation_incomplete');
  assert.match(r.revocation.detail, /does not chain to a trusted CA/);
});
