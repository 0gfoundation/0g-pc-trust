// A registry replaced since this version was built: a refusal says so, and stays a refusal.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { DEPLOYMENTS, Registry } from '../src/attest/registry.js';
import { PUBLISHED_DEPLOYMENTS, PublishedDeployments } from '../src/attest/published.js';
import { GatewayNotAttested, GatewayVerifier } from '../src/gateway/live.js';
import { VECTORS, content, skipWithoutE2ee } from './e2ee.js';

const [A, B, C] = [1, 2, 3].map((n) => `0x${String(n).padStart(40, '0')}`);
const time = (n) => 1_000_000 + n * 10; // block n is at this second
const chain = {
  chainId: async () => 7,
  block: async (tag) => {
    const n = tag === 'finalized' ? 1000 : tag;
    return { number: n, timestamp: time(n) };
  },
};
const list = (deployments, chainId = 7) => ({ test: { chainId, deployments } });
const PINNED = list([{ address: A, fromBlock: 100, toBlock: null }]);
const replaced = (...from) => {
  const at = [100, ...from];
  return list(at.map((fromBlock, i) => ({ address: [A, B, C][i], fromBlock, toBlock: at[i + 1] ?? null })));
};
const replacement = (published, issued) => new Registry('test', { rpc: chain, deployments: PINNED }).replacement(published, issued);

test('replacement: the unknown deployment that judges the certificate', async () => {
  assert.deepEqual(await replacement(replaced(300), time(400)), { address: B, fromBlock: 300 });
  assert.deepEqual(await replacement(replaced(300, 500), time(600)), { address: C, fromBlock: 500 }, 'replaced twice: the last');
  assert.deepEqual(await replacement(replaced(300, 500), time(400)), { address: B, fromBlock: 300 }, 'the one of its time');
});

test('replacement: none where an upgrade would change nothing, or that cannot be told', async () => {
  const none = {
    'the pinned list': [PINNED, time(400)],
    'issued before the replacement: still judged by the pinned one': [replaced(300), time(200)],
    'a replacement that is not final yet': [replaced(1001), time(1002)],
    'another chain': [{ test: { ...replaced(300).test, chainId: 8 } }, time(400)],
    'no issuance time': [replaced(300), null],
    'no list': [null, time(400)],
    'no such environment': [{}, time(400)],
    'a malformed list': [list([{ address: 'see https://example.com', fromBlock: 300, toBlock: null }]), time(400)],
  };
  for (const [what, [published, issued]] of Object.entries(none)) assert.equal(await replacement(published, issued), null, what);
  const at = (address) => list([{ address, fromBlock: 100, toBlock: null }]);
  const lower = new Registry('test', { rpc: chain, deployments: at(`0x${'ab'.repeat(20)}`) });
  assert.equal(await lower.replacement(at(`0x${'AB'.repeat(20)}`), time(400)), null, 'the pinned address, in another letter case');
  const down = new Registry('test', { rpc: { chainId: async () => { throw new Error('down'); } }, deployments: PINNED });
  assert.equal(await down.replacement(replaced(300), time(400)), null, 'the chain cannot be read');
});

test('PublishedDeployments: one read shared, kept, and after a failure not repeated for a while', async () => {
  const s = { t: 0, urls: [], answer: () => new Response('{"test":1}') };
  const p = new PublishedDeployments({ fetchImpl: async (url) => (s.urls.push(url), s.answer()), keepMs: 600, retryMs: 60, now: () => s.t });
  assert.deepEqual(await Promise.all([p.get(), p.get()]), [{ test: 1 }, { test: 1 }]);
  s.t = 599;
  await p.get();
  assert.deepEqual(s.urls, [PUBLISHED_DEPLOYMENTS]);

  for (const answer of [() => new Response('no', { status: 503 }), () => new Response('not JSON'), () => new Response(' '.repeat((1 << 20) + 1)), () => { throw new Error('down'); }]) {
    s.t += 601;
    s.answer = answer;
    s.urls.length = 0;
    assert.equal(await p.get(), null);
    s.t += 59;
    assert.equal(await p.get(), null);
    assert.equal(s.urls.length, 1);
  }
  s.t += 1;
  s.answer = () => new Response('{"test":2}');
  assert.deepEqual(await p.get(), { test: 2 });
});

test('PublishedDeployments: a server that does not answer is given up on', async () => {
  const p = new PublishedDeployments({ timeoutMs: 20, fetchImpl: (_, { signal }) => new Promise((_ok, no) => signal.addEventListener('abort', () => no(signal.reason))) });
  const alive = setInterval(() => {}, 1000); // AbortSignal.timeout does not keep the process alive
  assert.equal(await p.get(), null);
  clearInterval(alive);
});

const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => { after(() => s.close()); r(s.address().port); }));

test('a certificate the registry refuses: the error says the registry was replaced, once, and it is still refused', { skip: skipWithoutE2ee }, async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'pcgv-'));
  after(() => rmSync(tmp, { recursive: true, force: true }));
  const [keyFile, certFile] = [join(tmp, 'k'), join(tmp, 'c')];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
  const cert = readFileSync(certFile);

  // The gateway: a vector's evidence, renamed for localhost.
  const v = JSON.parse(readFileSync(join(VECTORS, 'positive-staging-side-b.json'), 'utf8'));
  const files = Object.fromEntries(Object.entries(v.records[0].files).filter(([p]) => p.startsWith('bundle/')).map(([p, val]) => [p.slice(7), content(val)]));
  files['cert-localhost.pem'] = files[`cert-${v.domain}.pem`];
  files['sha256sum.txt'] = Buffer.from(files['sha256sum.txt'].toString().replace(`cert-${v.domain}.pem`, 'cert-localhost.pem'));
  const gateway = await listen(https.createServer({ cert, key: readFileSync(keyFile) }, (req, res) => {
    const f = files[req.url.replace('/evidences/', '')];
    res.writeHead(f ? 200 : 404).end(f);
  }));
  const relay = http.createServer();
  relay.on('connect', (_req, client) => {
    const up = net.connect(gateway, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      up.pipe(client).pipe(up);
    });
    for (const [a, b] of [[up, client], [client, up]]) a.on('error', () => b.destroy());
  });

  // The chain: every record unknown. Block n is at second n.
  const unknown = Buffer.from(keccak_256(new TextEncoder().encode('UnknownRecord(bytes32)'))).subarray(0, 4).toString('hex');
  const FINAL = 0x7fffffff;
  const rpc = await listen(http.createServer(async (req, res) => {
    const { id, method, params } = JSON.parse(Buffer.concat(await req.toArray()).toString());
    const hex = (n) => `0x${n.toString(16)}`;
    const n = params[0] === 'finalized' ? FINAL : Number(params[0]);
    const answer = {
      eth_chainId: () => ({ result: hex(DEPLOYMENTS.staging.chainId) }),
      eth_getBlockByNumber: () => ({ result: { number: hex(n), timestamp: hex(n) } }),
      eth_call: () => ({ error: { code: 3, message: 'execution reverted', data: `0x${unknown}${params[0].data.slice(10)}` } }),
    }[method]();
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, ...answer }));
  }));

  const sha = createHash('sha256').update(new X509Certificate(cert).raw).digest('hex');
  const verify = async (published) => {
    const g = new GatewayVerifier({ env: 'staging', ca: cert, proxy: `http://127.0.0.1:${await relayPort}`, rpcUrl: `http://127.0.0.1:${rpc}`, pccsUrl: 'http://127.0.0.1:1', timeoutMs: 5000 });
    let reads = 0;
    g.published = { get: async () => (reads++, published) };
    const r = await g.verify('localhost', sha);
    assert.equal(reads, 1);
    assert.equal(r.composeApproval.outcome, 'rejected', JSON.stringify(r.steps));
    assert.equal(r.status, 'attestation_failed');
    return { r, message: new GatewayNotAttested('localhost', r).message };
  };
  const relayPort = listen(relay);

  const known = await verify(DEPLOYMENTS);
  assert.equal(known.r.registryReplaced, undefined);
  assert.doesNotMatch(known.message, /replaced/);
  assert.equal((await verify(null)).r.registryReplaced, undefined, 'the list could not be read');

  const next = structuredClone(DEPLOYMENTS);
  const last = next.staging.deployments.at(-1);
  last.toBlock = last.fromBlock + 1;
  next.staging.deployments.push({ address: C, fromBlock: last.toBlock, toBlock: null });
  const { r, message } = await verify(next);
  assert.equal(r.registryReplaced.address, C);
  assert.equal(message.split('the staging registry has been replaced').length, 2, message);
  assert.match(message, /V6 fail: .* is not in the registry.*; the staging registry has been replaced: .*0{39}3 .*: upgrade @0gfoundation\/0g-gateway-verify$/s);
});
