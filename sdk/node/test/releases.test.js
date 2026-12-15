// ReleaseList: the stand-in's release list as a long-running verifier keeps it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ReleaseList, fetchReleases } from '../src/gateway/releases.js';

function source() {
  const s = { reads: 0, fail: false };
  s.fetch = async () => {
    s.reads++;
    if (s.fail) throw new Error('GitHub is down');
    return [{ label: `list ${s.reads}`, content: '' }];
  };
  return s;
}

test('read once, then kept', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: 60_000 });
  assert.equal((await l.get())[0].label, 'list 1');
  assert.equal((await l.get())[0].label, 'list 1');
  assert.equal(s.reads, 1);
});

test('refresh reads again, at most once per refreshMs', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: 60_000 });
  await l.get();
  assert.equal((await l.refresh())[0].label, 'list 1', 'the list is less than refreshMs old: kept');
  assert.equal(s.reads, 1);

  const old = new ReleaseList({ fetch: s.fetch, refreshMs: 0 });
  await old.get();
  assert.equal((await old.refresh())[0].label, 'list 3');
  assert.equal((await old.get())[0].label, 'list 3', 'the newer list is the one kept');
});

test('a failed refresh keeps the list there was, and is not retried at once', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: 0 });
  await l.get();
  s.fail = true;
  await assert.rejects(l.refresh(), /GitHub is down/);
  assert.equal((await l.get())[0].label, 'list 1');

  const slow = new ReleaseList({ fetch: s.fetch, refreshMs: 60_000 });
  s.fail = false;
  await slow.get();
  s.fail = true;
  const reads = s.reads;
  await slow.refresh(); // within refreshMs: the kept list, no read
  assert.equal(s.reads, reads);
});

test('a failed first read is retried by the next get', async () => {
  const s = source();
  s.fail = true;
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: 60_000 });
  await assert.rejects(l.get(), /GitHub is down/);
  s.fail = false;
  assert.equal((await l.get())[0].label, 'list 2');
});

// A fake GitHub: n releases, each file answering after delayMs, honouring the signal.
function github(n, { delayMs = 0, failAt, delayOf = () => delayMs } = {}) {
  const g = { inFlight: 0, maxInFlight: 0, downloads: 0, signals: [] };
  const wait = (ms, signal) =>
    new Promise((res, rej) => {
      const t = setTimeout(res, ms);
      signal?.addEventListener('abort', () => {
        clearTimeout(t);
        rej(signal.reason);
      });
    });
  g.fetch = async (url, { signal } = {}) => {
    if (url.startsWith('https://api.github.com/')) {
      const rels = Array.from({ length: n }, (_, i) => ({
        tag_name: `r${i}`,
        assets: [{ name: 'docker-compose.release.yml', browser_download_url: `https://dl/r${i}` }],
      }));
      return { ok: true, json: async () => rels };
    }
    const i = Number(url.slice('https://dl/r'.length));
    g.signals[i] = signal;
    g.downloads++;
    g.inFlight++;
    g.maxInFlight = Math.max(g.maxInFlight, g.inFlight);
    try {
      await wait(delayOf(i), signal);
    } finally {
      g.inFlight--;
    }
    if (i === failAt) return { ok: false, status: 502 };
    return { ok: true, arrayBuffer: async () => new TextEncoder().encode(`compose ${i}`).buffer };
  };
  return g;
}

test('fetchReleases: timeoutMs bounds each request, not the whole list', async () => {
  // 12 files of 60 ms each are 720 ms one after another; no single one takes 200 ms.
  const g = github(12, { delayMs: 60 });
  const list = await fetchReleases({ fetchImpl: g.fetch, timeoutMs: 200, token: '' });
  assert.equal(list.length, 12);
});

test('fetchReleases: files are read concurrently, at most `concurrency` at once, in list order', async () => {
  const g = github(20, { delayMs: 10 });
  const list = await fetchReleases({ fetchImpl: g.fetch, token: '', concurrency: 5 });
  assert.equal(g.maxInFlight, 5);
  assert.deepEqual(list.map((r) => r.label), Array.from({ length: 20 }, (_, i) => `r${i}`));
  assert.equal(Buffer.from(list[7].content).toString(), 'compose 7');
});

test('fetchReleases: a failure names the file, and the rest stop being read', async () => {
  const g = github(40, { delayMs: 5, failAt: 2 });
  await assert.rejects(fetchReleases({ fetchImpl: g.fetch, token: '', concurrency: 4 }), /^Error: r2\/docker-compose\.release\.yml: HTTP 502$/);
  await new Promise((r) => setTimeout(r, 50)); // let the workers in flight finish
  assert.ok(g.downloads < 40, `${g.downloads} of 40 files read after a failure`);

  const slow = github(1, { delayMs: 500 });
  await assert.rejects(fetchReleases({ fetchImpl: slow.fetch, token: '', timeoutMs: 20 }), /r0\/docker-compose\.release\.yml: no answer in 20 ms/);
});

test('fetchReleases: the first failure cancels the downloads still in flight', async () => {
  // r2 fails at once; r0, r1 and r3 would take a minute.
  const g = github(4, { failAt: 2, delayOf: (i) => (i === 2 ? 0 : 60_000) });
  await assert.rejects(fetchReleases({ fetchImpl: g.fetch, token: '', concurrency: 4 }), /r2\/docker-compose\.release\.yml: HTTP 502/);
  assert.deepEqual([0, 1, 3].map((i) => g.signals[i].aborted), [true, true, true]);
  await new Promise((r) => setImmediate(r));
  assert.equal(g.inFlight, 0, 'nothing left running');
});

test('fetchReleases: a concurrency that is not a positive integer reads with the default', async () => {
  for (const concurrency of [NaN, 0, -1, 2.5, '4']) {
    const g = github(10);
    const list = await fetchReleases({ fetchImpl: g.fetch, token: '', concurrency });
    assert.equal(list.filter(Boolean).length, 10, `concurrency ${String(concurrency)}`);
    assert.equal(g.maxInFlight, 8, `concurrency ${String(concurrency)}`);
  }
});

test('fetchReleases: an answer that is not a release list, or a rejection that is not an Error, is named', async () => {
  const notAList = async () => ({ ok: true, json: async () => ({ message: 'log in to continue' }) });
  await assert.rejects(fetchReleases({ fetchImpl: notAList, repo: 'o/r', token: '' }), /^Error: GitHub releases of o\/r: the answer is not a list$/);

  const rejectsUndefined = () => Promise.reject(undefined);
  await assert.rejects(fetchReleases({ fetchImpl: rejectsUndefined, repo: 'o/r', token: '' }), /^Error: GitHub releases of o\/r: undefined$/);
});
