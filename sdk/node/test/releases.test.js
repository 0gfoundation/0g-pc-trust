// ReleaseList: the stand-in's release list as a long-running verifier keeps it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ReleaseList, fetchReleases } from '../src/gateway/releases.js';

function source() {
  const s = { reads: 0, fail: false, t: 0 };
  s.now = () => s.t;
  s.fetch = async () => {
    s.reads++;
    if (s.fail) throw new Error('GitHub is down');
    return [{ label: `list ${s.reads}`, content: '' }];
  };
  return s;
}
const MIN = 60_000;

test('read once, then kept', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: MIN, now: s.now });
  assert.equal((await l.get())[0].label, 'list 1');
  s.t = 10 * MIN;
  assert.equal((await l.get())[0].label, 'list 1');
  assert.equal(s.reads, 1);
});

test('refresh(since): the kept list if it was read since then, else a new read, at most once per refreshMs', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: MIN, now: s.now });
  s.t = 1000;
  await l.get(); // read at 1000
  assert.equal((await l.refresh(1000))[0].label, 'list 1', 'read since 1000: kept, no read');
  assert.equal(s.reads, 1);

  // A check that began after that read, within refreshMs of it: no list read since,
  // and none may be read yet. It says so instead of handing back the older list.
  s.t = 11_000;
  await assert.rejects(l.refresh(11_000), /the list was read 10 s ago, and may not have it yet; it is read again in 50 s/);
  assert.equal(s.reads, 1);

  s.t = 1000 + MIN;
  assert.equal((await l.refresh(s.t))[0].label, 'list 2');
  assert.equal((await l.get())[0].label, 'list 2', 'the newer list is the one kept');
});

test('a failed refresh keeps the list there was, and is retried after 5 s, doubling up to refreshMs', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: MIN, now: s.now });
  await l.get();
  s.fail = true;
  s.t = MIN;
  await assert.rejects(l.refresh(s.t), /GitHub is down/);
  assert.equal((await l.get())[0].label, 'list 1');

  // The next check, 2 s later: not told the older list is all there is.
  s.t = MIN + 2000;
  await assert.rejects(l.refresh(s.t), /reading the list failed 2 s ago \(GitHub is down\); it is read again in 3 s/);
  assert.equal(s.reads, 2);

  // Failing on: 5, 10, 20, 40 s, then a minute at most between reads.
  const gaps = [];
  for (let last = s.t - 2000; gaps.length < 6; ) {
    s.t += 1000;
    try {
      await l.refresh(s.t);
    } catch (e) {
      if (/GitHub is down/.test(e.message) && !/failed/.test(e.message)) gaps.push(Math.round((s.t - last) / 1000)), (last = s.t);
    }
  }
  assert.deepEqual(gaps, [5, 10, 20, 40, 60, 60]);

  s.fail = false;
  s.t += MIN;
  assert.equal((await l.refresh(s.t))[0].label, `list ${s.reads}`);
  // A read that worked resets the backoff: the next is a minute away again.
  await assert.rejects(l.refresh(s.t + 1), /may not have it yet; it is read again in 60 s/);
});

test('a failed first read is not retried by every get, and one failure does not lock out for refreshMs', async () => {
  const s = source();
  s.fail = true;
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: MIN, now: s.now });
  await assert.rejects(l.get(), /GitHub is down/);
  s.fail = false;
  for (let i = 0; i < 5; i++) await assert.rejects(l.get(), /reading the list failed 0 s ago \(GitHub is down\); it is read again in 5 s/);
  assert.equal(s.reads, 1);
  s.t = 5000;
  assert.equal((await l.get())[0].label, 'list 2');
});

test('one read at a time: a check that began after a read started is not handed that read', async () => {
  let release;
  const l = new ReleaseList({ fetch: () => new Promise((r) => (release = r)), refreshMs: 0, now: () => t });
  let t = 0;
  const first = l.get();
  t = 1000;
  await assert.rejects(l.refresh(t), /a read of the list began 1 s ago, before this check, and has not finished/);
  const joined = l.refresh(0); // began before that read: it qualifies
  release([{ label: 'r', content: '' }]);
  assert.equal(await first, await joined);
});

test('a failure that is not an Error is still named', async () => {
  const l = new ReleaseList({ fetch: () => Promise.reject('down'), refreshMs: MIN, now: () => 0 });
  await assert.rejects(l.get());
  await assert.rejects(l.get(), /reading the list failed 0 s ago \(down\)/);
});

test('concurrent callers share one read', async () => {
  const s = source();
  const l = new ReleaseList({ fetch: s.fetch, refreshMs: MIN, now: s.now });
  const [a, b] = await Promise.all([l.get(), l.get()]);
  assert.equal(a, b);
  s.t = MIN;
  const [c, d] = await Promise.all([l.refresh(s.t), l.refresh(s.t)]);
  assert.equal(c, d);
  assert.equal(s.reads, 2);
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
