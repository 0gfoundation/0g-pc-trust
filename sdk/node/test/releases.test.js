// ReleaseList: the stand-in's release list as a long-running verifier keeps it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ReleaseList } from '../src/gateway/releases.js';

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
