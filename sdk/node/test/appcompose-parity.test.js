// pcverify's verdict on 113 versions of a vector's app-compose.json, case by case
// (test/appcompose-cases.js says where they come from and how they are recorded).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DIVERGES, EXPECTED, cases, vectorAppCompose, verdict } from './appcompose-cases.js';
import { skipWithoutE2ee } from './e2ee.js';

let memo;
const vector = () => {
  if (!memo) {
    const v = vectorAppCompose();
    memo = { ...v, cases: cases(v.raw) };
  }
  return memo;
};

test('every app-compose case has a recorded verdict', { skip: skipWithoutE2ee }, () => {
  assert.deepEqual([...vector().cases.keys()].sort(), Object.keys(EXPECTED).sort());
});

for (const name of Object.keys(EXPECTED).sort()) {
  test(`app-compose: ${name}`, { skip: skipWithoutE2ee }, () => {
    const { releaseYml, cases: all } = vector();
    const want = name in DIVERGES ? DIVERGES[name][1] : EXPECTED[name];
    assert.equal(verdict(all.get(name), releaseYml), want, `${name}: pcverify says ${EXPECTED[name]}`);
  });
}
