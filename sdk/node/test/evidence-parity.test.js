// What pcverify reads in about 165 versions of a vector's certificate file and quote.json,
// case by case (test/evidence-cases.js says where they come from and how they are recorded).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DIVERGES, EXPECTED, cases, reading, vectorFiles } from './evidence-cases.js';
import { skipWithoutE2ee } from './e2ee.js';

let memo;
const all = () => {
  if (!memo) {
    const { pem, quoteJson } = vectorFiles();
    memo = cases(pem, quoteJson);
  }
  return memo;
};

test('every evidence case has a recorded reading', { skip: skipWithoutE2ee }, () => {
  assert.deepEqual([...all().keys()].sort(), Object.keys(EXPECTED).sort());
});

for (const name of Object.keys(EXPECTED).sort()) {
  test(`evidence: ${name}`, { skip: skipWithoutE2ee }, () => {
    const want = name in DIVERGES ? DIVERGES[name][1] : EXPECTED[name];
    assert.equal(reading(name, all().get(name)), want, `${name}: pcverify reads ${EXPECTED[name]}`);
  });
}
