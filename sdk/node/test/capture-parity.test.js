// pcverify's verdict on 149 damaged or doctored collateral captures, case by case
// (test/capture-cases.js says where they come from and how they are recorded).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DIVERGES, EXPECTED, cases, vectorCapture, verdict } from './capture-cases.js';
import { skipWithoutE2ee } from './e2ee.js';

let memo;
const vector = () => {
  if (!memo) {
    const v = vectorCapture();
    memo = { ...v, cases: cases(v.capture) };
  }
  return memo;
};

test('every capture case has a recorded verdict', { skip: skipWithoutE2ee }, () => {
  assert.deepEqual([...vector().cases.keys()].sort(), Object.keys(EXPECTED).sort());
});

for (const name of Object.keys(EXPECTED).sort()) {
  test(`capture: ${name}`, { skip: skipWithoutE2ee }, () => {
    const { raw, floor, cases: all } = vector();
    const want = name in DIVERGES ? DIVERGES[name][1] : EXPECTED[name];
    assert.equal(verdict(raw, all.get(name), floor), want, `${name}: pcverify says ${EXPECTED[name]}`);
  });
}
