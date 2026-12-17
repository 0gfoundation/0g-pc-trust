// pcverify's verdict on 164 damaged or doctored collateral captures, case by case
// (test/capture-cases.js says where they come from and how they are recorded).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DIVERGES, EXPECTED, cases, vectorCapture, verdict } from './capture-cases.js';
import { skipWithoutE2ee } from './e2ee.js';
import { checkQuoteNow } from '../src/attest/dcap.js';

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

// ---- V2 live: collateral as Intel PCS (or a mirror) serves it now ----

// A fetch that answers as Intel PCS with a capture's responses (go-tdx-guest asks for
// the QE Identity without dcap-qvl's ?update=standard, and the FMSPC in lower case).
function pcsServing(capture) {
  const byUrl = new Map(JSON.parse(capture.toString('utf8')).responses.map((r) => [r.url.toLowerCase(), r]));
  return async (url) => {
    const r = byUrl.get(url.toLowerCase().replace(/\?update=standard$/, ''));
    if (!r) return new Response('', { status: 404 });
    return new Response(Buffer.from(r.body_base64, 'base64'), { status: Number(r.status), headers: r.headers ?? {} });
  };
}

// A mirror that serves a TCB Info or QE Identity repeating its Intel-signed member (an
// unsigned copy in another letter case, or the same name twice) fails V2, as it does in
// pcverify (GATEWAY-EVIDENCE.md §5.2): not incomplete, as collateral that could not be
// fetched would be.
for (const name of ['baseline', 'qe_copy_case_variant', 'qe_copy_signed_name', 'tcbinfo_copy_case_variant', 'tcbinfo_copy_escaped_name', 'tcbinfo_copy_underscore']) {
  test(`live collateral: ${name}`, { skip: skipWithoutE2ee }, async () => {
    const { raw, capture, cases: all } = vector();
    const at = Math.floor(Date.parse(JSON.parse(capture.toString('utf8')).captured_at) / 1000);
    const step = await checkQuoteNow(raw, { fetchImpl: pcsServing(all.get(name)), now: () => at });
    assert.equal(step.outcome, EXPECTED[name], step.detail);
    if (step.outcome === 'fail') assert.match(step.detail, /Intel signs one/);
  });
}
