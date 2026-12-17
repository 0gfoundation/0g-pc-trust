// An archived collateral capture gets the verdict pcverify gives it.
//
// The capture is the one unsigned input of the offline DCAP check
// (GATEWAY-EVIDENCE.md §5.2), so a damaged or doctored one is where two verifiers
// part ways. Each case below changes one thing in positive-staging-side-b's capture;
// EXPECTED is pcverify's verdict on it (0g-pc-e2ee client/dcap at web.yml's
// PCVERIFY_REF: ParseCapture, then VerifyArchived at the leaf's notBefore; an error
// wrapping ErrCannotVerify is incomplete, any other error fail).
// scripts/capture-parity.mjs re-records it from a checkout: run it after changing a
// case or moving PCVERIFY_REF. The cases and their verdicts are the Python SDK's
// (sdk/python/tests/test_capture_parity.py), case for case.
//
// DIVERGES lists the cases where this verifier deliberately does not agree, and why.
//
// Not a test file itself: test/capture-parity.test.js runs it, and the recorder
// imports it.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyArchived, CannotVerify } from '../src/attest/dcap.js';
import { notBeforeSecs, pemCertificates } from '../src/attest/x509.js';
import { decodeQuoteJson } from '../src/dstack/evidence.js';
import { VECTORS, content } from './e2ee.js';

const VECTOR = 'positive-staging-side-b.json';

/** JSON text, written as is. */
class Raw {
  constructor(text) {
    this.text = text;
  }
}

const enc = (v) => (v instanceof Raw ? v.text : JSON.stringify(v));
/** A JSON object from [name, value] pairs: repeated names stay repeated. */
const obj = (...members) => new Raw(`{${members.map(([k, v]) => `${JSON.stringify(k)}:${enc(v)}`).join(',')}}`);
const arr = (...items) => new Raw(`[${items.map(enc).join(',')}]`);
const b64 = (b) => Buffer.from(b).toString('base64');
const utf8 = (t) => (typeof t === 'string' ? Buffer.from(t, 'utf8') : Buffer.from(t));

// DER, just enough to rewrite a CRL's dates.
function tlvEnd(b, i) {
  let n = b[i + 1];
  let j = i + 2;
  if (n & 0x80) {
    const k = n & 0x7f;
    n = 0;
    for (let x = 0; x < k; x++) n = n * 256 + b[j + x];
    j += k;
  }
  return j + n;
}

function children(b) {
  // b: a SEQUENCE
  const end = tlvEnd(b, 0);
  const out = [];
  for (let i = 2 + (b[1] & 0x80 ? b[1] & 0x7f : 0); i < end; i = tlvEnd(b, i)) out.push(b.subarray(i, tlvEnd(b, i)));
  return out;
}

function der(tag, v) {
  const n = v.length;
  const len = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) len.unshift(x % 256);
  return Buffer.concat([Buffer.from([tag, ...(n < 0x80 ? [n] : [0x80 | len.length, ...len])]), v]);
}

/**
 * crl with the TBS elements from thisUpdate on replaced by f(those elements). The
 * signature no longer matches: the date stage comes first.
 */
function crlDates(crl, f) {
  const outer = children(crl);
  const tbs = children(outer[0]);
  const i = tbs.findIndex((x) => x[0] === 0x17 || x[0] === 0x18); // thisUpdate
  outer[0] = der(0x30, Buffer.concat([...tbs.slice(0, i), ...f(tbs.slice(i))]));
  return der(0x30, Buffer.concat(outer));
}

/** urllib.parse.quote(s, safe=""). */
const quote = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/** { raw, capture, floor } from the vector record: the quote, the capture bytes, the leaf's notBefore. */
export function vectorCapture() {
  const v = JSON.parse(readFileSync(join(VECTORS, VECTOR), 'utf8'));
  const files = Object.fromEntries(Object.entries(v.records[0].files).map(([p, x]) => [p, content(x)]));
  const capture = Object.entries(files).find(([p]) => p.startsWith('collateral/'))[1];
  const raw = decodeQuoteJson(files['bundle/quote.json']);
  const leaf = pemCertificates(files[`bundle/cert-${v.domain}.pem`])[0];
  return { raw, capture, floor: notBeforeSecs(leaf) };
}

/** Every case: name → capture bytes. */
export function cases(capture) {
  const cap = JSON.parse(capture.toString('utf8'));
  const rs = cap.responses;
  const at = (sub) => rs.findIndex((x) => x.url.includes(sub));
  const [TCB, QE, PCK] = [at('/tcb?'), at('/qe/identity'), at('/pckcrl?')];
  const ROOT = rs.findIndex((_, i) => ![TCB, QE, PCK].includes(i));
  const tcbText = Buffer.from(rs[TCB].body_base64, 'base64').toString('utf8');
  const qeText = Buffer.from(rs[QE].body_base64, 'base64').toString('utf8');
  const out = new Map();

  const add = (name, b) => {
    if (out.has(name)) throw new Error(`case ${name} twice`);
    out.set(name, b);
  };
  const edit = (name, f) => {
    // f edits a copy of the capture in place
    const c = structuredClone(cap);
    f(c);
    add(name, utf8(JSON.stringify(c)));
  };
  const text = (name, t) => add(name, t instanceof Raw ? utf8(t.text) : utf8(t)); // the capture written out by hand
  // response i as members, with extra members after
  const resp = (i, extra = [], drop = []) => obj(...Object.entries(rs[i]).filter(([k]) => !drop.includes(k)), ...extra);
  const captureOf = (responses, head = []) => obj(...head, ['captured_at', cap.captured_at], ['responses', arr(...responses)]);
  const all = () => rs.map((_, j) => resp(j));
  const withResp = (i, r) => captureOf(rs.map((_, j) => (j === i ? r : resp(j)))); // response i replaced by r
  const body = (i, t) => (c) => {
    c.responses[i].body_base64 = b64(utf8(t));
  };
  const once = (t, old, nu) => {
    if (t.split(old).length !== 2) throw new Error(`not once: ${old}`);
    return t.replace(old, () => nu);
  };
  const first = (t, old, nu) => {
    if (!t.includes(old)) throw new Error(`absent: ${old}`);
    return t.replace(old, () => nu);
  };
  const set = (i, kv) => (c) => Object.assign(c.responses[i], kv);
  const pop = (i, k) => (c) => delete c.responses[i][k];
  const dropHeaders = (i) => (c) => {
    c.responses[i].headers = {};
  };
  const header = (i, k, v) => (c) => {
    c.responses[i].headers[k] = v;
  };

  edit('baseline', () => {});

  // The capture's own structure (archived.go ParseCapture): unreadable is incomplete.
  text('capture_not_json', '{');
  text('capture_not_utf8', Buffer.from([0xff, 0xfe]));
  text('capture_array', '[]');
  text('capture_string', '"x"');
  text('capture_null', 'null');
  text('capture_bom', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), capture]));
  text('capture_trailing_garbage', Buffer.concat([capture, Buffer.from(' x')]));
  text('capture_nan_member', captureOf(all(), [['x', new Raw('NaN')]]));
  edit('responses_not_list', (c) => (c.responses = {}));
  edit('responses_null', (c) => (c.responses = null));
  edit('no_responses', (c) => (c.responses = []));
  edit('response_not_object', (c) => (c.responses[PCK] = 'x'));
  edit('response_null', (c) => (c.responses[PCK] = null));
  edit('tcb_missing_url', pop(TCB, 'url'));
  edit('pck_missing_url', pop(PCK, 'url'));
  edit('pck_url_null', set(PCK, { url: null }));
  edit('pck_url_not_string', set(PCK, { url: 5 }));
  edit('tcb_status_missing', pop(TCB, 'status'));
  edit('tcb_status_string', set(TCB, { status: '200' }));
  edit('tcb_status_true', set(TCB, { status: true }));
  text('tcb_status_float', withResp(TCB, resp(TCB, [['status', new Raw('200.0')]], ['status'])));
  text('tcb_status_exponent', withResp(TCB, resp(TCB, [['status', new Raw('2e2')]], ['status'])));
  text('tcb_status_overflow', withResp(TCB, resp(TCB, [['status', new Raw('9223372036854775808')]], ['status'])));
  edit('tcb_headers_not_object', set(TCB, { headers: 'x' }));
  edit('tcb_header_value_not_string', header(TCB, 'Tcb-Info-Issuer-Chain', 5));
  edit('tcb_body_base64_invalid', set(TCB, { body_base64: '!!!' }));
  edit('pck_body_base64_invalid', set(PCK, { body_base64: '!!!' }));
  edit('tcb_body_base64_not_string', set(TCB, { body_base64: 5 }));
  edit('tcb_body_base64_unpadded', set(TCB, { body_base64: `${rs[TCB].body_base64}QQ` }));
  edit('captured_at_unreadable', (c) => (c.captured_at = '2026-12-07t07:20:19z'));
  edit('captured_at_number', (c) => (c.captured_at = 1));
  // Time.UnmarshalJSON parses the literal, escapes and all
  text('captured_at_escaped', capture.toString('utf8').replace(JSON.stringify(cap.captured_at), () => `"\\u0032${cap.captured_at.slice(1)}"`));

  // ... and what Go's encoding/json reads the same as the original.
  edit('captured_at_comma_fraction', (c) => (c.captured_at = '2026-12-07T07:20:19,5Z'));
  edit('captured_at_offset_24h', (c) => (c.captured_at = '2026-12-06T07:20:19+24:00'));
  edit('captured_at_null', (c) => (c.captured_at = null));
  edit('captured_at_missing', (c) => delete c.captured_at);
  const up = (r) => obj(...Object.entries(r).map(([k, v]) => [k.toUpperCase(), v]));
  text('member_names_upper_case', obj(['CAPTURED_AT', cap.captured_at], ['RESPONSES', arr(...rs.map(up))]));
  text('member_name_long_s', withResp(TCB, resp(TCB, [['\u017ftatus', 200]], ['status'])));
  text('url_repeated_null', withResp(TCB, resp(TCB, [['url', null]])));
  text('headers_repeated_merge', withResp(TCB, resp(TCB, [['headers', obj(['X', 'y'])]])));
  text('headers_repeated_null', withResp(TCB, resp(TCB, [['headers', null]])));
  text('header_value_null_other', withResp(TCB, resp(TCB, [['headers', obj(['X', null])]])));
  edit('tcb_headers_null', set(TCB, { headers: null }));
  text('body_repeated_null', withResp(ROOT, resp(ROOT, [['body_base64', null]])));
  edit('body_base64_line_breaks', set(PCK, { body_base64: rs[PCK].body_base64.match(/.{1,76}/g).join('\r\n') }));
  const pck = rs[PCK].body_base64;
  if (!pck.endsWith('Q==')) throw new Error('the PCK CRL base64 changed');
  edit('body_base64_trailing_bits', set(PCK, { body_base64: `${pck.slice(0, -3)}R==` }));
  edit('body_as_byte_array', set(ROOT, { body_base64: [...Buffer.from(rs[ROOT].body_base64, 'base64')] }));
  edit('body_byte_array_out_of_range', set(ROOT, { body_base64: [256] }));
  text('status_negative_zero_extra', captureOf([...all(), obj(['url', 'x'], ['status', new Raw('-0')], ['body_base64', rs[ROOT].body_base64])]));
  const twice = (second) => obj(['captured_at', cap.captured_at], ['responses', arr(...all())], ['responses', second]);
  text('responses_repeated_empty_objects', twice(arr(...rs.map(() => obj()))));
  text('responses_repeated_nulls', twice(arr(...rs.map(() => null))));
  text('responses_repeated_empty', twice(arr()));
  text('url_escaped', capture.toString('utf8').replace('"https://api.trustedservices.intel.com/tdx/certification/v4/tcb?', '"\\u0068ttps://api.trustedservices.intel.com/tdx/certification/v4/tcb?'));

  // Dates: every item's (archived.go itemDates), whatever its status; unreadable is incomplete.
  edit('tcb_body_not_json', body(TCB, 'not json'));
  edit('tcb_body_not_utf8', body(TCB, Buffer.from([0xff, 0xfe, 0x7b])));
  edit('tcb_body_empty', set(TCB, { body_base64: '' }));
  edit('tcb_body_null', set(TCB, { body_base64: null }));
  edit('qe_body_not_json', body(QE, 'not json'));
  edit('tcb_doc_array', body(TCB, '[]'));
  edit('tcb_doc_null', body(TCB, 'null'));
  edit('tcbinfo_not_object', body(TCB, once(tcbText, '"tcbInfo":{', '"tcbInfo":5,"x":{')));
  edit('tcb_status_404', set(TCB, { status: 404 }));
  edit('pck_crl_garbage', body(PCK, 'garbage'));
  // The CRL dates (archived.go itemDates): a nextUpdate that is Go's zero time is as
  // good as none.
  const pckCrl = Buffer.from(rs[PCK].body_base64, 'base64');
  const rootCrl = Buffer.from(rs[ROOT].body_base64, 'base64');
  const zero = der(0x18, Buffer.from('00010101000000Z'));
  edit('pck_crl_next_update_zero_time', body(PCK, crlDates(pckCrl, (d) => [d[0], zero, ...d.slice(2)])));
  edit('root_crl_next_update_zero_time', body(ROOT, crlDates(rootCrl, (d) => [d[0], zero, ...d.slice(2)])));
  edit('pck_crl_no_next_update', body(PCK, crlDates(pckCrl, (d) => [d[0], ...d.slice(2)])));
  edit('pck_crl_this_update_zero_time', body(PCK, crlDates(pckCrl, (d) => [zero, ...d.slice(1)])));
  edit('pck_crl_rebuilt_unchanged', body(PCK, crlDates(pckCrl, (d) => d)));
  edit('root_crl_garbage', body(ROOT, 'garbage'));
  edit('extra_unknown_response', (c) => c.responses.push({ url: 'https://example.com/x', status: 200, headers: {}, body_base64: b64('garbage') }));
  edit('extra_response_404_garbage', (c) => c.responses.push({ url: 'https://example.com/x', status: 404, body_base64: b64('garbage') }));
  const issue = '"issueDate":"2026-12-07T06:34:32Z"';
  for (const [name, date] of [
    ['fraction', '2026-12-07T06:34:32.000Z'],
    ['comma_fraction', '2026-12-07T06:34:32,5Z'],
    ['plus_zero', '2026-12-07T06:34:32+00:00'],
    ['minus_zero', '2026-12-07T06:34:32-00:00'],
    ['offset_24h', '2026-12-08T06:34:32+24:00'],
    ['offset_60m', '2026-12-07T07:34:32+00:60'],
    ['one_digit_hour', '2026-12-07T6:34:32Z'],
    ['ten_digit_fraction', '2026-12-07T06:34:32.1234567891Z'],
    ['lower_t', '2026-12-07t06:34:32Z'],
    ['lower_z', '2026-12-07T06:34:32z'],
    ['space', '2026-12-07 06:34:32Z'],
    ['trailing_space', '2026-12-07T06:34:32Z '],
    ['date_only', '2026-12-07'],
    ['second_60', '2026-12-07T06:34:60Z'],
    ['hour_24', '2026-12-07T24:00:00Z'],
    ['offset_25h', '2026-12-08T07:34:32+25:00'],
    ['empty_fraction', '2026-12-07T06:34:32.Z'],
    ['zero_time', '0001-01-01T00:00:00Z'],
    ['feb_29_non_leap', '2026-02-29T06:34:32Z'],
    ['five_digit_year', '12026-12-07T06:34:32Z'],
  ]) {
    edit(`tcb_issue_${name}`, body(TCB, once(tcbText, issue, `"issueDate":"${date}"`)));
  }
  edit('tcb_issue_escaped', body(TCB, once(tcbText, issue, '"issueDate":"\\u0032026-12-07T06:34:32Z"')));
  edit('tcb_issue_null', body(TCB, once(tcbText, issue, '"issueDate":null')));
  edit('tcb_issue_number', body(TCB, once(tcbText, issue, '"issueDate":5')));
  edit('tcb_issue_missing', body(TCB, once(tcbText, `${issue},`, '')));

  // Fetching (go-tdx-guest obtainCollateral, through the capture by exact URL): an item
  // it asks for and the capture lacks is incomplete; anything else wrong is fail, and
  // it stops at the first error, in its order: TCB Info, QE Identity, PCK CRL, root CRL.
  edit('drop_root_crl', (c) => c.responses.splice(ROOT, 1));
  edit('qe_status_404', set(QE, { status: 404 }));
  edit('pck_status_404', set(PCK, { status: 404 }));
  edit('root_status_404', set(ROOT, { status: 404 }));
  const [head, fmspc] = rs[TCB].url.split('fmspc=');
  edit('tcb_url_upper_fmspc', set(TCB, { url: `${head}fmspc=${fmspc.toUpperCase()}` }));
  edit('tcb_url_extra_query', set(TCB, { url: `${rs[TCB].url}&update=standard` }));
  edit('qe_url_query', set(QE, { url: `${rs[QE].url}?update=standard` }));
  edit('root_crl_other_url', set(ROOT, { url: 'https://example.com/root.crl' }));
  edit('tcb_repeated_404_last', (c) => c.responses.push({ ...rs[TCB], status: 404 }));
  edit('tcb_repeated_404_first', (c) => c.responses.unshift({ ...rs[TCB], status: 404 }));
  edit('tcb_no_issuer_chain', dropHeaders(TCB));
  edit('qe_no_issuer_chain', dropHeaders(QE));
  edit('pck_no_issuer_chain', dropHeaders(PCK));
  const tcbChain = rs[TCB].headers['Tcb-Info-Issuer-Chain'];
  edit('tcb_issuer_chain_lower_case', set(TCB, { headers: { 'tcb-info-issuer-chain': tcbChain } }));
  edit('tcb_issuer_chain_empty', header(TCB, 'Tcb-Info-Issuer-Chain', ''));
  edit('tcb_issuer_chain_bad_escape', header(TCB, 'Tcb-Info-Issuer-Chain', `${tcbChain}%zz`));
  edit('pck_issuer_chain_plus', header(PCK, 'Sgx-Pck-Crl-Issuer-Chain', rs[PCK].headers['Sgx-Pck-Crl-Issuer-Chain'].replace('%2B', '+')));
  edit('tcb_issuer_chain_one_cert', header(TCB, 'Tcb-Info-Issuer-Chain', `${tcbChain.split('-----END%20CERTIFICATE-----%0A')[0]}-----END%20CERTIFICATE-----%0A`));

  // The chain itself, query-unescaped, as encoding/pem Decode reads it: the signing
  // certificate, then the root, then nothing; text before a block is passed over.
  const chain = (f) => header(TCB, 'Tcb-Info-Issuer-Chain', quote(f(decodeURIComponent(tcbChain))));
  const firstEnd = '-----END CERTIFICATE-----\n';
  const note = '-----BEGIN NOTE-----\nAAAA\n-----END NOTE-----\n';
  edit('chain_requoted', chain((t) => t));
  edit('chain_leading_text', chain((t) => `Intel chain\n${t}`));
  edit('chain_other_block_first', chain((t) => note + t));
  edit('chain_other_block_between', chain((t) => first(t, firstEnd, firstEnd + note)));
  edit('chain_x509_certificate_type', chain((t) => t.replaceAll('CERTIFICATE-----', 'X509 CERTIFICATE-----')));
  edit('chain_trailing_newline', chain((t) => `${t}\n`));
  edit('chain_trailing_text', chain((t) => `${t}x`));
  edit('chain_no_final_newline', chain((t) => t.replace(/\n+$/, '')));
  edit('chain_crlf', chain((t) => t.replaceAll('\n', '\r\n')));
  edit('chain_trailing_spaces', chain((t) => t.replaceAll('-----\n', '----- \t\n')));
  edit('chain_header_line', chain((t) => t.replaceAll('-----BEGIN CERTIFICATE-----\n', '-----BEGIN CERTIFICATE-----\nNote: x\n')));
  edit('chain_base64_spaces', chain((t) => t.replaceAll('\nMII', '\n M I I')));
  edit('chain_base64_unpadded', chain((t) => once(t, '=\n-----END', '\n-----END')));
  edit('chain_three_certs', chain((t) => t + t.slice(t.indexOf(firstEnd) + firstEnd.length)));
  edit('chain_type_mismatch', chain((t) => first(t, '-----END CERTIFICATE-----', '-----END CERTIFICATES-----')));
  edit('chain_begin_mid_line', chain((t) => `x${t}`));
  // A lone surrogate escape is U+FFFD to Go: here a line of text before the chain.
  edit('chain_lone_surrogate_escape', header(TCB, 'Tcb-Info-Issuer-Chain', `\ud800%0A${tcbChain}`));
  edit('url_lone_surrogate_escape', set(ROOT, { url: `${rs[ROOT].url}\udfff` }));

  const both = (...fs) => (c) => fs.forEach((f) => f(c));
  edit('tcb_missing_and_qe_no_chain', both(dropHeaders(QE), (c) => c.responses.splice(TCB, 1)));
  edit('tcb_no_chain_and_qe_missing', both(dropHeaders(TCB), set(QE, { status: 404 })));
  edit('qe_no_chain_and_pck_missing', both(dropHeaders(QE), set(PCK, { status: 404 })));
  edit('pck_no_chain_and_root_missing', both(dropHeaders(PCK), set(ROOT, { status: 404 })));
  edit('tcb_signature_bad_and_qe_missing', both(body(TCB, tcbText.replaceAll('"signature":"', '"signature":"zz')), set(QE, { status: 404 })));

  // Intel's documents: the signed member is read by its exact name, the rest as encoding/json reads them.
  const sigAt = tcbText.indexOf(',"signature":');
  edit('tcb_signature_missing', body(TCB, `${tcbText.slice(0, sigAt)}}`));
  edit('tcb_signature_not_hex', body(TCB, tcbText.replaceAll('"signature":"', '"signature":"zz')));
  edit('tcb_signature_not_string', body(TCB, `${tcbText.slice(0, sigAt)},"signature":5}`));
  edit('tcb_signature_name_case', body(TCB, once(tcbText, '"signature":', '"Signature":')));
  edit('tcb_signature_repeated_bad_first', body(TCB, once(tcbText, '{"tcbInfo":', '{"signature":"00","tcbInfo":')));
  edit('tcb_signature_repeated_bad_last', body(TCB, `${tcbText.slice(0, -1)},"signature":"00"}`));
  edit('tcbinfo_name_case', body(TCB, once(tcbText, '{"tcbInfo":', '{"TcbInfo":')));
  edit('enclaveidentity_name_case', body(QE, once(qeText, '{"enclaveIdentity":', '{"EnclaveIdentity":')));
  edit('tcbinfo_repeated_null', body(TCB, `${tcbText.slice(0, -1)},"tcbInfo":null}`));
  edit('tcbinfo_repeated_case_null', body(TCB, `${tcbText.slice(0, -1)},"TcbInfo":null}`));
  edit('tcb_extra_member_not_utf8', body(TCB, Buffer.concat([utf8(tcbText.slice(0, -1)), Buffer.from(',"x":"\xff"}', 'latin1')])));
  const signed = tcbText.slice('{"tcbInfo":'.length, sigAt);
  edit('tcbinfo_doctored_case_variant', body(TCB, `${tcbText.slice(0, -1)},"TcbInfo":${signed.replaceAll('"UpToDate"', '"OutOfDate"')}}`));

  // A repeated signed member (GATEWAY-EVIDENCE.md §5.2): more than one top-level member
  // whose name, unescaped, is "tcbInfo" or "enclaveIdentity" in some letter case fails,
  // whatever the copy holds. A name encoding/json would not read into that field is not
  // a copy.
  const qeSigned = qeText.slice('{"enclaveIdentity":'.length, qeText.indexOf(',"signature":'));
  const tcbCopy = (name, value = signed, { first = false } = {}) => {
    const member = enc(name);
    if (first) return body(TCB, once(tcbText, '{"tcbInfo":', `{${member}:${value},"tcbInfo":`));
    return body(TCB, `${tcbText.slice(0, -1)},${member}:${value}}`);
  };
  edit('tcbinfo_copy_signed_name', tcbCopy('tcbInfo'));
  edit('tcbinfo_copy_case_variant', tcbCopy('TcbInfo'));
  edit('tcbinfo_copy_upper', tcbCopy('TCBINFO'));
  edit('tcbinfo_copy_first', tcbCopy('TcbInfo', signed, { first: true }));
  edit('tcbinfo_copy_escaped_name', tcbCopy(new Raw('"tcb\\u0049nfo"')));
  edit('tcbinfo_copy_empty_object', tcbCopy('tcbinfo', '{}'));
  edit('tcbinfo_copy_underscore', tcbCopy('tcb_info'));
  edit('tcbinfo_copy_trailing_space', tcbCopy('tcbInfo '));
  edit('tcbinfo_copy_dotless_i', tcbCopy('tcb\u0131nfo'));
  edit('tcbinfo_copy_nested', tcbCopy('x', `{"TcbInfo":${signed}}`));
  edit('qe_copy_signed_name', body(QE, `${qeText.slice(0, -1)},"enclaveIdentity":${qeSigned}}`));
  edit('qe_copy_case_variant', body(QE, `${qeText.slice(0, -1)},"EnclaveIdentity":${qeSigned}}`));
  edit('qe_copy_null', body(QE, `${qeText.slice(0, -1)},"ENCLAVEIDENTITY":null}`));
  edit('qe_copy_first', body(QE, once(qeText, '{"enclaveIdentity":', `{"EnclaveIdentity":${qeSigned},"enclaveIdentity":`)));
  // an earlier response for the TCB Info URL, with a copy: the last one is served
  edit('tcb_copy_in_shadowed_response', (c) => {
    c.responses.unshift({ ...rs[TCB], body_base64: b64(utf8(`${tcbText.slice(0, -1)},"TcbInfo":${signed}}`)) });
  });
  return out;
}

// pcverify's verdicts (scripts/capture-parity.mjs), keyed by case.
export const EXPECTED = {
  baseline: 'pass',
  body_as_byte_array: 'pass',
  body_base64_line_breaks: 'pass',
  body_base64_trailing_bits: 'pass',
  body_byte_array_out_of_range: 'incomplete',
  body_repeated_null: 'incomplete',
  capture_array: 'incomplete',
  capture_bom: 'incomplete',
  capture_nan_member: 'incomplete',
  capture_not_json: 'incomplete',
  capture_not_utf8: 'incomplete',
  capture_null: 'incomplete',
  capture_string: 'incomplete',
  capture_trailing_garbage: 'incomplete',
  captured_at_comma_fraction: 'pass',
  captured_at_escaped: 'pass',
  captured_at_missing: 'pass',
  captured_at_null: 'pass',
  captured_at_number: 'incomplete',
  captured_at_offset_24h: 'pass',
  captured_at_unreadable: 'incomplete',
  chain_base64_spaces: 'pass',
  chain_base64_unpadded: 'fail',
  chain_begin_mid_line: 'fail',
  chain_crlf: 'pass',
  chain_header_line: 'pass',
  chain_leading_text: 'pass',
  chain_lone_surrogate_escape: 'pass',
  chain_no_final_newline: 'pass',
  chain_other_block_between: 'fail',
  chain_other_block_first: 'fail',
  chain_requoted: 'pass',
  chain_three_certs: 'fail',
  chain_trailing_newline: 'fail',
  chain_trailing_spaces: 'pass',
  chain_trailing_text: 'fail',
  chain_type_mismatch: 'fail',
  chain_x509_certificate_type: 'fail',
  drop_root_crl: 'incomplete',
  enclaveidentity_name_case: 'fail',
  extra_response_404_garbage: 'incomplete',
  extra_unknown_response: 'incomplete',
  header_value_null_other: 'pass',
  headers_repeated_merge: 'pass',
  headers_repeated_null: 'fail',
  member_name_long_s: 'pass',
  member_names_upper_case: 'pass',
  no_responses: 'incomplete',
  pck_body_base64_invalid: 'incomplete',
  pck_crl_garbage: 'incomplete',
  pck_crl_next_update_zero_time: 'incomplete',
  pck_crl_no_next_update: 'incomplete',
  pck_crl_rebuilt_unchanged: 'pass',
  pck_crl_this_update_zero_time: 'fail',
  pck_issuer_chain_plus: 'fail',
  pck_missing_url: 'incomplete',
  pck_no_chain_and_root_missing: 'fail',
  pck_no_issuer_chain: 'fail',
  pck_status_404: 'incomplete',
  pck_url_not_string: 'incomplete',
  pck_url_null: 'incomplete',
  qe_body_not_json: 'incomplete',
  qe_copy_case_variant: 'fail',
  qe_copy_first: 'fail',
  qe_copy_null: 'fail',
  qe_copy_signed_name: 'fail',
  qe_no_chain_and_pck_missing: 'fail',
  qe_no_issuer_chain: 'fail',
  qe_status_404: 'incomplete',
  qe_url_query: 'incomplete',
  response_not_object: 'incomplete',
  response_null: 'incomplete',
  responses_not_list: 'incomplete',
  responses_null: 'incomplete',
  responses_repeated_empty: 'incomplete',
  responses_repeated_empty_objects: 'pass',
  responses_repeated_nulls: 'pass',
  root_crl_garbage: 'incomplete',
  root_crl_next_update_zero_time: 'incomplete',
  root_crl_other_url: 'incomplete',
  root_status_404: 'incomplete',
  status_negative_zero_extra: 'pass',
  tcb_body_base64_invalid: 'incomplete',
  tcb_body_base64_not_string: 'incomplete',
  tcb_body_base64_unpadded: 'incomplete',
  tcb_body_empty: 'incomplete',
  tcb_body_not_json: 'incomplete',
  tcb_body_not_utf8: 'incomplete',
  tcb_body_null: 'incomplete',
  tcb_copy_in_shadowed_response: 'pass',
  tcb_doc_array: 'incomplete',
  tcb_doc_null: 'incomplete',
  tcb_extra_member_not_utf8: 'pass',
  tcb_header_value_not_string: 'incomplete',
  tcb_headers_not_object: 'incomplete',
  tcb_headers_null: 'fail',
  tcb_issue_comma_fraction: 'fail',
  tcb_issue_date_only: 'incomplete',
  tcb_issue_empty_fraction: 'incomplete',
  tcb_issue_escaped: 'fail',
  tcb_issue_feb_29_non_leap: 'incomplete',
  tcb_issue_five_digit_year: 'incomplete',
  tcb_issue_fraction: 'fail',
  tcb_issue_hour_24: 'incomplete',
  tcb_issue_lower_t: 'incomplete',
  tcb_issue_lower_z: 'incomplete',
  tcb_issue_minus_zero: 'fail',
  tcb_issue_missing: 'incomplete',
  tcb_issue_null: 'incomplete',
  tcb_issue_number: 'incomplete',
  tcb_issue_offset_24h: 'fail',
  tcb_issue_offset_25h: 'incomplete',
  tcb_issue_offset_60m: 'fail',
  tcb_issue_one_digit_hour: 'fail',
  tcb_issue_plus_zero: 'fail',
  tcb_issue_second_60: 'incomplete',
  tcb_issue_space: 'incomplete',
  tcb_issue_ten_digit_fraction: 'fail',
  tcb_issue_trailing_space: 'incomplete',
  tcb_issue_zero_time: 'incomplete',
  tcb_issuer_chain_bad_escape: 'fail',
  tcb_issuer_chain_empty: 'fail',
  tcb_issuer_chain_lower_case: 'fail',
  tcb_issuer_chain_one_cert: 'fail',
  tcb_missing_and_qe_no_chain: 'incomplete',
  tcb_missing_url: 'incomplete',
  tcb_no_chain_and_qe_missing: 'fail',
  tcb_no_issuer_chain: 'fail',
  tcb_repeated_404_first: 'pass',
  tcb_repeated_404_last: 'incomplete',
  tcb_signature_bad_and_qe_missing: 'incomplete',
  tcb_signature_missing: 'fail',
  tcb_signature_name_case: 'pass',
  tcb_signature_not_hex: 'fail',
  tcb_signature_not_string: 'fail',
  tcb_signature_repeated_bad_first: 'pass',
  tcb_signature_repeated_bad_last: 'fail',
  tcb_status_404: 'incomplete',
  tcb_status_exponent: 'incomplete',
  tcb_status_float: 'incomplete',
  tcb_status_missing: 'incomplete',
  tcb_status_overflow: 'incomplete',
  tcb_status_string: 'incomplete',
  tcb_status_true: 'incomplete',
  tcb_url_extra_query: 'incomplete',
  tcb_url_upper_fmspc: 'incomplete',
  tcbinfo_copy_case_variant: 'fail',
  tcbinfo_copy_dotless_i: 'pass',
  tcbinfo_copy_empty_object: 'fail',
  tcbinfo_copy_escaped_name: 'fail',
  tcbinfo_copy_first: 'fail',
  tcbinfo_copy_nested: 'pass',
  tcbinfo_copy_signed_name: 'fail',
  tcbinfo_copy_trailing_space: 'pass',
  tcbinfo_copy_underscore: 'pass',
  tcbinfo_copy_upper: 'fail',
  tcbinfo_doctored_case_variant: 'fail',
  tcbinfo_name_case: 'fail',
  tcbinfo_not_object: 'incomplete',
  tcbinfo_repeated_case_null: 'fail',
  tcbinfo_repeated_null: 'fail',
  url_escaped: 'pass',
  url_lone_surrogate_escape: 'incomplete',
  url_repeated_null: 'pass',
};

// Where this verifier does not follow pcverify, on purpose: name → [pcverify, here, why].
export const DIVERGES = {};

/** This verifier's verdict on a capture: pass, incomplete or fail. */
export function verdict(raw, capture, floor) {
  try {
    verifyArchived(raw, capture, floor);
  } catch (e) {
    return e instanceof CannotVerify ? 'incomplete' : 'fail';
  }
  return 'pass';
}
