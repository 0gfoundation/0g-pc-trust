// The certificate file and quote.json get the reading pcverify gives them.
//
// Neither file is signed as a whole: the certificate file is the gateway's, and
// quote.json wraps the one thing Intel signs (the quote) in JSON the gateway writes,
// beside an event log that is only as good as its replay. So two verifiers agree on a
// record only if they read those bytes the same way. pcverify reads them with Go
// (0g-pc-e2ee client/evidence):
//
// - the certificate file with parseCertChain: every block encoding/pem decodes, in file
//   order, skipping a block it cannot read and any that is not a CERTIFICATE; each
//   CERTIFICATE must parse as one (x509.ParseCertificate), and the first is the leaf;
// - quote.json's quote with attest.DecodeQuoteResponse, and its event log with
//   eventLogOf and replayRTMR3, both encoding/json into structs: member names match
//   case-insensitively, a repeated member is read again, null leaves a field as it was,
//   a value of the wrong type anywhere in the log is an error, and invalid UTF-8 reads
//   as U+FFFD;
// - a key-provider event's payload with parseKeyProvider, the same way.
//
// Each case changes one thing in positive-staging-side-b's certificate file or
// quote.json, or writes a key-provider payload. EXPECTED is what pcverify reads, at
// web.yml's PCVERIFY_REF: for a certificate file the chain's length and its leaf's
// digest; for quote.json the quote's; for an event log "none" (V5 incomplete), "error"
// (V5 fails) or the RTMR3 entries it replays and what they replay to; for a key-provider
// payload its kind and id. scripts/evidence-parity.mjs re-records it from a checkout:
// run it after changing a case or moving PCVERIFY_REF. The cases and their readings are
// the Python SDK's (sdk/python/tests/test_evidence_parity.py), case for case.
//
// Not a test file itself: test/evidence-parity.test.js runs it, and the recorder
// imports it.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pemCertificates } from '../src/attest/x509.js';
import { decodeQuoteJson } from '../src/dstack/evidence.js';
import { NoEventLog, eventLogOf, parseKeyProvider, replayEntries } from '../src/dstack/mrconfig.js';
import { VECTORS, content } from './e2ee.js';

const VECTOR = 'positive-staging-side-b.json';

/** JSON text, written as is. */
class Raw {
  constructor(text) {
    this.text = text;
  }
}

const enc = (v) => (v instanceof Raw ? v.text : JSON.stringify(v));
/** A JSON object from [name, value] pairs: repeated names stay repeated, a Raw name is written as is. */
const text = (members) => `{${members.map(([k, v]) => `${enc(k)}:${enc(v)}`).join(',')}}`;
const utf8 = (s) => Buffer.from(s, 'utf8');
const cat = (...bs) => Buffer.concat(bs.map((b) => (typeof b === 'string' ? Buffer.from(b, 'latin1') : b)));
/** b with its first (or every) `from` replaced by `to`. */
function replaceBytes(b, from, to, all = false) {
  const parts = [];
  let i = 0;
  for (;;) {
    const j = b.indexOf(from, i);
    if (j < 0) break;
    parts.push(b.subarray(i, j), to);
    i = j + from.length;
    if (!all) break;
  }
  parts.push(b.subarray(i));
  return Buffer.concat(parts);
}

/** The vector's certificate file and its quote.json. */
export function vectorFiles() {
  const v = JSON.parse(readFileSync(join(VECTORS, VECTOR), 'utf8'));
  const { files } = v.records[0];
  return { pem: content(files[`bundle/cert-${v.domain}.pem`]), quoteJson: content(files['bundle/quote.json']) };
}

// ---- the certificate file ----

const b64 = (der) => Buffer.from(der.toString('base64'), 'latin1');
function lines(b) {
  const out = [];
  for (let i = 0; i < b.length; i += 64) out.push(b.subarray(i, i + 64), Buffer.from('\n'));
  return Buffer.concat(out);
}

function block(der, typ = 'CERTIFICATE', { body, headers = '', end } = {}) {
  return cat(`-----BEGIN ${typ}-----\n`, headers, body ?? lines(b64(der)), `-----END ${end ?? typ}-----\n`);
}

function certCases(pem) {
  const ders = [...pem.toString('latin1').matchAll(/-----BEGIN CERTIFICATE-----\n([\s\S]*?)-----END CERTIFICATE-----\n/g)].map((m) =>
    Buffer.from(m[1], 'base64'));
  if (ders.length < 3 || !Buffer.concat(ders.map((d) => block(d))).equals(pem)) throw new Error("the vector's file is not canonical PEM");
  const [leaf, inter, ...more] = ders;
  const rest = Buffer.concat(more.map((d) => block(d)));
  const paddedAt = ders.findIndex((d, i) => i > 0 && d.length % 3 !== 0);
  const padded = ders[paddedAt];
  const unpadded = lines(Buffer.from(padded.toString('base64').replace(/=+$/, ''), 'latin1'));
  const spki = Buffer.from('MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=', 'base64');
  const at = (i, b) => Buffer.concat(ders.map((d, j) => (j === i ? b : block(d))));
  const badChar = (der) => {
    const b = lines(b64(der));
    return cat(b.subarray(0, 100), '!', b.subarray(100));
  };
  const leafBlock = block(leaf);
  const leafBody = lines(b64(leaf));
  return {
    cert_genuine: pem,
    cert_leaf_only: leafBlock,
    cert_leaf_twice: cat(leafBlock, pem),
    // The intermediates are not read beyond parsing, so this verifier read only the
    // leaf: a broken one passed here and failed in pcverify.
    cert_intermediate_truncated: at(1, block(inter.subarray(0, -10))),
    cert_last_truncated: at(ders.length - 1, block(ders.at(-1).subarray(0, -10))),
    cert_intermediate_trailing_byte: at(1, block(cat(inter, Buffer.from([0])))),
    cert_intermediate_not_a_certificate: at(1, block(spki)),
    cert_intermediate_empty: at(1, block(Buffer.alloc(0))),
    cert_leaf_truncated: at(0, block(leaf.subarray(0, -10))),
    cert_leaf_not_a_certificate: at(0, block(spki)),
    // encoding/pem passes over a block whose base64 it cannot read.
    cert_intermediate_bad_base64: at(1, block(inter, undefined, { body: badChar(inter) })),
    cert_intermediate_missing_padding: at(paddedAt, block(padded, undefined, { body: unpadded })),
    cert_intermediate_extra_padding: at(1, block(inter, undefined, { body: cat(lines(b64(inter)), '==\n') })),
    cert_leaf_bad_base64: at(0, block(leaf, undefined, { body: badChar(leaf) })),
    cert_only_bad_base64: block(leaf, undefined, { body: badChar(leaf) }),
    // ... and over one whose END line names another type.
    cert_leaf_end_mismatch: at(0, block(leaf, undefined, { end: 'X509 CERTIFICATE' })),
    cert_intermediate_end_mismatch: at(1, block(inter, undefined, { end: 'CERTIFICATE REQUEST' })),
    cert_leaf_end_trailing_text: at(0, cat(leafBlock.subarray(0, -1), ' x\n')),
    cert_leaf_end_trailing_space: at(0, cat(leafBlock.subarray(0, -1), ' \t\n')),
    // A BEGIN line counts only at the start of a line.
    cert_leaf_begin_indented: cat('  ', pem),
    cert_leaf_begin_mid_line: cat('x', pem),
    cert_leaf_begin_trailing_space: at(0, replaceBytes(leafBlock, Buffer.from('-----\n'), Buffer.from('----- \t\n'))),
    cert_lowercase_begin: cat(replaceBytes(leafBlock, Buffer.from('BEGIN CERTIFICATE'), Buffer.from('begin certificate'), true), rest),
    // Headers are read past; the block's type alone decides.
    cert_leaf_headers: at(0, block(leaf, undefined, { headers: 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n' })),
    cert_leaf_header_no_blank_line: at(0, block(leaf, undefined, { headers: 'Comment: x\n' })),
    cert_other_block_first: cat(block(spki, 'PUBLIC KEY'), pem),
    cert_other_type_only: block(leaf, 'X509 CERTIFICATE'),
    cert_trusted_certificate: cat(block(leaf, 'TRUSTED CERTIFICATE'), rest),
    cert_preamble: cat('Bag Attributes\n    friendlyName: x\nsubject=/CN=x\n', pem, 'trailing\n'),
    cert_crlf: replaceBytes(pem, Buffer.from('\n'), Buffer.from('\r\n'), true),
    cert_spaces_in_base64: at(0, block(leaf, undefined, { body: replaceBytes(leafBody, Buffer.from('\n'), Buffer.from(' \t\n'), true) })),
    cert_space_mid_base64: at(0, block(leaf, undefined, { body: cat(leafBody.subarray(0, 30), ' ', leafBody.subarray(30)) })),
    cert_one_line_base64: at(0, block(leaf, undefined, { body: cat(b64(leaf), '\n') })),
    cert_no_final_newline: pem.subarray(0, -1),
    cert_empty: Buffer.alloc(0),
    cert_text_only: Buffer.from('hello\n'),
  };
}

// ---- quote.json: the quote ----

const quoteMembers = (quoteJson) => Object.entries(JSON.parse(quoteJson.toString('utf8')));

function quoteCases(quoteJson) {
  const m = quoteMembers(quoteJson);
  if (m[0][0] !== 'quote') throw new Error('quote.json starts with its quote');
  const q = m[0][1];
  const put = (members) => utf8(text(members));
  const named = (name) => put([[name, q], ...m.slice(1)]);
  return {
    quote_genuine: quoteJson,
    quote_rebuilt: put(m),
    quote_upper_name: named('QUOTE'),
    quote_title_name: named('Quote'),
    quote_escaped_name: named(new Raw('"\\u0071uote"')),
    quote_then_null: put([...m, ['quote', null]]),
    quote_then_case_null: put([...m, ['QUOTE', null]]),
    quote_then_other_case: put([...m, ['QUOTE', '0400']]),
    quote_then_bad: put([...m, ['quote', 'zz']]),
    quote_case_then_genuine: put([['QUOTE', 'zz'], ...m]),
    quote_number: put([['quote', 5], ...m.slice(1)]),
    quote_empty: put([['quote', ''], ...m.slice(1)]),
    quote_null: put([['quote', null], ...m.slice(1)]),
    quote_missing: put(m.slice(1)),
    quote_upper_hex: put([['quote', q.toUpperCase()], ...m.slice(1)]),
    quote_odd_hex: put([['quote', q.slice(0, -1)], ...m.slice(1)]),
    quote_hex_space: put([['quote', `${q.slice(0, 10)} ${q.slice(10)}`], ...m.slice(1)]),
    quote_invalid_utf8_elsewhere: replaceBytes(put(m), Buffer.from('"vm_config":"'), cat('"vm_config":"', Buffer.from([0xff, 0xfe]))),
    quote_invalid_utf8_name: cat(put(m).subarray(0, -1), ',"x', Buffer.from([0xff]), '":1}'),
    quote_lone_surrogate_elsewhere: put([...m, ['x', new Raw('"\\ud800"')]]),
    quote_nan_elsewhere: put([...m, ['x', new Raw('NaN')]]),
    quote_infinity_elsewhere: put([...m, ['x', new Raw('-Infinity')]]),
    quote_huge_number_elsewhere: put([...m, ['x', new Raw('1e999')]]),
    quote_top_array: cat('[', put(m), ']'),
    quote_top_null: Buffer.from('null'),
    quote_top_string: utf8(JSON.stringify(text(m))),
    quote_trailing_garbage: cat(quoteJson, ' x'),
    quote_trailing_whitespace: cat(quoteJson, ' \r\n\t'),
    quote_bom: cat(Buffer.from([0xef, 0xbb, 0xbf]), quoteJson),
  };
}

// ---- quote.json: the event log ----

const MARK = '@@MARK@@';

function logCases(quoteJson) {
  const m = quoteMembers(quoteJson);
  const others = m.filter(([k]) => k !== 'event_log');
  const [[, logText]] = m.filter(([k]) => k === 'event_log');
  const entries = JSON.parse(logText).map((e) => Object.entries(e));
  // r: an RTMR3 entry with a payload, f: a firmware entry.
  const get = (e, k) => Object.fromEntries(e)[k];
  const r = entries.findIndex((e) => get(e, 'imr') === 3 && get(e, 'event_payload'));
  const f = entries.findIndex((e) => get(e, 'imr') !== 3);
  if (r < 0 || f < 0) throw new Error('the log has an RTMR3 entry with a payload and a firmware entry');
  const put = (members) => utf8(text(members));
  const logJson = (es) => `[${es.map((e) => (e instanceof Raw ? e.text : text(e))).join(',')}]`;
  const withLog = (es, { asArray = false } = {}) => {
    const s = logJson(es);
    return put([['event_log', asArray ? new Raw(s) : s], ...others]);
  };
  const edit = (i, fn, kw) => withLog(entries.map((e, j) => (j === i ? fn([...e]) : e)), kw);
  const rename = (i, old, neu, kw) => edit(i, (e) => e.map(([k, v]) => [k === old ? neu : k, v]), kw);
  const setv = (i, name, value, kw) => edit(i, (e) => e.map(([k, v]) => [k, k === name ? value : v]), kw);
  const add = (i, name, value, kw) => edit(i, (e) => [...e, [name, value]], kw);
  const insert = (x) => withLog([entries[0], x, ...entries.slice(1)]);
  const payload = get(entries[r], 'event_payload');
  const ev = get(entries[r], 'event');
  const mark = (b) => replaceBytes(b, utf8(MARK), Buffer.from([0xff]));
  const tcbInfo = (members) => ['tcb_info', new Raw(text(members))];
  return {
    log_genuine: quoteJson,
    log_rebuilt: withLog(entries),
    log_as_array: withLog(entries, { asArray: true }),
    log_empty_array: withLog([]),
    log_in_tcb_info: put([...others, tcbInfo([['event_log', logText]])]),
    log_in_tcb_info_string: put([...others, ['tcb_info', text([['event_log', logText]])]]),
    log_in_tcb_info_array: put([...others, tcbInfo([['event_log', new Raw(logJson(entries))]])]),
    log_in_tcb_info_upper: put([...others, tcbInfo([['EVENT_LOG', logText]])]),
    log_in_tcb_info_upper_member: put([...others, ['TCB_INFO', new Raw(text([['event_log', logText]]))]]),
    log_and_tcb_info: put([...m, tcbInfo([['event_log', logJson(entries.slice(0, 1))]])]),
    log_empty_and_tcb_info: put([['event_log', ''], ...others, tcbInfo([['event_log', logText]])]),
    log_absent: put(others),
    log_null: put([['event_log', null], ...others]),
    log_empty_string: put([['event_log', ''], ...others]),
    log_string_null: put([['event_log', 'null'], ...others]),
    log_string_spaces: put([['event_log', ' \t '], ...others]),
    log_string_nbsp_null: put([['event_log', '\u00a0null\u2003'], ...others]),
    log_string_quoted_empty: put([['event_log', '""'], ...others]),
    log_string_twice: put([['event_log', JSON.stringify(logText)], ...others]),
    log_upper_name: put([['EVENT_LOG', logText], ...others]),
    log_then_null: put([...m, ['event_log', null]]),
    log_then_case_null: put([...m, ['Event_Log', null]]),
    log_null_then_log: put([['event_log', null], ...m]),
    log_then_empty: put([...m, ['event_log', '']]),
    log_tcb_info_empty: put([...others, ['tcb_info', new Raw('{}')]]),
    log_tcb_info_null: put([...others, ['tcb_info', null]]),
    log_tcb_info_array: put([...others, ['tcb_info', new Raw('[1]')]]),
    log_tcb_info_number: put([...others, ['tcb_info', 5]]),
    log_tcb_info_garbage_string: put([...others, ['tcb_info', 'abc']]),
    log_tcb_info_string_of_string: put([...others, ['tcb_info', '"x"']]),
    log_tcb_info_string_spaces: put([...others, ['tcb_info', '  ']]),
    log_top_array: cat('[', quoteJson, ']'),
    log_top_null: Buffer.from('null'),
    log_not_array: put([['event_log', '{}'], ...others]),
    log_number: put([['event_log', 5], ...others]),
    log_entry_null: insert(new Raw('null')),
    log_entry_number: insert(new Raw('5')),
    log_entry_string: insert(new Raw('"x"')),
    log_entry_array: insert(new Raw('[]')),
    log_entry_empty_object: insert(new Raw('{}')),
    // Names match case-insensitively.
    log_imr_upper: rename(r, 'imr', 'IMR'),
    log_event_upper: rename(r, 'event', 'Event'),
    log_event_type_upper: rename(r, 'event_type', 'EVENT_TYPE'),
    log_payload_upper: rename(r, 'event_payload', 'Event_Payload'),
    log_imr_escaped_name: rename(r, 'imr', new Raw('"\\u0069mr"')),
    // The registers are integers: Go takes no 3.0, no "3" and no true.
    log_imr_float: setv(r, 'imr', new Raw('3.0')),
    log_imr_exponent: setv(r, 'imr', new Raw('3e0')),
    log_imr_string: setv(r, 'imr', '3'),
    log_imr_true: setv(r, 'imr', true),
    log_imr_null: setv(r, 'imr', null),
    log_imr_negative: setv(r, 'imr', -1),
    log_imr_huge: setv(f, 'imr', new Raw(`1${'0'.repeat(30)}`)),
    log_firmware_imr_float: setv(f, 'imr', new Raw('0.0')),
    log_firmware_imr_string: setv(f, 'imr', '0'),
    log_imr_repeated: add(f, 'imr', 3),
    log_imr_case_repeated: add(r, 'IMR', 0),
    log_imr_then_null: add(r, 'imr', null),
    log_event_type_negative: setv(r, 'event_type', -1),
    log_event_type_too_big: setv(r, 'event_type', 2 ** 32),
    log_event_type_max: setv(r, 'event_type', 2 ** 32 - 1),
    log_event_type_float: setv(r, 'event_type', new Raw('134217729.0')),
    log_event_type_null: setv(r, 'event_type', null),
    log_firmware_event_type_string: setv(f, 'event_type', 'x'),
    log_event_number: setv(r, 'event', 5),
    log_event_null: setv(r, 'event', null),
    log_event_then_case: add(r, 'EVENT', 'other'),
    log_payload_null: setv(r, 'event_payload', null),
    log_payload_upper_hex: setv(r, 'event_payload', payload.toUpperCase()),
    log_payload_odd: setv(r, 'event_payload', `${payload}a`),
    log_payload_space: setv(r, 'event_payload', `${payload.slice(0, 2)} ${payload.slice(2)}`),
    log_firmware_payload_number: setv(f, 'event_payload', 5),
    log_digest_number: setv(r, 'digest', 5),
    log_unknown_nan: add(r, 'x', new Raw('NaN')),
    log_unknown_nested: add(r, 'x', new Raw('{"y":[1,{"z":null}]}')),
    // A string that is not UTF-8 reads as U+FFFD, and so does a lone surrogate escape,
    // inside the log's string or in a log written as an array.
    log_event_invalid_utf8: mark(setv(r, 'event', MARK + ev)),
    log_event_invalid_utf8_array: mark(setv(r, 'event', MARK + ev, { asArray: true })),
    log_event_lone_surrogate: setv(r, 'event', new Raw('"\\ud800"')),
    log_event_lone_surrogate_array: setv(r, 'event', new Raw('"\\ud800"'), { asArray: true }),
    log_event_outer_surrogate: replaceBytes(setv(r, 'event', MARK + ev), utf8(MARK), utf8('\\ud800')),
  };
}

function kpCases(quoteJson) {
  const m = Object.fromEntries(quoteMembers(quoteJson));
  const [kp] = JSON.parse(m.event_log).filter((e) => e.event === 'key-provider').map((e) => Buffer.from(e.event_payload, 'hex'));
  const { name, id } = JSON.parse(kp.toString('utf8'));
  const put = (members) => utf8(text(members));
  const genuine = put([['name', name], ['id', id]]);
  return {
    kp_genuine: kp,
    kp_rebuilt: genuine,
    kp_upper_names: put([['NAME', name], ['ID', id]]),
    kp_name_then_null: put([['name', name], ['id', id], ['name', null]]),
    kp_id_then_null: put([['name', name], ['id', id], ['Id', null]]),
    kp_name_case_repeat: put([['name', name], ['id', id], ['NAME', 'tpm']]),
    kp_name_number: put([['name', 5], ['id', id]]),
    kp_id_number: put([['name', name], ['id', 5]]),
    kp_missing_id: put([['name', name]]),
    kp_local_sgx: put([['name', 'local-sgx'], ['id', '']]),
    kp_unknown_name: put([['name', name.toUpperCase()], ['id', id]]),
    kp_upper_hex_id: put([['name', name], ['id', 'ABCDEF']]),
    kp_odd_hex_id: put([['name', name], ['id', 'abc']]),
    kp_null: Buffer.from('null'),
    kp_array: Buffer.from('[]'),
    kp_string: Buffer.from('"kms"'),
    kp_invalid_utf8_elsewhere: cat(genuine.subarray(0, -1), ',"x":"', Buffer.from([0xff]), '"}'),
    kp_invalid_utf8_id: cat(put([['name', name]]).subarray(0, -1), ',"id":"ab', Buffer.from([0xff]), '"}'),
    kp_nan_elsewhere: put([['name', name], ['id', id], ['x', new Raw('NaN')]]),
    kp_trailing: cat(genuine, ' x'),
    kp_bom: cat(Buffer.from([0xef, 0xbb, 0xbf]), genuine),
    kp_empty: Buffer.alloc(0),
  };
}

/** Every case, by name. */
export function cases(pem, quoteJson) {
  const out = new Map();
  for (const group of [certCases(pem), quoteCases(quoteJson), logCases(quoteJson), kpCases(quoteJson)]) {
    for (const [k, v] of Object.entries(group)) {
      if (out.has(k)) throw new Error(`case ${k} twice`);
      out.set(k, v);
    }
  }
  return out;
}

const short = (b) => createHash('sha256').update(b).digest('hex').slice(0, 16);

/** What this verifier reads in case `name`, in EXPECTED's terms. */
export function reading(name, b) {
  // A TypeError is a bug here, not a reading.
  const attempt = (fn, ...outcomes) => {
    try {
      return fn();
    } catch (e) {
      if (e instanceof TypeError) throw e;
      for (const [cls, said] of outcomes) if (e instanceof cls) return said;
      return 'error';
    }
  };
  if (name.startsWith('cert_')) {
    return attempt(() => {
      const chain = pemCertificates(b);
      return `${chain.length} ${short(chain[0])}`;
    });
  }
  if (name.startsWith('quote_')) {
    return attempt(() => {
      const q = decodeQuoteJson(b);
      return `ok ${q.length} ${short(q)}`;
    });
  }
  if (name.startsWith('log_')) {
    return attempt(() => {
      const [mr, events] = replayEntries(eventLogOf(b));
      return `ok ${events.length} ${mr.subarray(0, 8).toString('hex')}`;
    }, [NoEventLog, 'none']);
  }
  if (name.startsWith('kp_')) {
    return attempt(() => {
      const { keyProvider, keyProviderId } = parseKeyProvider(b);
      return `${keyProvider} ${keyProviderId}`;
    });
  }
  throw new Error(name);
}

export const EXPECTED = {
  cert_crlf: '4 05bd9f458eff6f6d',
  cert_empty: 'error',
  cert_genuine: '4 05bd9f458eff6f6d',
  cert_intermediate_bad_base64: '3 05bd9f458eff6f6d',
  cert_intermediate_empty: 'error',
  cert_intermediate_end_mismatch: '3 05bd9f458eff6f6d',
  cert_intermediate_extra_padding: '3 05bd9f458eff6f6d',
  cert_intermediate_missing_padding: '3 05bd9f458eff6f6d',
  cert_intermediate_not_a_certificate: 'error',
  cert_intermediate_trailing_byte: 'error',
  cert_intermediate_truncated: 'error',
  cert_last_truncated: 'error',
  cert_leaf_bad_base64: '3 a2372d06431e9716',
  cert_leaf_begin_indented: '3 a2372d06431e9716',
  cert_leaf_begin_mid_line: '3 a2372d06431e9716',
  cert_leaf_begin_trailing_space: '4 05bd9f458eff6f6d',
  cert_leaf_end_mismatch: '3 a2372d06431e9716',
  cert_leaf_end_trailing_space: '4 05bd9f458eff6f6d',
  cert_leaf_end_trailing_text: '3 a2372d06431e9716',
  cert_leaf_header_no_blank_line: '4 05bd9f458eff6f6d',
  cert_leaf_headers: '4 05bd9f458eff6f6d',
  cert_leaf_not_a_certificate: 'error',
  cert_leaf_only: '1 05bd9f458eff6f6d',
  cert_leaf_truncated: 'error',
  cert_leaf_twice: '5 05bd9f458eff6f6d',
  cert_lowercase_begin: '2 0fc0901cca2bae9e',
  cert_no_final_newline: '4 05bd9f458eff6f6d',
  cert_one_line_base64: '4 05bd9f458eff6f6d',
  cert_only_bad_base64: 'error',
  cert_other_block_first: '4 05bd9f458eff6f6d',
  cert_other_type_only: 'error',
  cert_preamble: '4 05bd9f458eff6f6d',
  cert_space_mid_base64: '4 05bd9f458eff6f6d',
  cert_spaces_in_base64: '4 05bd9f458eff6f6d',
  cert_text_only: 'error',
  cert_trusted_certificate: '2 0fc0901cca2bae9e',
  kp_array: 'error',
  kp_bom: 'error',
  kp_empty: 'error',
  kp_genuine: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_id_number: 'error',
  kp_id_then_null: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_invalid_utf8_elsewhere: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_invalid_utf8_id: 'error',
  kp_local_sgx: 'local ',
  kp_missing_id: 'kms ',
  kp_name_case_repeat: 'tpm 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_name_number: 'error',
  kp_name_then_null: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_nan_elsewhere: 'error',
  kp_null: 'error',
  kp_odd_hex_id: 'error',
  kp_rebuilt: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  kp_string: 'error',
  kp_trailing: 'error',
  kp_unknown_name: 'error',
  kp_upper_hex_id: 'kms ABCDEF',
  kp_upper_names: 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
  log_absent: 'none',
  log_and_tcb_info: 'ok 11 e5bfb09cedf978fa',
  log_as_array: 'ok 11 e5bfb09cedf978fa',
  log_digest_number: 'ok 11 e5bfb09cedf978fa',
  log_empty_and_tcb_info: 'ok 11 e5bfb09cedf978fa',
  log_empty_array: 'ok 0 0000000000000000',
  log_empty_string: 'none',
  log_entry_array: 'error',
  log_entry_empty_object: 'ok 11 e5bfb09cedf978fa',
  log_entry_null: 'ok 11 e5bfb09cedf978fa',
  log_entry_number: 'error',
  log_entry_string: 'error',
  log_event_invalid_utf8: 'ok 11 a5709d1e79c1f770',
  log_event_invalid_utf8_array: 'ok 11 a5709d1e79c1f770',
  log_event_lone_surrogate: 'ok 11 47f645184e20e975',
  log_event_lone_surrogate_array: 'ok 11 47f645184e20e975',
  log_event_null: 'ok 11 10cc449c0ffb1661',
  log_event_number: 'error',
  log_event_outer_surrogate: 'ok 11 a5709d1e79c1f770',
  log_event_then_case: 'ok 11 fb22bbaa7d6ded31',
  log_event_type_float: 'error',
  log_event_type_max: 'ok 11 3c78fb227531f884',
  log_event_type_negative: 'error',
  log_event_type_null: 'ok 11 a9eccaaf099637b4',
  log_event_type_too_big: 'error',
  log_event_type_upper: 'ok 11 e5bfb09cedf978fa',
  log_event_upper: 'ok 11 e5bfb09cedf978fa',
  log_firmware_event_type_string: 'error',
  log_firmware_imr_float: 'error',
  log_firmware_imr_string: 'error',
  log_firmware_payload_number: 'error',
  log_genuine: 'ok 11 e5bfb09cedf978fa',
  log_imr_case_repeated: 'ok 10 d92d5a45de524e4a',
  log_imr_escaped_name: 'ok 11 e5bfb09cedf978fa',
  log_imr_exponent: 'error',
  log_imr_float: 'error',
  log_imr_huge: 'error',
  log_imr_negative: 'ok 10 d92d5a45de524e4a',
  log_imr_null: 'ok 10 d92d5a45de524e4a',
  log_imr_repeated: 'ok 12 d6a82b99068ee039',
  log_imr_string: 'error',
  log_imr_then_null: 'ok 11 e5bfb09cedf978fa',
  log_imr_true: 'error',
  log_imr_upper: 'ok 11 e5bfb09cedf978fa',
  log_in_tcb_info: 'ok 11 e5bfb09cedf978fa',
  log_in_tcb_info_array: 'ok 11 e5bfb09cedf978fa',
  log_in_tcb_info_string: 'ok 11 e5bfb09cedf978fa',
  log_in_tcb_info_upper: 'ok 11 e5bfb09cedf978fa',
  log_in_tcb_info_upper_member: 'ok 11 e5bfb09cedf978fa',
  log_not_array: 'error',
  log_null: 'none',
  log_null_then_log: 'ok 11 e5bfb09cedf978fa',
  log_number: 'error',
  log_payload_null: 'ok 11 e39cf88b6f56094e',
  log_payload_odd: 'error',
  log_payload_space: 'error',
  log_payload_upper: 'ok 11 e5bfb09cedf978fa',
  log_payload_upper_hex: 'ok 11 e5bfb09cedf978fa',
  log_rebuilt: 'ok 11 e5bfb09cedf978fa',
  log_string_nbsp_null: 'none',
  log_string_null: 'none',
  log_string_quoted_empty: 'none',
  log_string_spaces: 'none',
  log_string_twice: 'error',
  log_tcb_info_array: 'error',
  log_tcb_info_empty: 'none',
  log_tcb_info_garbage_string: 'error',
  log_tcb_info_null: 'none',
  log_tcb_info_number: 'error',
  log_tcb_info_string_of_string: 'error',
  log_tcb_info_string_spaces: 'none',
  log_then_case_null: 'none',
  log_then_empty: 'none',
  log_then_null: 'none',
  log_top_array: 'error',
  log_top_null: 'none',
  log_unknown_nan: 'error',
  log_unknown_nested: 'ok 11 e5bfb09cedf978fa',
  log_upper_name: 'ok 11 e5bfb09cedf978fa',
  quote_bom: 'error',
  quote_case_then_genuine: 'ok 5006 504bf73276e1c84f',
  quote_empty: 'error',
  quote_escaped_name: 'ok 5006 504bf73276e1c84f',
  quote_genuine: 'ok 5006 504bf73276e1c84f',
  quote_hex_space: 'error',
  quote_huge_number_elsewhere: 'ok 5006 504bf73276e1c84f',
  quote_infinity_elsewhere: 'error',
  quote_invalid_utf8_elsewhere: 'ok 5006 504bf73276e1c84f',
  quote_invalid_utf8_name: 'ok 5006 504bf73276e1c84f',
  quote_lone_surrogate_elsewhere: 'ok 5006 504bf73276e1c84f',
  quote_missing: 'error',
  quote_nan_elsewhere: 'error',
  quote_null: 'error',
  quote_number: 'error',
  quote_odd_hex: 'error',
  quote_rebuilt: 'ok 5006 504bf73276e1c84f',
  quote_then_bad: 'error',
  quote_then_case_null: 'ok 5006 504bf73276e1c84f',
  quote_then_null: 'ok 5006 504bf73276e1c84f',
  quote_then_other_case: 'ok 2 c0ba8a33ac67f44a',
  quote_title_name: 'ok 5006 504bf73276e1c84f',
  quote_top_array: 'error',
  quote_top_null: 'error',
  quote_top_string: 'error',
  quote_trailing_garbage: 'error',
  quote_trailing_whitespace: 'ok 5006 504bf73276e1c84f',
  quote_upper_hex: 'ok 5006 504bf73276e1c84f',
  quote_upper_name: 'ok 5006 504bf73276e1c84f',
};

// Where this verifier does not follow pcverify, on purpose: name -> [pcverify, here, why].
export const DIVERGES = {};
