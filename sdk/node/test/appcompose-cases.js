// An app-compose.json gets the verdict pcverify gives it in V6.
//
// The app-compose is authenticated by its digest alone (the quote binds sha256 of its
// bytes), so the gateway's operator writes it, and two verifiers agree on it only if
// they read those bytes the same way. pcverify decodes it with encoding/json into a
// struct of three fields (0g-pc-e2ee client/evidence VerifyAppCompose): member names
// match case-insensitively, a repeated member is read again, null leaves a field as it
// was, a member of the wrong type for name, docker_compose_file or allowed_envs is an
// error, and invalid UTF-8 reads as U+FFFD. Then strings.TrimSpace decides whether
// there is a docker-compose at all, and MatchCompose compares its bytes with each
// release's.
//
// Each case changes one thing in positive-staging-side-b's app-compose. EXPECTED is
// pcverify's verdict on it at web.yml's PCVERIFY_REF, in the terms of
// checkCodeIdentityArchived: "no docker-compose" and "unreleased" fail the step,
// "incomplete" is an app-compose that would not decode, "release <label>" passes.
// scripts/appcompose-parity.mjs re-records it from a checkout: run it after changing a
// case or moving PCVERIFY_REF. The cases and their verdicts are the Python SDK's
// (sdk/python/tests/test_appcompose_parity.py), case for case.
//
// Not a test file itself: test/appcompose-parity.test.js runs it, and the recorder
// imports it.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { matchCompose, verifyAppCompose } from '../src/dstack/appcompose.js';
import { VECTORS, content } from './e2ee.js';

const VECTOR = 'positive-staging-side-b.json';

const OTHER = 'services:\n  other:\n    image: example/other\n';
const ODD = 'services:\n  odd: {}\n';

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

/** The vector's app-compose and its release's docker-compose.release.yml. */
export function vectorAppCompose() {
  const v = JSON.parse(readFileSync(join(VECTORS, VECTOR), 'utf8'));
  const [ac] = Object.values(v.app_compose);
  const [rel] = v.approval.releases;
  return { raw: content(ac), releaseYml: content(rel.docker_compose_release_yml) };
}

/**
 * The release list every case is compared with, in the order MatchCompose tries it (the
 * recorder reads it back sorted by label).
 */
export function releases(releaseYml) {
  return [
    { label: 'genuine', content: releaseYml },
    { label: 'odd-bytes', content: Buffer.from(ODD.replace('{}', '\xff'), 'latin1') },
    { label: 'odd-one-fffd', content: utf8(ODD.replace('{}', '�')) },
    { label: 'odd-two-fffd', content: utf8(ODD.replace('{}', '��')) },
    { label: 'other', content: utf8(OTHER) },
  ];
}

export function cases(raw) {
  const parsed = JSON.parse(raw.toString('utf8'));
  const base = Object.entries(parsed);
  const dc = parsed.docker_compose_file;
  const out = new Map([['genuine', Buffer.from(raw)]]);
  const set = (name, b) => {
    if (out.has(name)) throw new Error(`case ${name} twice`);
    out.set(name, b);
  };
  const put = (name, members, { prefix = '', suffix = '' } = {}) =>
    set(name, Buffer.concat([Buffer.from(prefix, 'latin1'), utf8(text(members)), Buffer.from(suffix, 'latin1')]));
  const swap = (field, value, key) => base.map(([k, v]) => (k === field ? [key ?? k, value] : [k, v]));
  const drop = (field) => base.filter(([k]) => k !== field);

  put('reserialized', base);

  // Which names read as docker_compose_file.
  for (const [name, key] of Object.entries({
    dcf_upper: 'DOCKER_COMPOSE_FILE',
    dcf_mixed_case: 'Docker_Compose_File',
    dcf_long_s: 'docker_compoſe_file',
    dcf_kelvin_sign: 'docKer_compose_file',
    dcf_dotless_i: 'docker_compose_fıle',
    dcf_dotted_capital_i: 'docker_compose_fİle',
    dcf_no_underscores: 'dockercomposefile',
    dcf_hyphens: 'docker-compose-file',
    dcf_camel_case: 'dockerComposeFile',
    dcf_trailing_space: 'docker_compose_file ',
    dcf_escaped_name: new Raw('"docker\\u005fcompose_file"'),
    dcf_escaped_upper_name: new Raw('"\\u0044OCKER_COMPOSE_FILE"'),
  })) {
    put(name, swap('docker_compose_file', dc, key));
  }

  // A repeated member: the later reading over the earlier.
  put('dcf_twice_other_last', [...base, ['docker_compose_file', OTHER]]);
  put('dcf_twice_genuine_last', [['docker_compose_file', OTHER], ...base]);
  put('dcf_case_variant_last', [...base, ['DOCKER_COMPOSE_FILE', OTHER]]);
  put('dcf_case_variant_first', [['Docker_compose_file', OTHER], ...base]);
  put('dcf_null_last', [...base, ['docker_compose_file', null]]);
  put('dcf_null_first', [['docker_compose_file', null], ...base]);
  put('dcf_number_then_genuine', [['docker_compose_file', 1], ...base]);
  put('dcf_genuine_then_number', [...base, ['docker_compose_file', 1]]);
  put('dcf_genuine_then_case_variant_array', [...base, ['Docker_Compose_File', [OTHER]]]);

  // No docker-compose, as strings.TrimSpace sees it.
  put('dcf_null', swap('docker_compose_file', null));
  put('dcf_absent', drop('docker_compose_file'));
  put('dcf_empty', swap('docker_compose_file', ''));
  put('dcf_ascii_space', swap('docker_compose_file', ' \t\n\v\f\r'));
  put('dcf_unicode_space', swap('docker_compose_file', '\x85\xa0       　'));
  put('dcf_information_separators', swap('docker_compose_file', '\x1c\x1d\x1e\x1f'));
  put('dcf_zero_width_space', swap('docker_compose_file', '​'));
  put('dcf_mongolian_vowel_separator', swap('docker_compose_file', '᠎'));
  put('dcf_byte_order_mark', swap('docker_compose_file', '﻿'));
  put('dcf_escaped_nul', swap('docker_compose_file', '\x00'));
  put('dcf_next_line', swap('docker_compose_file', '\x85'));

  // The comparison with a release.
  put('dcf_other_release', swap('docker_compose_file', OTHER));
  put('dcf_unreleased', swap('docker_compose_file', `${OTHER}  # changed\n`));
  put('dcf_crlf', swap('docker_compose_file', dc.replaceAll('\n', '\r\n')));
  put('dcf_no_final_newline', swap('docker_compose_file', dc.replace(/\n+$/, '')));
  put('dcf_two_final_newlines', swap('docker_compose_file', `${dc}\n`));
  put('dcf_leading_space', swap('docker_compose_file', ` ${dc}`));
  put('dcf_lone_cr', swap('docker_compose_file', dc.replaceAll('\n', '\r')));
  put('dcf_fffd', swap('docker_compose_file', ODD.replace('{}', '�')));
  put('dcf_lone_surrogate_escape', swap('docker_compose_file', ODD.replace('{}', '\ud800')));
  put('dcf_surrogate_pair_escape', swap('docker_compose_file', ODD.replace('{}', '\u{1f600}')));

  // The wrong type for docker_compose_file.
  for (const [name, v] of Object.entries({
    dcf_number: 1,
    dcf_true: true,
    dcf_array: [dc],
    dcf_object: { a: dc },
    dcf_empty_array: [],
    dcf_float: new Raw('1.5'),
  })) {
    put(name, swap('docker_compose_file', v));
  }

  // name: a string or null.
  for (const [name, v] of Object.entries({
    name_string: 'gateway',
    name_null: null,
    name_number: 1,
    name_false: false,
    name_array: ['gateway'],
    name_object: {},
    name_empty_array: [],
  })) {
    put(name, swap('name', v));
  }
  put('name_upper_number', swap('name', 1, 'NAME'));
  put('name_absent', drop('name'));
  put('name_twice_number_last', [...base, ['Name', 7]]);

  // allowed_envs: an array of strings or null, elements strings or null.
  const envs = parsed.allowed_envs;
  for (const [name, v] of Object.entries({
    envs_null: null,
    envs_empty: [],
    envs_null_element: [...envs, null],
    envs_string: 'DOMAIN',
    envs_number_element: [...envs, 1],
    envs_object: { DOMAIN: 'x' },
    envs_nested_array: [envs],
    envs_bool_element: [true],
    envs_number: 0,
  })) {
    put(name, swap('allowed_envs', v));
  }
  put('envs_upper_string', swap('allowed_envs', 'DOMAIN', 'ALLOWED_ENVS'));
  put('envs_absent', drop('allowed_envs'));
  put('envs_twice_string_last', [...base, ['Allowed_Envs', 'DOMAIN']]);
  put('envs_twice_longer_then_shorter', [...base, ['allowed_envs', ['A']]]);

  // Members it does not read, whatever they hold.
  put('unknown_any_types', [...base, ['extra', { a: [1, 2.5, null, true, { b: 'c' }] }]]);
  put('unknown_known_name_wrong_type', swap('features', 7));
  put('unknown_huge_number', [...base, ['extra', new Raw('1e999')]]);
  put('unknown_long_integer', [...base, ['extra', new Raw('1'.repeat(400))]]);
  put('unknown_negative_zero', [...base, ['extra', new Raw('-0')]]);
  put('unknown_nan', [...base, ['extra', new Raw('NaN')]]);
  put('unknown_infinity', [...base, ['extra', new Raw('-Infinity')]]);
  put('unknown_leading_zero', [...base, ['extra', new Raw('01')]]);
  put('unknown_deep', [...base, ['extra', new Raw('['.repeat(200) + ']'.repeat(200))]]);

  // The document around the members.
  for (const [name, b] of Object.entries({
    top_null: 'null',
    top_empty_object: '{}',
    top_array: '[]',
    top_string: '"x"',
    top_number: '1',
    top_true: 'true',
    empty_input: '',
    only_whitespace: ' \n',
  })) {
    set(name, Buffer.from(b));
  }
  put('trailing_whitespace', base, { suffix: ' \t\r\n' });
  put('leading_whitespace', base, { prefix: '\n\t ' });
  put('trailing_data', base, { suffix: ' {}' });
  put('trailing_nul', base, { suffix: '\x00' });
  put('byte_order_mark', base, { prefix: '\xef\xbb\xbf' });
  put('form_feed_before', base, { prefix: '\x0c' });
  set('trailing_comma', utf8(`${text(base).slice(0, -1)},}`));
  set('single_quoted_name', utf8(`{'docker_compose_file':${JSON.stringify(dc)}}`));
  set('control_char_in_string', utf8(text(swap('docker_compose_file', new Raw('"a\x01b"')))));
  set('comment', utf8(`/* c */${text(base)}`));

  // Bytes that are not UTF-8.
  const MARK = '@@MARK@@';
  const rawMember = (field, value) => {
    const t = utf8(text(field in parsed ? swap(field, MARK) : [...base, [field, MARK]])).toString('latin1');
    return Buffer.from(t.replace(MARK, value.toString('latin1')), 'latin1');
  };
  const odd = (b) => Buffer.from(JSON.stringify(ODD.replace('{}', '@')).slice(1, -1).replace('@', b.toString('latin1')), 'latin1');
  for (const [name, b] of Object.entries({
    utf8_invalid_byte: [0xff],
    utf8_lone_continuation: [0x80],
    utf8_truncated_two_of_three: [0xe2, 0x82],
    utf8_truncated_three_of_four: [0xf0, 0x9f, 0x98],
    utf8_overlong_slash: [0xc0, 0xaf],
    utf8_encoded_surrogate: [0xed, 0xa0, 0x80],
    utf8_above_max: [0xf4, 0x90, 0x80, 0x80],
    utf8_bad_second_byte: [0xe2, 0x28, 0xa1],
  })) {
    set(`dcf_${name}`, rawMember('docker_compose_file', odd(Buffer.from(b))));
  }
  set('unknown_utf8_invalid', rawMember('extra', Buffer.from([0xff])));
  set('name_utf8_invalid', rawMember('name', Buffer.from([0xff])));
  const withKey = utf8(text([...base, ['@@KEY@@', OTHER]])).toString('latin1');
  set('key_utf8_invalid', Buffer.from(withKey.replace('@@KEY@@', 'docker_compose_file\xff'), 'latin1'));
  set('key_utf8_invalid_alone', Buffer.from(withKey.replace('@@KEY@@', '\xff'), 'latin1'));
  const t = utf8(text(base));
  set('outside_string_invalid_utf8', Buffer.concat([t.subarray(0, -1), Buffer.from([0xff, 0x7d])]));
  return out;
}

export const EXPECTED = {
  byte_order_mark: 'incomplete',
  comment: 'incomplete',
  control_char_in_string: 'incomplete',
  dcf_absent: 'no docker-compose',
  dcf_array: 'incomplete',
  dcf_ascii_space: 'no docker-compose',
  dcf_byte_order_mark: 'unreleased',
  dcf_camel_case: 'no docker-compose',
  dcf_case_variant_first: 'release genuine',
  dcf_case_variant_last: 'release other',
  dcf_crlf: 'release genuine',
  dcf_dotless_i: 'no docker-compose',
  dcf_dotted_capital_i: 'no docker-compose',
  dcf_empty: 'no docker-compose',
  dcf_empty_array: 'incomplete',
  dcf_escaped_name: 'release genuine',
  dcf_escaped_nul: 'unreleased',
  dcf_escaped_upper_name: 'release genuine',
  dcf_fffd: 'release odd-one-fffd',
  dcf_float: 'incomplete',
  dcf_genuine_then_case_variant_array: 'incomplete',
  dcf_genuine_then_number: 'incomplete',
  dcf_hyphens: 'no docker-compose',
  dcf_information_separators: 'unreleased',
  dcf_kelvin_sign: 'release genuine',
  dcf_leading_space: 'unreleased',
  dcf_lone_cr: 'unreleased',
  dcf_lone_surrogate_escape: 'release odd-one-fffd',
  dcf_long_s: 'release genuine',
  dcf_mixed_case: 'release genuine',
  dcf_mongolian_vowel_separator: 'unreleased',
  dcf_next_line: 'no docker-compose',
  dcf_no_final_newline: 'release genuine',
  dcf_no_underscores: 'no docker-compose',
  dcf_null: 'no docker-compose',
  dcf_null_first: 'release genuine',
  dcf_null_last: 'release genuine',
  dcf_number: 'incomplete',
  dcf_number_then_genuine: 'incomplete',
  dcf_object: 'incomplete',
  dcf_other_release: 'release other',
  dcf_surrogate_pair_escape: 'unreleased',
  dcf_trailing_space: 'no docker-compose',
  dcf_true: 'incomplete',
  dcf_twice_genuine_last: 'release genuine',
  dcf_twice_other_last: 'release other',
  dcf_two_final_newlines: 'unreleased',
  dcf_unicode_space: 'no docker-compose',
  dcf_unreleased: 'unreleased',
  dcf_upper: 'release genuine',
  dcf_utf8_above_max: 'unreleased',
  dcf_utf8_bad_second_byte: 'unreleased',
  dcf_utf8_encoded_surrogate: 'unreleased',
  dcf_utf8_invalid_byte: 'release odd-one-fffd',
  dcf_utf8_lone_continuation: 'release odd-one-fffd',
  dcf_utf8_overlong_slash: 'release odd-two-fffd',
  dcf_utf8_truncated_three_of_four: 'unreleased',
  dcf_utf8_truncated_two_of_three: 'release odd-two-fffd',
  dcf_zero_width_space: 'unreleased',
  empty_input: 'incomplete',
  envs_absent: 'release genuine',
  envs_bool_element: 'incomplete',
  envs_empty: 'release genuine',
  envs_nested_array: 'incomplete',
  envs_null: 'release genuine',
  envs_null_element: 'release genuine',
  envs_number: 'incomplete',
  envs_number_element: 'incomplete',
  envs_object: 'incomplete',
  envs_string: 'incomplete',
  envs_twice_longer_then_shorter: 'release genuine',
  envs_twice_string_last: 'incomplete',
  envs_upper_string: 'incomplete',
  form_feed_before: 'incomplete',
  genuine: 'release genuine',
  key_utf8_invalid: 'release genuine',
  key_utf8_invalid_alone: 'release genuine',
  leading_whitespace: 'release genuine',
  name_absent: 'release genuine',
  name_array: 'incomplete',
  name_empty_array: 'incomplete',
  name_false: 'incomplete',
  name_null: 'release genuine',
  name_number: 'incomplete',
  name_object: 'incomplete',
  name_string: 'release genuine',
  name_twice_number_last: 'incomplete',
  name_upper_number: 'incomplete',
  name_utf8_invalid: 'release genuine',
  only_whitespace: 'incomplete',
  outside_string_invalid_utf8: 'incomplete',
  reserialized: 'release genuine',
  single_quoted_name: 'incomplete',
  top_array: 'incomplete',
  top_empty_object: 'no docker-compose',
  top_null: 'no docker-compose',
  top_number: 'incomplete',
  top_string: 'incomplete',
  top_true: 'incomplete',
  trailing_comma: 'incomplete',
  trailing_data: 'incomplete',
  trailing_nul: 'incomplete',
  trailing_whitespace: 'release genuine',
  unknown_any_types: 'release genuine',
  unknown_deep: 'release genuine',
  unknown_huge_number: 'release genuine',
  unknown_infinity: 'incomplete',
  unknown_known_name_wrong_type: 'release genuine',
  unknown_leading_zero: 'incomplete',
  unknown_long_integer: 'release genuine',
  unknown_nan: 'incomplete',
  unknown_negative_zero: 'release genuine',
  unknown_utf8_invalid: 'release genuine',
};

// Where this verifier does not follow pcverify, on purpose: [pcverify, here, why].
export const DIVERGES = {};

/** record.js's V6 on raw, the registry having no say and the compose hash its own. */
export function verdict(raw, releaseYml) {
  const ac = verifyAppCompose(raw, createHash('sha256').update(raw).digest());
  if (ac.noDockerCompose) return 'no docker-compose';
  if (ac.error) return 'incomplete';
  const label = matchCompose(ac.dockerComposeFile, releases(releaseYml));
  return label ? `release ${label}` : 'unreleased';
}
