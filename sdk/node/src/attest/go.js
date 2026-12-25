// Go's readings of JSON, RFC 3339 times, base64, PEM and DER times, as pcverify reads
// an archived collateral capture with them (0g-pc-e2ee client/dcap/archived.go:
// encoding/json into typed structs, time.Time as RFC 3339, []byte as base64, the CRL
// dates with crypto/x509; go-tdx-guest: the issuer chain headers with encoding/pem).
//
// The capture is the one input of the offline check that is not signed: Intel signs
// the TCB Info, the QE Identity and the CRLs inside it, not the file around them. So
// two verifiers agree on a capture only if they read that file the same way, including
// where Go's reading is lenient (member names match case-insensitively, a repeated
// member is read again, null leaves a field as it was) and where it is strict (an
// integer field takes no 200.0, a time no lower-case "t").
//
// pcverify builds with Go 1.27, whose encoding/json runs on encoding/json/v2 with the
// v1 options; the rules here are that combination's, checked against it case by case
// (test/capture-parity.test.js).

import { X509Certificate } from 'node:crypto';
import { AsnConvert } from '@peculiar/asn1-schema';
import { CertificateList } from '@peculiar/asn1-x509';

/** Go's encoding/json (or time, or base64) would have returned an error. */
export class Bad extends Error {}

/** A JSON object: its members in order, repeated names kept. */
export class Obj {
  constructor(pairs = []) {
    this.pairs = pairs;
  }
}

/** An integer literal, kept as written. */
export class IntLit {
  constructor(text) {
    this.text = text;
  }
}

/** A number literal with a fraction or an exponent: no Go integer type takes it. */
export class FracLit {
  constructor(text) {
    this.text = text;
  }
}

// ---- encoding/json syntax ----

const MAX_DEPTH = 10000; // jsontext maxNestingDepth: deeper is an error
const WS = new Set([' ', '\t', '\n', '\r']);
const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
const HEX4 = /^[0-9A-Fa-f]{4}$/;

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const cont = (x) => x >= 0x80 && x <= 0xbf;

/**
 * b as text the way Go reads it: utf8.DecodeRune, which takes each byte of an invalid
 * sequence for a U+FFFD of its own (TextDecoder would take a truncated sequence for
 * one). A BOM is kept.
 */
export function goText(b) {
  b = Buffer.from(b);
  try {
    return UTF8.decode(b);
  } catch {
    // not UTF-8: decode it rune by rune
  }
  let out = '';
  for (let i = 0; i < b.length; ) {
    const c = b[i];
    let r = 0xfffd;
    let size = 1;
    if (c < 0x80) {
      r = c;
    } else if (c >= 0xc2 && c <= 0xdf && cont(b[i + 1])) {
      [r, size] = [((c & 0x1f) << 6) | (b[i + 1] & 0x3f), 2];
    } else if (c >= 0xe0 && c <= 0xef) {
      const [lo, hi] = [c === 0xe0 ? 0xa0 : 0x80, c === 0xed ? 0x9f : 0xbf];
      if (b[i + 1] >= lo && b[i + 1] <= hi && cont(b[i + 2])) {
        [r, size] = [((c & 0x0f) << 12) | ((b[i + 1] & 0x3f) << 6) | (b[i + 2] & 0x3f), 3];
      }
    } else if (c >= 0xf0 && c <= 0xf4) {
      const [lo, hi] = [c === 0xf0 ? 0x90 : 0x80, c === 0xf4 ? 0x8f : 0xbf];
      if (b[i + 1] >= lo && b[i + 1] <= hi && cont(b[i + 2]) && cont(b[i + 3])) {
        [r, size] = [((c & 0x07) << 18) | ((b[i + 1] & 0x3f) << 12) | ((b[i + 2] & 0x3f) << 6) | (b[i + 3] & 0x3f), 4];
      }
    }
    out += String.fromCodePoint(r);
    i += size;
  }
  return out;
}

/**
 * Parses b as encoding/json does: invalid UTF-8 inside a string, and a lone surrogate
 * escape, read as U+FFFD; nesting deeper than Go's limit is an error. Objects come back
 * as Obj, numbers as IntLit or FracLit. Throws Bad where Go returns an error.
 */
export function loads(b) {
  const s = goText(b); // outside a string, a U+FFFD (or a BOM) is not JSON, as the bytes were not
  let i = 0;
  const ws = () => {
    while (i < s.length && WS.has(s[i])) i++;
  };
  const bad = (what) => {
    throw new Bad(`not JSON: ${what} at offset ${i}`);
  };

  const string = () => {
    // s[i] is the opening quote
    let out = '';
    i++;
    for (;;) {
      if (i >= s.length) bad('unterminated string');
      const c = s[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c < ' ') bad('control character in string');
      if (c !== '\\') {
        out += c;
        i++;
        continue;
      }
      const e = s[i + 1];
      if (e !== undefined && Object.hasOwn(ESCAPES, e)) {
        out += ESCAPES[e];
        i += 2;
        continue;
      }
      if (e !== 'u' || !HEX4.test(s.slice(i + 2, i + 6))) bad('invalid escape');
      let r = parseInt(s.slice(i + 2, i + 6), 16);
      i += 6;
      if (r >= 0xd800 && r <= 0xdfff) {
        // jsonwire: a surrogate half is U+FFFD unless a low half escape follows a high one
        const lo = s[i] === '\\' && s[i + 1] === 'u' && HEX4.test(s.slice(i + 2, i + 6)) ? parseInt(s.slice(i + 2, i + 6), 16) : -1;
        if (r < 0xdc00 && lo >= 0xdc00 && lo <= 0xdfff) {
          out += String.fromCharCode(r, lo);
          i += 6;
          continue;
        }
        r = 0xfffd;
      }
      out += String.fromCharCode(r);
    }
  };

  const scalar = () => {
    const c = s[i];
    if (c === '"') return string();
    for (const [lit, v] of [['true', true], ['false', false], ['null', null]]) {
      if (s.startsWith(lit, i)) {
        i += lit.length;
        return v;
      }
    }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(s);
    if (!m || m[0] === '-') bad('invalid character');
    i += m[0].length;
    return m[1] === undefined && m[2] === undefined ? new IntLit(m[0]) : new FracLit(m[0]);
  };

  // An explicit stack, so a deep document is Go's depth error and not a stack overflow.
  const stack = []; // { c: container, key }
  let top;
  ws();
  for (;;) {
    if (i >= s.length) bad('unexpected end');
    let v;
    const c = s[i];
    if (c === '{' || c === '[') {
      if (stack.length === MAX_DEPTH) bad('nesting too deep');
      i++;
      ws();
      const frame = { c: c === '{' ? new Obj() : [], key: undefined };
      if (s[i] === (c === '{' ? '}' : ']')) {
        i++;
        v = frame.c;
      } else {
        stack.push(frame);
        if (c === '{') {
          if (s[i] !== '"') bad('object member name');
          frame.key = string();
          ws();
          if (s[i] !== ':') bad('missing colon');
          i++;
          ws();
        }
        continue;
      }
    } else {
      v = scalar();
    }
    // v is complete: put it in its container, and close every container it completes.
    for (;;) {
      const f = stack.at(-1);
      if (!f) {
        top = v;
        break;
      }
      if (f.c instanceof Obj) f.c.pairs.push([f.key, v]);
      else f.c.push(v);
      ws();
      if (s[i] === ',') {
        i++;
        ws();
        if (f.c instanceof Obj) {
          if (s[i] !== '"') bad('object member name');
          f.key = string();
          ws();
          if (s[i] !== ':') bad('missing colon');
          i++;
          ws();
        }
        break;
      }
      if (s[i] !== (f.c instanceof Obj ? '}' : ']')) bad('invalid character after a value');
      i++;
      stack.pop();
      v = f.c;
    }
    if (stack.length === 0) break;
  }
  ws();
  if (i !== s.length) bad('invalid character after the top-level value');
  return top;
}

// ---- encoding/json into Go types ----

// encoding/json matches a member to a struct field by name, case-insensitively: ASCII
// letters fold to upper case, and the two non-ASCII letters that fold to ASCII ones
// (U+017F long s, U+212A Kelvin sign) fold with them. Every field read here is ASCII.
const FOLD = { 'ſ': 'S', 'K': 'K' };
export const fold = (name) => [...name].map((c) => FOLD[c] ?? (c < '\x80' ? c.toUpperCase() : c)).join('');

/**
 * [field, value] for each member of obj that Go reads into one of fields, in order: a
 * field named twice is read twice, the later reading over the earlier.
 */
export function* members(obj, ...fields) {
  const by = new Map(fields.map((f) => [fold(f), f]));
  for (const [k, v] of obj.pairs) {
    const f = by.get(fold(k));
    if (f !== undefined) yield [f, v];
  }
}

// unicode.IsSpace, which strings.TrimSpace trims. String.prototype.trim() takes U+FEFF
// as well, and leaves U+0085.
const GO_SPACE = new Set([...'\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000']);

/** strings.TrimSpace. */
export function trimSpace(s) {
  let i = 0;
  let j = s.length;
  while (i < j && GO_SPACE.has(s[i])) i++;
  while (j > i && GO_SPACE.has(s[j - 1])) j--;
  return s.slice(i, j);
}

/** v as a JSON object for a struct field: null for null (which leaves it as it was). */
export function struct(v, what) {
  if (v === null || v instanceof Obj) return v;
  throw new Bad(`${what} is not an object`);
}

export function string(v, old, what) {
  if (v === null) return old;
  if (typeof v === 'string') return v;
  throw new Bad(`${what} is not a string`);
}

/** An integer field of the range lo..hi (BigInts), as a BigInt. */
export function integer(v, old, lo, hi, what) {
  if (v === null) return old;
  if (v instanceof IntLit) {
    const n = BigInt(v.text);
    if (n >= lo && n <= hi) return n;
  }
  throw new Bad(`${what} is not an integer Go can hold`);
}

/**
 * map[string]string, as a Map: null clears it; an object adds to the map already
 * there, and a member whose value is null holds "".
 */
export function stringMap(v, old, what) {
  if (v === null) return null;
  if (!(v instanceof Obj)) throw new Bad(`${what} is not an object`);
  const m = old ?? new Map();
  for (const [k, x] of v.pairs) {
    if (x !== null && typeof x !== 'string') throw new Bad(`${what}[${JSON.stringify(k)}] is not a string`);
    m.set(k, x ?? '');
  }
  return m;
}

/**
 * A Go slice as encoding/json leaves it: `items` is its backing array, of which the
 * first `n` are the slice. A later array is read into that backing array, so an
 * element past the slice's end but still in it is read over, not made anew.
 */
export class Slice {
  constructor(items, n) {
    this.items = items;
    this.n = n;
  }
  *[Symbol.iterator]() {
    for (let i = 0; i < this.n; i++) yield this.items[i];
  }
}

/**
 * A slice: null clears it, an empty array makes a new one, and any other array is read
 * element by element into the backing array already there; a null element leaves its
 * element as it was.
 */
export function sliceOf(v, old, decode, make, what) {
  if (v === null) return null;
  if (!Array.isArray(v)) throw new Bad(`${what} is not an array`);
  if (v.length === 0) return new Slice([], 0);
  const items = old ? old.items : [];
  v.forEach((x, i) => {
    if (i === items.length) items.push(make());
    if (x !== null) items[i] = decode(x, items[i]);
  });
  return new Slice(items, v.length);
}

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * base64.StdEncoding.Decode of the text t: CR and LF ignored, padding required, the
 * unused low bits of the last character not checked. null where Go returns an error.
 */
export function stdBase64(t) {
  const u = t.replace(/[\r\n]/g, '');
  return B64.test(u) ? Buffer.from(u, 'base64') : null;
}

/**
 * []byte: a string is standard base64 (CR and LF ignored, padding required); an array
 * is the bytes themselves.
 */
export function byteSlice(v, old, what) {
  if (v === null) return null;
  if (typeof v === 'string') {
    const b = stdBase64(v);
    if (b === null) throw new Bad(`${what}: illegal base64 data`);
    return new Slice([...b], b.length);
  }
  return sliceOf(v, old, (x, e) => Number(integer(x, BigInt(e), 0n, 255n, what)), () => 0, what);
}

export const asBytes = (s) => (s ? Buffer.from([...s]) : Buffer.alloc(0));

// ---- encoding/pem ----
//
// go-tdx-guest reads each issuer chain header with pem.Decode, twice: the signing
// certificate, then the root, then nothing may be left. Decode passes over text before
// a block, and over a block it cannot read, so what counts as "the next block" is its
// own.

const PEM_START = Buffer.from('\n-----BEGIN ');
const PEM_END = Buffer.from('\n-----END ');
const PEM_EOL = Buffer.from('-----');

const rtrimSpaceTab = (b) => {
  let n = b.length;
  while (n > 0 && (b[n - 1] === 0x20 || b[n - 1] === 0x09)) n--;
  return b.subarray(0, n);
};

function pemLine(data) {
  // pem.go getLine: [line without its end and trailing spaces and tabs, rest, consumed]
  let i = data.indexOf(0x0a);
  let j;
  if (i < 0) {
    i = j = data.length;
  } else {
    j = i + 1;
    if (i > 0 && data[i - 1] === 0x0d) i--;
  }
  return [rtrimSpaceTab(data.subarray(0, i)), data.subarray(j), j];
}

const endsWith = (b, suffix) => b.length >= suffix.length && b.subarray(b.length - suffix.length).equals(suffix);
const startsWith = (b, prefix) => b.length >= prefix.length && b.subarray(0, prefix.length).equals(prefix);

/**
 * pem.Decode: [{ type, bytes }, rest] for the first block it reads, or [null, data]
 * when there is none. data and the results are Buffers.
 */
export function pemDecode(data) {
  data = Buffer.from(data);
  let rest = data;
  let endTrailer = 0;
  for (;;) {
    if (endTrailer < 0 || endTrailer > rest.length) return [null, data];
    rest = rest.subarray(endTrailer);
    let end = rest.indexOf(PEM_END);
    if (end < 0) return [null, data];
    endTrailer = end + PEM_END.length;
    const begin = rest.subarray(0, end).lastIndexOf(PEM_START.subarray(1));
    if (begin < 0 || (begin > 0 && rest[begin - 1] !== 0x0a)) continue;
    const k = begin + PEM_START.length - 1;
    rest = rest.subarray(k);
    end -= k;
    endTrailer -= k;

    let typeLine;
    let n;
    [typeLine, rest, n] = pemLine(rest);
    end -= n;
    endTrailer -= n;
    if (!endsWith(typeLine, PEM_EOL)) continue;
    typeLine = typeLine.subarray(0, typeLine.length - PEM_EOL.length);

    let headers = false;
    let complete = true;
    for (;;) {
      if (rest.length === 0) {
        complete = false;
        break;
      }
      const [line, next, m] = pemLine(rest);
      if (!line.includes(0x3a)) break; // ':'
      headers = true;
      rest = next;
      end -= m;
      endTrailer -= m;
    }
    if (!complete) return [null, data];
    if (headers && end < 0) continue;

    let trailer = rest.subarray(endTrailer);
    const trailerLen = typeLine.length + PEM_EOL.length;
    if (trailer.length < trailerLen) continue;
    const restOfEndLine = trailer.subarray(trailerLen);
    trailer = trailer.subarray(0, trailerLen);
    if (!startsWith(trailer, typeLine) || !endsWith(trailer, PEM_EOL)) continue;
    if (pemLine(restOfEndLine)[0].length !== 0) continue;

    let bytes = Buffer.alloc(0);
    if (end > 0) {
      const b64 = Buffer.from(rest.subarray(0, end).filter((x) => x !== 0x20 && x !== 0x09));
      const b = stdBase64(b64.toString('latin1'));
      if (b === null) continue;
      bytes = b;
    }
    return [{ type: typeLine.toString('latin1'), bytes }, pemLine(rest.subarray(end + PEM_END.length - 1))[1]];
  }
}

// ---- time.Time ----
//
// Times are BigInt nanoseconds since the Unix epoch: Go's times run from year 1, before
// the range of a JavaScript Date, and to the nanosecond.

export const ZERO_NS = -62135596800n * 1000000000n; // time.Time{}: 0001-01-01T00:00:00Z

const daysIn = (month, year) =>
  month === 2 ? (year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;

function civilNs(year, month, day, hour, minute, sec, nsec) {
  const y = year - (month <= 2 ? 1 : 0);
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  const days = era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
  return BigInt(((days * 24 + hour) * 60 + minute) * 60 + sec) * 1000000000n + BigInt(nsec);
}

const isDigit = (s, i) => i < s.length && s[i] >= '0' && s[i] <= '9';

const nanos = (s, n) => {
  // time.parseNanoseconds: s[0] is the separator, and digits past the ninth are dropped
  n = Math.min(n, 10);
  return Number(s.slice(1, n)) * 10 ** (10 - n);
};

/**
 * A time.Time field: null for null (which leaves it as it was), else ns since the Unix
 * epoch. The string is unescaped first, then read as time.Time.UnmarshalText reads it.
 */
export function goTime(v, what) {
  if (v === null) return null;
  if (typeof v !== 'string') throw new Bad(`${what} is not a JSON string`);
  const t = rfc3339Ns(v);
  if (t === null) throw new Bad(`${what} is not an RFC 3339 time Go reads`);
  return t;
}

/**
 * time.parseStrictRFC3339, which Time.UnmarshalJSON uses: the strict fast path, then
 * time.Parse(time.RFC3339, s), which is more lenient (a one-digit hour, a comma before
 * the fraction, a zone offset of +24:00 or +00:60). null where Go returns an error.
 */
export function rfc3339Ns(s) {
  if (!/^[\x00-\x7f]*$/.test(s)) return null;
  return rfc3339Fast(s) ?? rfc3339Layout(s);
}

function rfc3339Fast(s) {
  // time.parseRFC3339
  if (s.length < 19) return null;
  let ok = true;
  const num = (p, lo, hi) => {
    if (!/^[0-9]+$/.test(p)) {
      ok = false;
      return lo;
    }
    const x = Number(p);
    if (x < lo || x > hi) {
      ok = false;
      return lo;
    }
    return x;
  };
  const year = num(s.slice(0, 4), 0, 9999);
  const month = num(s.slice(5, 7), 1, 12);
  const day = num(s.slice(8, 10), 1, daysIn(month, year));
  const hour = num(s.slice(11, 13), 0, 23);
  const minute = num(s.slice(14, 16), 0, 59);
  const sec = num(s.slice(17, 19), 0, 59);
  if (!ok || s[4] !== '-' || s[7] !== '-' || s[10] !== 'T' || s[13] !== ':' || s[16] !== ':') return null;
  s = s.slice(19);
  let nsec = 0;
  if (s.length >= 2 && s[0] === '.' && isDigit(s, 1)) {
    let n = 2;
    while (isDigit(s, n)) n++;
    nsec = nanos(s, n);
    s = s.slice(n);
  }
  let offset = 0;
  if (s !== 'Z') {
    if (s.length !== 6) return null;
    const hr = num(s.slice(1, 3), 0, 23);
    const mm = num(s.slice(4, 6), 0, 59);
    if (!ok || (s[0] !== '+' && s[0] !== '-') || s[3] !== ':') return null;
    offset = (hr * 60 + mm) * 60 * (s[0] === '-' ? -1 : 1);
  }
  return civilNs(year, month, day, hour, minute, sec, nsec) - BigInt(offset) * 1000000000n;
}

function getnum(s, fixed) {
  // time.getnum: [value or null, rest]
  if (!isDigit(s, 0)) return [null, s];
  if (!isDigit(s, 1)) return fixed ? [null, s] : [Number(s[0]), s.slice(1)];
  return [Number(s.slice(0, 2)), s.slice(2)];
}

function rfc3339Layout(v) {
  // time.Parse("2006-01-02T15:04:05Z07:00", v)
  if (v.length < 4 || !/^[0-9]{4}/.test(v)) return null;
  const year = Number(v.slice(0, 4));
  v = v.slice(4);
  const lit = (c) => {
    if (v[0] !== c) return false;
    v = v.slice(1);
    return true;
  };
  let month, day, hour, minute, sec;
  if (!lit('-')) return null;
  [month, v] = getnum(v, true);
  if (month === null || month < 1 || month > 12 || !lit('-')) return null;
  [day, v] = getnum(v, true);
  if (day === null || !lit('T')) return null;
  [hour, v] = getnum(v, false);
  if (hour === null || !(hour < 24) || !lit(':')) return null;
  [minute, v] = getnum(v, true);
  if (minute === null || !(minute < 60) || !lit(':')) return null;
  [sec, v] = getnum(v, true);
  if (sec === null || !(sec < 60)) return null;
  let nsec = 0;
  if (v.length >= 2 && (v[0] === ',' || v[0] === '.') && isDigit(v, 1)) {
    let n = 2;
    while (isDigit(v, n)) n++;
    nsec = nanos(v, n);
    v = v.slice(n);
  }
  let offset;
  if (v[0] === 'Z') {
    v = v.slice(1);
    offset = 0;
  } else {
    if (v.length < 6 || v[3] !== ':') return null;
    const sign = v[0];
    const hr = getnum(v.slice(1, 3), true)[0];
    const mm = getnum(v.slice(4, 6), true)[0];
    v = v.slice(6);
    if (hr === null || mm === null || hr > 24 || mm > 60 || (sign !== '+' && sign !== '-')) return null;
    offset = (hr * 60 + mm) * 60 * (sign === '-' ? -1 : 1);
  }
  if (v !== '' || day < 1 || day > daysIn(month, year)) return null;
  return civilNs(year, month, day, hour, minute, sec, nsec) - BigInt(offset) * 1000000000n;
}

// ---- crypto/x509's CRL dates ----

const ZONE = '(Z|[+-][0-9]{4})';
const UTC_SECONDS = new RegExp(`^([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})${ZONE}$`);
const UTC_MINUTES = new RegExp(`^([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})()${ZONE}$`); // no seconds: m[6] is empty
const GENERALIZED = new RegExp(`^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})${ZONE}$`);

/**
 * A DER UTCTime (tag 0x17) or GeneralizedTime (0x18) as cryptobyte reads it for
 * x509.ParseRevocationList: time.Parse with the layout "060102150405Z0700" (UTCTime,
 * falling back on "0601021504Z0700") or "20060102150405Z0700", and only a text that
 * the layout writes back unchanged (so no fraction of a second). ns since the Unix
 * epoch, or null.
 */
export function derTimeNs(tag, text) {
  let m;
  let year;
  if (tag === 0x17) {
    m = UTC_SECONDS.exec(text) ?? UTC_MINUTES.exec(text);
    if (!m) return null;
    year = Number(m[1]);
    year += year >= 69 ? 1900 : 2000;
  } else if (tag === 0x18) {
    m = GENERALIZED.exec(text);
    if (!m) return null;
    year = Number(m[1]);
  } else {
    return null;
  }
  const [month, day, hour, minute] = [m[2], m[3], m[4], m[5]].map(Number);
  const sec = Number(m[6] || 0);
  const zone = m[7];
  if (month < 1 || month > 12 || day < 1 || day > daysIn(month, year) || hour > 23 || minute > 59 || sec > 59) return null;
  let offset = 0;
  if (zone !== 'Z') {
    const hr = Number(zone.slice(1, 3));
    const mm = Number(zone.slice(3, 5));
    // Parse takes an hour up to 24 and a minute up to 60; written back, a zero offset is
    // "Z" and 60 minutes an hour, so neither comes back unchanged.
    if (hr > 24 || mm > 59 || hr + mm === 0) return null;
    offset = (hr * 60 + mm) * 60 * (zone[0] === '-' ? -1 : 1);
  }
  if (tag === 0x17 && year >= 2050) year -= 100; // UTCTime's 50-99 are 1950-1999
  return civilNs(year, month, day, hour, minute, sec, 0) - BigInt(offset) * 1000000000n;
}

// ---- crypto/x509, as far as a CRL's dates and a certificate's extent ----

/** The DER element at i: [tag, start of contents, end]; throws where cryptobyte would fail. */
export function tlv(b, i) {
  if (i + 2 > b.length) throw new Error('truncated DER');
  const tag = b[i];
  if ((tag & 0x1f) === 0x1f) throw new Error('unsupported DER tag');
  let len = b[i + 1];
  let start = i + 2;
  if (len & 0x80) {
    const k = len & 0x7f;
    // definite and minimal, in at most four bytes
    if (k === 0 || k > 4 || start + k > b.length || b[start] === 0) throw new Error('bad DER length');
    len = 0;
    for (let j = 0; j < k; j++) len = len * 256 + b[start + j];
    if (len < 0x80) throw new Error('bad DER length');
    start += k;
  }
  if (start + len > b.length) throw new Error('truncated DER');
  return [tag, start, start + len];
}

/** The DER elements between start and end, as tlv gives each. */
export function children(b, start, end) {
  const out = [];
  for (let i = start; i < end; ) {
    const t = tlv(b, i);
    if (t[2] > end) throw new Error('truncated DER');
    out.push(t);
    i = t[2];
  }
  return out;
}

/**
 * x509.ParseRevocationList, as far as the parts of it that matter here: the CRL must
 * also parse whole (as @peculiar/asn1-x509 reads it), be a version 2 CRL whose two
 * signature algorithms match, and have a thisUpdate. Returns [thisUpdate, nextUpdate
 * or null], in ns. Throws when it is not a CRL.
 */
export function parseRevocationList(der) {
  AsnConvert.parse(der, CertificateList);
  const [outerTag, os, oe] = tlv(der, 0); // what follows the CRL is not read
  if (outerTag !== 0x30) throw new Error('not a SEQUENCE');
  const [tbs, sigAlg] = children(der, os, oe);
  if (!tbs || tbs[0] !== 0x30 || !sigAlg || sigAlg[0] !== 0x30) throw new Error('malformed CRL');
  const fields = children(der, tbs[1], tbs[2]);
  const [version, innerAlg, issuer, thisUpdate, nextUpdate] = fields;
  if (!version || version[0] !== 0x02 || version[2] - version[1] !== 1 || der[version[1]] !== 1) throw new Error('not a version 2 CRL');
  if (!innerAlg || !der.subarray(innerAlg[1], innerAlg[2]).equals(der.subarray(sigAlg[1], sigAlg[2]))) {
    throw new Error("inner and outer signature algorithm identifiers don't match");
  }
  if (!issuer || issuer[0] !== 0x30) throw new Error('malformed issuer');
  const time = (t) => (t && (t[0] === 0x17 || t[0] === 0x18) ? derTimeNs(t[0], der.subarray(t[1], t[2]).toString('latin1')) : undefined);
  const thisNs = time(thisUpdate);
  if (thisNs == null) throw new Error('malformed thisUpdate');
  const nextNs = time(nextUpdate);
  if (nextNs === null) throw new Error('malformed nextUpdate');
  return [thisNs, nextNs ?? null];
}

/** x509.ParseCertificate, as far as Node reads a certificate, with no trailing data. */
export function parseCertificate(der) {
  const [tag, , end] = tlv(der, 0);
  if (tag !== 0x30 || end !== der.length) throw new Error('x509: trailing data');
  new X509Certificate(der); // eslint-disable-line no-new
  return der;
}
