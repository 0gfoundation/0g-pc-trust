// Has the CA revoked a certificate: read from the CRL the certificate names, verified
// with the CA that issued it (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §6.4; a port of
// client/evidence/crl.go). sdk/testdata/revocation holds what pcverify concludes case by
// case, and this must conclude the same.

import { X509Certificate, verify as cryptoVerify } from 'node:crypto';
import tls from 'node:tls';
import { AsnConvert } from '@peculiar/asn1-schema';
import { BasicConstraints, Certificate } from '@peculiar/asn1-x509';
import { directFetch, UNCACHED } from './fetch.js';
import { children, derTimeNs, tlv } from './go.js';
import { crlUrls } from './x509.js';

const MAX_CRL = 16 << 20; // Let's Encrypt's shards are a few hundred kB; a mass revocation makes one larger
const FETCH_TIMEOUT_MS = 10_000;
// For the response to begin. Well within a connection's connect timeout (10 s in undici, less
// in some clients), so that a CA that does not answer is what the refused connection
// reports, and not only that the check took too long.
const ANSWER_TIMEOUT_MS = 3_000;
const HEAD_START_MS = 250; // what a way to the CRL has before the next is tried beside it
const CLOCK_SKEW_MS = 5 * 60_000; // a clock slightly behind the CA's
const MAX_SIGNATURE_CHECKS = 100; // for one path, as crypto/x509 has it

// OIDs, as the hex of their DER contents.
const DELTA_CRL_INDICATOR = '551d1b';
const ISSUING_DISTRIBUTION_POINT = '551d1c';
const CRL_NUMBER = '551d14';
const AUTHORITY_KEY_ID = '551d23';
const REASON_CODE = '551d15';
const KEY_USAGE = '2.5.29.15';
const BASIC_CONSTRAINTS = '2.5.29.19';

// The signature algorithms accepted, for certificates and CRLs: [key type, digest].
const SIGNATURES = {
  '2a8648ce3d040302': ['ec', 'sha256'],
  '2a8648ce3d040303': ['ec', 'sha384'],
  '2a8648ce3d040304': ['ec', 'sha512'],
  '2a864886f70d01010b': ['rsa', 'sha256'],
  '2a864886f70d01010c': ['rsa', 'sha384'],
  '2a864886f70d01010d': ['rsa', 'sha512'],
  '2b6570': ['ed25519', null],
};

// RFC 5280 §5.3.1
const REASONS = ['unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation', 'certificateHold', , 'removeFromCRL', 'privilegeWithdrawn', 'aACompromise']; // eslint-disable-line no-sparse-arrays

const hex = (b, t) => b.subarray(t[1], t[2]).toString('hex');
const iso = (ms) => new Date(ms).toISOString().replace('.000Z', 'Z');

// A signed DER object (a certificate or a CRL): SEQUENCE { tbs, algorithm, signature }.
// What follows it is not read.
function signedParts(der) {
  const [tag, s, e] = tlv(der, 0);
  const [tbs, alg, sig] = tag === 0x30 ? children(der, s, e) : [];
  if (tbs?.[0] !== 0x30 || alg?.[0] !== 0x30 || sig?.[0] !== 0x03 || sig[2] - sig[1] < 1) throw new Error('malformed');
  // The whole element, header included, is what is signed: it starts where the outer contents do.
  return { tbs, alg, signed: der.subarray(s, tbs[2]), signature: der.subarray(sig[1] + 1, sig[2]) };
}

function signatureVerifies(der, publicKey) {
  const { alg, signed, signature } = signedParts(der);
  const [oid] = children(der, alg[1], alg[2]);
  const [type, digest] = SIGNATURES[oid?.[0] === 0x06 ? hex(der, oid) : ''] ?? [];
  return type !== undefined && publicKey.asymmetricKeyType === type && cryptoVerify(digest, signed, publicKey, signature);
}

// ---- the issuer ----

const extension = (der, oid) => (AsnConvert.parse(der, Certificate).tbsCertificate.extensions ?? []).find((e) => e.extnID === oid)?.extnValue.buffer;
const validAt = (cert, ms) => Date.parse(cert.validFrom) <= ms && ms <= Date.parse(cert.validTo);

function maySignCrls(cert) {
  const v = extension(cert.raw, KEY_USAGE);
  if (!v) return true;
  const b = Buffer.from(v); // BIT STRING: unused bits, then the bits, digitalSignature first
  return b.length > 3 && (b[3] & 0x02) !== 0; // cRLSign is bit 6
}

// Certificates a path may stand on or go through, by subject.
function bySubject(certs) {
  const m = new Map();
  for (const c of certs) m.set(c.subject, [...(m.get(c.subject) ?? []), c]);
  return m;
}

/**
 * The CA certificate that signed leaf: the certificate above it on a path to one of
 * roots, valid at ms, through intermediates. Null when there is no such path.
 *
 * Verifying the leaf's signature is not enough to name the issuer: whoever writes the
 * certificate file can put in it a certificate with the CA's name and public key but
 * not its right to sign CRLs, or another key the same signature verifies under. A path
 * to a root holds only certificates a CA issued.
 */
export function issuingCA(leaf, intermediates, roots, ms) {
  if (!validAt(leaf, ms)) return null;
  const trusted = new Set(roots.map((c) => c.fingerprint256));
  const candidates = bySubject([...roots, ...intermediates]);
  const seen = new Set();
  let checks = 0;
  // Breadth first, so a certificate is first met with the fewest CAs below it, which is
  // when its path length constraint allows most.
  let level = [{ cert: leaf, first: null }];
  for (let below = 0; level.length > 0; below++) {
    const next = [];
    for (const { cert, first } of level) {
      for (const c of candidates.get(cert.issuer) ?? []) {
        if (seen.has(c.fingerprint256) || !c.ca || !validAt(c, ms) || !cert.checkIssued(c)) continue;
        if (++checks > MAX_SIGNATURE_CHECKS) return null;
        if (!signatureVerifies(cert.raw, c.publicKey)) continue;
        const bc = extension(c.raw, BASIC_CONSTRAINTS);
        const max = bc && AsnConvert.parse(bc, BasicConstraints).pathLenConstraint;
        if (max !== undefined && below > max) continue;
        seen.add(c.fingerprint256);
        if (trusted.has(c.fingerprint256)) return first ?? c;
        next.push({ cert: c, first: first ?? c });
      }
    }
    level = next;
  }
  return null;
}

let mozillaAndSystem;
/**
 * The roots a certificate may chain to: Mozilla's as Node carries them, and Node's defaults
 * (NODE_EXTRA_CA_CERTS, --use-system-ca). Node 23.0 to 23.9 cannot list the latter.
 */
export function defaultRoots() {
  mozillaAndSystem ??= rootsFrom([...new Set([...tls.rootCertificates, ...(tls.getCACertificates?.('default') ?? [])])]);
  return mozillaAndSystem;
}

/** The certificates in PEM texts, such as Node's `ca` option takes. One that does not parse vouches for nothing. */
export function rootsFrom(pems) {
  return pems.flatMap((pem) => String(pem).match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? []).flatMap((block) => {
    try {
      return [new X509Certificate(block)];
    } catch {
      return [];
    }
  });
}

// ---- the CRL ----

// A CRL's fields. The entries are not walked here: that waits for the signature.
function parseCrl(der) {
  const { tbs, alg } = signedParts(der);
  const f = children(der, tbs[1], tbs[2]);
  const [version, inner, issuer] = f;
  if (version?.[0] !== 0x02 || hex(der, version) !== '01') throw new Error('not a version 2 CRL');
  if (inner?.[0] !== 0x30 || hex(der, inner) !== hex(der, alg)) throw new Error("inner and outer signature algorithm identifiers don't match");
  if (issuer?.[0] !== 0x30) throw new Error('malformed issuer');
  const time = (t) => {
    const ns = derTimeNs(t[0], der.subarray(t[1], t[2]).toString('latin1'));
    if (ns === null) throw new Error('malformed time');
    return Number(ns / 1_000_000n);
  };
  const isTime = (t) => t?.[0] === 0x17 || t?.[0] === 0x18;
  let i = 3;
  if (!isTime(f[i])) throw new Error('malformed thisUpdate');
  const thisUpdate = time(f[i++]);
  const nextUpdate = isTime(f[i]) ? time(f[i++]) : null;
  const revoked = f[i]?.[0] === 0x30 ? f[i++] : null;
  const exts = f[i]?.[0] === 0xa0 ? f[i++] : null;
  if (i !== f.length) throw new Error('malformed');
  return { issuer: hex(der, issuer), thisUpdate, nextUpdate, revoked, extensions: exts ? extensionsOf(der, children(der, exts[1], exts[2])[0]) : [], time };
}

// Extensions ::= SEQUENCE OF SEQUENCE { OID, critical BOOLEAN DEFAULT FALSE, OCTET STRING }
function extensionsOf(der, seq) {
  if (seq?.[0] !== 0x30) throw new Error('malformed extensions');
  return children(der, seq[1], seq[2]).map((x) => {
    const parts = children(der, x[1], x[2]);
    const critical = parts[1]?.[0] === 0x01 && der[parts[1][1]] !== 0;
    const value = parts.at(-1);
    if (x[0] !== 0x30 || parts[0]?.[0] !== 0x06 || value[0] !== 0x04) throw new Error('malformed extension');
    return { oid: hex(der, parts[0]), critical, value: der.subarray(value[1], value[2]) };
  });
}

// The entry for a serial number (its DER contents), or null. The entries are walked in
// place: a CRL can hold hundreds of thousands.
function findEntry(der, crl, serial) {
  if (!crl.revoked) return null;
  for (let i = crl.revoked[1]; i < crl.revoked[2]; ) {
    const e = tlv(der, i);
    const s = tlv(der, e[1]);
    if (e[0] !== 0x30 || s[0] !== 0x02 || e[2] > crl.revoked[2]) throw new Error('malformed entry');
    if (s[2] - s[1] === serial.length && der.compare(serial, 0, serial.length, s[1], s[2]) === 0) {
      const [, at, exts] = children(der, e[1], e[2]);
      let reason = REASONS[0];
      const code = exts && extensionsOf(der, exts).find((x) => x.oid === REASON_CODE)?.value;
      if (code) {
        if (code.length !== 3 || code[0] !== 0x0a || code[1] !== 1) throw new Error('malformed reason code');
        reason = REASONS[code[2]] ?? `reason ${code[2]}`;
      }
      return { revokedAt: crl.time(at), reason };
    }
    i = e[2];
  }
  return null;
}

/**
 * Why crl does not cover every certificate that names url, or null when it does. A
 * sharded CA's other shards are validly signed too: without this, one that does not
 * list the certificate could stand in for the one that does.
 */
function notCovered(crl, url) {
  for (const { oid, critical, value } of crl.extensions) {
    if (oid === DELTA_CRL_INDICATOR) return 'CRL is a delta CRL, which does not list every revocation';
    if (oid === ISSUING_DISTRIBUTION_POINT) {
      let idp;
      try {
        idp = issuingDistributionPoint(value);
      } catch {
        return 'CRL issuing distribution point: malformed';
      }
      if (idp.indirect) return 'CRL is indirect';
      if (idp.someReasons) return 'CRL covers only some revocation reasons';
      if (idp.caOnly || idp.attributeOnly) return 'CRL covers only CA or attribute certificates';
      if (idp.relative) return 'CRL names its distribution point relative to its issuer, which this verifier does not resolve';
      if (idp.uris.length === 0) return 'CRL has an issuing distribution point that names no URL, so what it covers is not known';
      if (!idp.uris.includes(url)) return `CRL is for ${idp.uris.join(', ')}, not ${url}`;
    } else if (critical && oid !== AUTHORITY_KEY_ID && oid !== CRL_NUMBER) {
      return `CRL carries a critical extension (OID ${oid} in DER) that this verifier does not understand`;
    }
  }
  return null;
}

// RFC 5280 §5.2.5
function issuingDistributionPoint(v) {
  const [tag, s, e] = tlv(v, 0);
  if (tag !== 0x30 || e !== v.length) throw new Error('malformed');
  const out = { uris: [], relative: false, caOnly: false, someReasons: false, indirect: false, attributeOnly: false };
  let last = -1;
  for (const f of children(v, s, e)) {
    const n = f[0] & 0x1f;
    if (f[0] !== (n === 0 ? 0xa0 : 0x80 + n) || n <= last || n > 5) throw new Error('malformed');
    last = n;
    if (n === 0) {
      const names = children(v, f[1], f[2]);
      if (names[0]?.[0] !== 0xa0) out.relative = true;
      else out.uris = children(v, names[0][1], names[0][2]).filter((x) => x[0] === 0x86).map((x) => v.toString('latin1', x[1], x[2]));
    } else if (n === 3) {
      out.someReasons = true;
    } else {
      if (f[2] - f[1] !== 1) throw new Error('malformed');
      const set = v[f[1]] !== 0;
      if (n === 2) out.caOnly = set;
      if (n === 4) out.indirect = set;
      if (n === 5) out.attributeOnly = set;
    }
  }
  return out;
}

// The leaf's serial number and issuer name, as DER contents.
function serialAndIssuer(der) {
  const { tbs } = signedParts(der);
  const f = children(der, tbs[1], tbs[2]);
  const i = f[0][0] === 0xa0 ? 1 : 0; // [0] version
  return { serial: der.subarray(f[i][1], f[i][2]), issuer: hex(der, f[i + 2]) };
}

/** §6.4's judgement of leaf from der, the CRL read from url. issuer is from issuingCA. */
function judge(der, url, leaf, issuer, ms) {
  const unknown = (detail, more) => ({ state: 'unknown', url, ...more, detail });
  const own = serialAndIssuer(leaf.raw);
  let crl;
  try {
    crl = parseCrl(der);
  } catch (e) {
    return unknown(`CRL does not parse: ${e.message}`);
  }
  if (crl.issuer !== own.issuer) return unknown("CRL issuer is not the certificate's issuer");
  if (!maySignCrls(issuer)) return unknown("the certificate's issuer may not sign CRLs");
  if (!signatureVerifies(der, issuer.publicKey)) return unknown("CRL signature does not verify with the certificate's issuer");
  const dates = { thisUpdate: iso(crl.thisUpdate), ...(crl.nextUpdate === null ? {} : { nextUpdate: iso(crl.nextUpdate) }) };
  if (crl.thisUpdate > ms + CLOCK_SKEW_MS) return unknown(`CRL thisUpdate ${dates.thisUpdate} is in the future`, dates);
  if (crl.nextUpdate === null) return unknown('CRL has no nextUpdate, so its freshness cannot be judged', dates);
  if (ms >= crl.nextUpdate) return unknown(`CRL is stale: nextUpdate ${dates.nextUpdate} has passed`, dates);
  const why = notCovered(crl, url);
  if (why) return unknown(why, dates);
  let entry;
  try {
    entry = findEntry(der, crl, own.serial);
  } catch (e) {
    return unknown(`CRL does not parse: ${e.message}`, dates);
  }
  if (entry) {
    const revokedAt = iso(entry.revokedAt);
    return { state: 'revoked', url, revokedAt, reason: entry.reason, ...dates, detail: `revoked by the CA at ${revokedAt} (${entry.reason})` };
  }
  return { state: 'not_revoked', url, ...dates, detail: `not on the CA's CRL (issued ${dates.thisUpdate}, next update by ${dates.nextUpdate})` };
}

// What judged(der) makes of the CRL, read by whichever of `ways` (functions like fetch)
// first gets one it can decide by. Which way it came does not matter, since its signature
// is checked, and a proxy can answer 200 with a page of its own or a CRL it kept too long.
// A way starts when the one before it has failed, or is slow, which does not end that one:
// each has the whole time to answer, and the wait is not the sum of them.
async function readAndJudge(url, ways, timeoutMs, judged) {
  const totalMs = Math.min(timeoutMs, FETCH_TIMEOUT_MS);
  const until = performance.now() + totalMs;
  const stop = new AbortController(); // the ways still trying once one has decided
  const found = [];
  const errors = [];
  let undecided;
  let decided;
  let end;
  const ended = new Promise((resolve) => (end = resolve));
  // Done when way i and those after it are, or one has decided.
  const from = async (i) => {
    if (i === ways.length || decided) return;
    let next;
    const goOn = () => (next ??= from(i + 1));
    let timer = setTimeout(goOn, HEAD_START_MS);
    const answered = () => {
      clearTimeout(timer);
      timer = setTimeout(goOn, Math.min(ANSWER_TIMEOUT_MS, totalMs / 3)); // it reads now: let it, unless it stalls
    };
    try {
      const r = judged(await get(url, ways[i], stop.signal, ANSWER_TIMEOUT_MS, until - performance.now(), answered));
      if (r.state !== 'unknown') {
        decided ??= r;
        return end();
      }
      undecided = { ...undecided, ...r };
      found.push(r.detail);
    } catch (e) {
      errors.push(innermost(e));
    } finally {
      clearTimeout(timer);
    }
    await goOn();
  };
  await Promise.race([ended, from(0)]);
  stop.abort();
  if (decided) return decided;
  const why = [...new Set(found)];
  if (errors.length > 0) why.push(`CRL not obtained from ${url}: ${[...new Set(errors)].join('; then ')}`);
  return { ...undecided, state: 'unknown', url, detail: why.join('; ') };
}

// fetch wraps what went wrong, twice where a proxy refuses to tunnel.
const innermost = (e) => (e.cause && innermost(e.cause)) || e.message || e.code;

async function get(url, fetch, signal, answerMs, totalMs, answered) {
  const stop = new AbortController();
  const after = (ms) => setTimeout(() => stop.abort(new Error('timed out')), Math.max(ms, 1));
  const total = after(totalMs);
  const answer = after(answerMs);
  try {
    // A redirect is not followed: the certificate names this address, nobody else.
    const res = await fetch(url, { redirect: 'manual', headers: UNCACHED, signal: AbortSignal.any([signal, stop.signal]) });
    clearTimeout(answer);
    answered();
    return await bodyOf(res);
  } finally {
    clearTimeout(answer);
    clearTimeout(total);
  }
}

async function bodyOf(res) {
  if (res.status !== 200) {
    await res.body?.cancel();
    throw new Error(`status ${res.status}`);
  }
  const chunks = [];
  let n = 0;
  for await (const c of res.body ?? []) {
    n += c.length;
    if (n > MAX_CRL) throw new Error(`larger than ${MAX_CRL} bytes`);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

/**
 * Whether the CA has revoked a certificate. chain is its certificate file, as DER, leaf
 * first; the rest may complete its path to one of roots, or to one of the certificates in
 * ca, PEM texts. ways are the functions like fetch to read the CRL with, each tried when
 * those before it have not got one that decides, or not yet.
 * Never throws: what cannot be decided is 'unknown', which is not a pass.
 *
 * Returns { state, detail, url?, revokedAt?, reason?, thisUpdate?, nextUpdate? }, state
 * one of 'not_revoked', 'revoked', 'unknown' and 'expired' (a CA drops expired
 * certificates from its CRL, so nothing is fetched). The CRL is fetched only for a
 * certificate that chains to a trusted root: anyone else's names any address it likes.
 */
export async function checkRevocation(chain, { roots, ca = [], now = Date.now(), ways = [directFetch], timeoutMs = FETCH_TIMEOUT_MS } = {}) {
  let url;
  try {
    const [leaf, ...rest] = chain.map((der) => new X509Certificate(der));
    if (now >= Date.parse(leaf.validTo)) return { state: 'expired', detail: `expired ${iso(Date.parse(leaf.validTo))}; CAs drop expired certificates from their CRLs` };
    url = crlUrls(leaf.raw).find((u) => /^https?:$/.test(URL.canParse(u) ? new URL(u).protocol : ''));
    if (!url) return { state: 'unknown', detail: 'the certificate names no CRL distribution point' };
    const issuer = issuingCA(leaf, rest, [...(roots ?? defaultRoots()), ...rootsFrom(ca)], now);
    if (!issuer) return { state: 'unknown', url, detail: 'CRL not fetched: the certificate does not chain to a trusted CA' };
    return await readAndJudge(url, ways, timeoutMs, (der) => judge(der, url, leaf, issuer, now));
  } catch (e) {
    return { state: 'unknown', ...(url ? { url } : {}), detail: `the revocation check could not be made: ${e.message}` };
  }
}
