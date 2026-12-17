// V2: DCAP verification of the quote, with go-tdx-guest's semantics as
// 0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §6.2 and §7 define them, on top of @phala/dcap-qvl
// (the pure-JS verifier; it checks the QE identity policy and the TDX module, which
// the WASM @phala/dcap-qvl-node ≤0.3.3 does not, GHSA-796p-j2gh-9m2q).
//
// Two sources of collateral:
//   - a capture archived with an evidence record (§5.2), evaluated at the §7 time;
//   - Intel PCS now (live checks), evaluated now.

import dcap from '@phala/dcap-qvl';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate, CRLDistributionPoints } from '@peculiar/asn1-x509';
import * as go from './go.js';
import { quoteVersion } from './tdx.js';

/** A check that could not run (the outcome is incomplete, not fail). */
export class CannotVerify extends Error {}

const INTEL_ROOT_CA_CRL = 'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der';
const ACCEPTED = 'UpToDate'; // §6.2: for the platform and the QE alike (dcap-qvl merges the two)

/**
 * Verifies raw against a collateral object (dcap-qvl's shape) at nowSecs. Returns the
 * VerifiedReport; throws on a verification failure, including a TCB status other than
 * UpToDate.
 */
export function verifyQuote(raw, collateral, nowSecs) {
  const v = quoteVersion(raw);
  if (v !== 4) throw new CannotVerify(`quote version ${v}; only version 4 is defined (§3.3)`);
  const r = dcap.verify(raw, collateral, nowSecs);
  if (r.status !== ACCEPTED) {
    const adv = r.advisory_ids?.length ? ` (${r.advisory_ids.join(', ')})` : '';
    throw new Error(`TCB status is ${r.status}${adv}, want ${ACCEPTED}`);
  }
  return r;
}

/**
 * A TCB Info or QE Identity body holds its Intel-signed member more than once: a
 * verification error, wherever the body came from (GATEWAY-EVIDENCE.md §5.2).
 */
export class RepeatedSignedMember extends Error {}

// The member Intel signs in a response, by the URL it answers (0g-pc-e2ee
// client/dcap/collateral.go signedMember); the CRLs are DER, signed whole.
const SIGNED_MEMBERS = [
  ['/tdx/certification/v4/tcb?', 'tcbInfo'],
  ['/tdx/certification/v4/qe/identity', 'enclaveIdentity'],
];

/**
 * pcverify's signedMemberGetter: throws RepeatedSignedMember when the response for url
 * holds its signed member ("tcbInfo", "enclaveIdentity") more than once, under that
 * exact name or another that encoding/json reads into the same field (letter case;
 * names compared unescaped). Intel sends it once. go-tdx-guest checks the signature
 * over the last member of the exact name but evaluates every member it reads, so a
 * copy would be judged without being signed.
 *
 * A body that is not a JSON object is let through: it fails where it is read.
 */
export function checkSignedMember(url, body) {
  const name = SIGNED_MEMBERS.find(([part]) => url.includes(part))?.[1];
  if (!name) return;
  let doc;
  try {
    doc = go.loads(body);
  } catch (e) {
    if (e instanceof go.Bad) return;
    throw e;
  }
  if (!(doc instanceof go.Obj)) return;
  const key = go.fold(name);
  const n = doc.pairs.filter(([k]) => go.fold(k) === key).length;
  if (n > 1) throw new RepeatedSignedMember(`the response for ${url} holds ${n} members named ${JSON.stringify(name)} in some letter case; Intel signs one`);
}

/**
 * Collateral for raw from Intel PCS (or a PCCS at pccsUrl), fetched now with fetchImpl.
 *
 * The requests dcap-qvl's getCollateral makes, made here so that the TCB Info and QE
 * Identity bodies are seen as served: they go through checkSignedMember, and their
 * signed members are passed on as Intel's exact bytes (getCollateral re-serializes
 * what JSON.parse kept, which drops a copy under another letter case unseen). The
 * quote must carry its PCK certificate chain, as go-tdx-guest requires.
 */
export async function fetchCollateral(raw, { pccsUrl = dcap.INTEL_PCS_URL, signal, fetchImpl = globalThis.fetch } = {}) {
  const q = dcap.Quote.parse(raw);
  const [fmspc, ca] = fmspcAndCa(raw);
  const base = pccsUrl.replace(/\/$/, '').replace(/\/(?:sgx|tdx)\/certification\/v4$/, '');
  const tee = q.header.isSgx() ? 'sgx' : 'tdx';
  const get = async (what, url) => {
    const res = await fetchImpl(url, signal ? { signal } : {});
    const body = Buffer.from(await res.arrayBuffer());
    if (res.status !== 200) throw new Error(`${what}: HTTP ${res.status} from ${url}`);
    checkSignedMember(url, body);
    return [res.headers, body];
  };
  const header = (h, ...names) => {
    for (const n of names) {
      const v = h.get(n);
      if (v) return decodeURIComponent(v);
    }
    throw new Error(`no ${names[0]} header`);
  };
  const signature = (body) => Buffer.from(JSON.parse(body.toString('utf8')).signature, 'hex');

  const [ph, pckCrl] = await get('PCK CRL', `${base}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`);
  const pckChain = header(ph, 'SGX-PCK-CRL-Issuer-Chain');
  const [th, tcb] = await get('TCB Info', `${base}/${tee}/certification/v4/tcb?fmspc=${fmspc.toUpperCase()}`);
  const tcbChain = header(th, 'SGX-TCB-Info-Issuer-Chain', 'TCB-Info-Issuer-Chain');
  const [qh, qe] = await get('QE Identity', `${base}/${tee}/certification/v4/qe/identity?update=standard`);
  const qeChain = header(qh, 'SGX-Enclave-Identity-Issuer-Chain');
  let rootCrl = null;
  if (!base.startsWith(dcap.INTEL_PCS_URL)) {
    try {
      const [, b] = await get('root CA CRL', `${base}/sgx/certification/v4/rootcacrl`);
      rootCrl = Buffer.from(b.toString('utf8'), 'hex'); // a PCCS serves it hex-encoded
      if (rootCrl.length === 0) rootCrl = null;
    } catch (e) {
      if (signal?.aborted) throw e;
    }
  }
  if (rootCrl === null) [, rootCrl] = await get('root CA CRL', INTEL_ROOT_CA_CRL);
  return {
    pck_crl_issuer_chain: pckChain,
    root_ca_crl: rootCrl,
    pck_crl: pckCrl,
    tcb_info_issuer_chain: tcbChain,
    tcb_info: rawMember(tcb, 'tcbInfo'),
    tcb_info_signature: signature(tcb),
    qe_identity_issuer_chain: qeChain,
    qe_identity: rawMember(qe, 'enclaveIdentity'),
    qe_identity_signature: signature(qe),
    pck_certificate_chain: Buffer.from(q.rawCertChain()).toString('utf8'),
  };
}

/**
 * V2, live: DCAP with collateral fetched now, at now (seconds). A repeated signed
 * member fails; collateral that could not be fetched is incomplete.
 */
export async function checkQuoteNow(raw, { pccsUrl, signal, fetchImpl, now = () => Math.floor(Date.now() / 1000) } = {}) {
  let collateral;
  try {
    collateral = await fetchCollateral(raw, { pccsUrl, signal, fetchImpl });
  } catch (e) {
    if (e instanceof RepeatedSignedMember) return { outcome: 'fail', detail: e.message }; // served, but not as Intel signed it (§5.2)
    return { outcome: 'incomplete', detail: `current collateral could not be fetched: ${e.message}` };
  }
  const t = now();
  try {
    const v = verifyQuote(raw, collateral, t);
    return { outcome: 'pass', detail: `DCAP verified with current collateral at ${iso(t)} (${v.status})` };
  } catch (e) {
    return e instanceof CannotVerify ? { outcome: 'incomplete', detail: e.message } : { outcome: 'fail', detail: e.message };
  }
}

// ---- archived captures (§5.2) ----
//
// Read as pcverify reads them (0g-pc-e2ee client/dcap/archived.go), stage by stage,
// because the stage that finds a problem decides the verdict:
//   1. the capture file (ParseCapture): unreadable is incomplete;
//   2. every item's Intel-signed dates, whatever its status (window): unreadable is
//      incomplete, and so is a capture with no TCB Info or no QE Identity;
//   3. go-tdx-guest fetching the collateral through the capture, by exact URL, in its
//      order (TCB Info, QE Identity, PCK CRL, root CA CRL) and stopping at the first
//      error: an item it asks for that the capture lacks, or holds with a status other
//      than 200, is incomplete; anything else wrong with what it gets is fail;
// then DCAP itself, where anything wrong is fail.

const INTEL_PCS = 'https://api.trustedservices.intel.com';
const TCB_INFO_CHAIN = 'Tcb-Info-Issuer-Chain'; // go-tdx-guest looks these up by exact name
const QE_IDENTITY_CHAIN = 'Sgx-Enclave-Identity-Issuer-Chain';
const PCK_CRL_CHAIN = 'Sgx-Pck-Crl-Issuer-Chain';
const CRL_DISTRIBUTION_POINTS = '2.5.29.31';
const COMMON_NAME = '2.5.4.3';

const WS = [0x20, 0x09, 0x0a, 0x0d];

/**
 * The raw text of top-level member `key` of a JSON object, the last one if it is
 * repeated: what a Go map[string]json.RawMessage keeps (go-tdx-guest bodyToRawMessage).
 * A signature over Intel's exact bytes is then checked against those bytes, not a
 * re-serialization of them. body is a Buffer or a string. Throws when there is no
 * such member.
 */
export function rawMember(body, key) {
  const b = Buffer.from(body);
  if (!(go.loads(b) instanceof go.Obj)) throw new Error(`no "${key}" member`);
  // loads has checked the syntax, so the walk below can trust it.
  const n = b.length;
  const skipWs = (i) => {
    while (i < n && WS.includes(b[i])) i++;
    return i;
  };
  const stringEnd = (i) => {
    // i at the opening quote; the index after the closing one
    for (i++; b[i] !== 0x22; ) i += b[i] === 0x5c ? 2 : 1;
    return i + 1;
  };
  const valueEnd = (i) => {
    if (b[i] === 0x22) return stringEnd(i);
    if (b[i] === 0x7b || b[i] === 0x5b) {
      for (let depth = 0; ; ) {
        const c = b[i];
        if (c === 0x22) {
          i = stringEnd(i);
          continue;
        }
        if (c === 0x7b || c === 0x5b) depth++;
        else if ((c === 0x7d || c === 0x5d) && --depth === 0) return i + 1;
        i++;
      }
    }
    while (i < n && !WS.includes(b[i]) && b[i] !== 0x2c && b[i] !== 0x7d && b[i] !== 0x5d) i++;
    return i;
  };
  let found = null;
  for (let i = skipWs(0) + 1; ; ) {
    i = skipWs(i);
    if (b[i] === 0x7d) break;
    let end = stringEnd(i);
    const name = go.loads(b.subarray(i, end));
    i = skipWs(skipWs(end) + 1); // past ":"
    end = valueEnd(i);
    if (name === key) found = b.subarray(i, end);
    i = skipWs(end);
    if (b[i] === 0x2c) i++;
  }
  if (found === null) throw new Error(`no "${key}" member`);
  return found.toString('utf8');
}

/** One archived Intel PCS response, as archived.go's CaptureResponse holds it. */
class Response {
  url = '';
  source = '';
  status = 0n;
  headers = null; // a Map
  body = null; // a go.Slice
  doc = null; // the body as JSON, for TCB Info and QE Identity

  bytes() {
    return go.asBytes(this.body);
  }
}

const INT_MIN = -(2n ** 63n);
const INT_MAX = 2n ** 63n - 1n;

function readResponse(v, r) {
  for (const [f, x] of go.members(go.struct(v, 'a response'), 'url', 'source', 'status', 'headers', 'body_base64')) {
    if (f === 'url') r.url = go.string(x, r.url, f);
    else if (f === 'source') r.source = go.string(x, r.source, f);
    else if (f === 'status') r.status = go.integer(x, r.status, INT_MIN, INT_MAX, f);
    else if (f === 'headers') r.headers = go.stringMap(x, r.headers, f);
    else r.body = go.byteSlice(x, r.body, f);
  }
  return r;
}

function parseCapture(capture) {
  // archived.go ParseCapture
  try {
    const top = go.struct(go.loads(capture), 'the capture');
    let responses = null;
    for (const [f, x] of top ? go.members(top, 'captured_at', 'responses') : []) {
      if (f === 'captured_at') go.goTime(x, f);
      else responses = go.sliceOf(x, responses, readResponse, () => new Response(), f);
    }
    return [...(responses ?? [])];
  } catch (e) {
    if (e instanceof go.Bad) throw new CannotVerify(`collateral capture: ${e.message}`);
    throw e;
  }
}

/** issueDate and nextUpdate of a TCB Info or QE Identity response, in ns. */
function docDates(r, member, kind) {
  let issued = go.ZERO_NS;
  let next = go.ZERO_NS;
  try {
    r.doc = go.struct(go.loads(r.bytes()), kind);
    for (const [, m] of r.doc ? go.members(r.doc, member) : []) {
      for (const [f, x] of go.members(go.struct(m, member) ?? new go.Obj(), 'issueDate', 'nextUpdate')) {
        const t = go.goTime(x, f);
        if (t !== null && f === 'issueDate') issued = t;
        else if (t !== null) next = t;
      }
    }
  } catch (e) {
    if (!(e instanceof go.Bad)) throw e;
    issued = go.ZERO_NS;
  }
  if (issued === go.ZERO_NS || next === go.ZERO_NS) throw new CannotVerify(`${kind} has no readable issueDate and nextUpdate`);
  return [issued, next];
}

function crlDates(r) {
  let dates;
  try {
    dates = go.parseRevocationList(r.bytes());
  } catch (e) {
    throw new CannotVerify(`${r.url} is not a CRL: ${e.message}`);
  }
  if (dates[1] === null || dates[1] === go.ZERO_NS) throw new CannotVerify(`the CRL at ${r.url} has no nextUpdate`); // Go's zero time is as good as none
  return dates;
}

/**
 * From the latest Intel issue date in the capture to the earliest nextUpdate, in ns,
 * and the item that nextUpdate belongs to (archived.go window).
 */
function window(responses) {
  let issued = go.ZERO_NS;
  let next = go.ZERO_NS;
  let nextItem = '';
  let tcb = false;
  let qe = false;
  for (const r of responses) {
    let kind;
    let i;
    let n;
    if (r.url.includes('/tdx/certification/v4/tcb?')) {
      [kind, tcb] = ['TCB Info', true];
      [i, n] = docDates(r, 'tcbInfo', kind);
    } else if (r.url.includes('/tdx/certification/v4/qe/identity')) {
      [kind, qe] = ['QE Identity', true];
      [i, n] = docDates(r, 'enclaveIdentity', kind);
    } else {
      kind = `the CRL at ${r.url}`;
      [i, n] = crlDates(r);
    }
    if (i > issued) issued = i;
    if (next === go.ZERO_NS || n < next) [next, nextItem] = [n, kind];
  }
  if (!tcb || !qe) throw new CannotVerify('the capture lacks TCB Info or QE Identity');
  return [issued, next, nextItem];
}

const BAD_ESCAPE = /%(?![0-9A-Fa-f]{2})/;

/** url.QueryUnescape, to bytes. */
function queryUnescape(v) {
  const b = Buffer.from(v.replaceAll('+', ' '), 'utf8');
  const out = [];
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0x25) {
      out.push(parseInt(b.subarray(i + 1, i + 3).toString('latin1'), 16));
      i += 2;
    } else {
      out.push(b[i]);
    }
  }
  return Buffer.from(out);
}

const pem = (der) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/.{64}/g, '$&\n').replace(/\n?$/, '\n')}-----END CERTIFICATE-----\n`;

/**
 * go-tdx-guest headerToIssuerChain: the header by its exact name, query-unescaped, read
 * with encoding/pem as the signing certificate and then the root, with nothing after.
 * Returns the two as PEM, for dcap-qvl to see the certificates Go saw, and the root.
 */
function issuerChain(r, phrase) {
  const v = r.headers?.get(phrase);
  if (v === undefined) throw new Error(`"${phrase}" is empty`);
  if (v === '') throw new Error(`issuer chain certificates missing in "${phrase}"`);
  if (BAD_ESCAPE.test(v)) throw new Error(`unable to decode issuer chain in "${phrase}"`);
  const cert = (block, what) => {
    if (block.type !== 'CERTIFICATE') throw new Error(`the "${phrase}" ${what} PEM block type is ${JSON.stringify(block.type)}, not CERTIFICATE`);
    return go.parseCertificate(block.bytes);
  };
  const [signing, rest] = go.pemDecode(queryUnescape(v));
  if (!signing || rest.length === 0) throw new Error(`could not parse PEM formatted signing certificate in "${phrase}"`); // the root must follow
  const signingDer = cert(signing, 'signing');
  const [root, after] = go.pemDecode(rest);
  if (!root || after.length !== 0) throw new Error(`could not parse PEM formatted root certificate in "${phrase}"`); // and nothing after it
  const rootDer = cert(root, 'root');
  return { chain: pem(signingDer) + pem(rootDer), root: rootDer };
}

/**
 * The raw signed member of a TCB Info or QE Identity response and its signature, as
 * go-tdx-guest reads them: the body into its struct (member names case-insensitively,
 * the last of a repeated one winning), the signed member by its exact name.
 */
function signedDoc(r, member) {
  let sig = '';
  for (const [f, x] of go.members(r.doc, member, 'signature')) {
    if (f === 'signature') sig = go.string(x, sig, f);
    else go.struct(x, member);
  }
  return [rawMember(r.bytes(), member), sig];
}

const hexBytes = (s, what) => {
  if (!/^(?:[0-9A-Fa-f]{2})*$/.test(s)) throw new Error(`${what} is not hex`); // hex.DecodeString
  return Buffer.from(s, 'hex');
};

/** The FMSPC (lower-case hex) and PCK CA ("platform" or "processor") go-tdx-guest reads from the quote. */
function fmspcAndCa(raw) {
  const q = dcap.Quote.parse(raw);
  if (q.innerCertType() !== dcap.constants.PCK_ID_PCK_CERT_CHAIN) throw new Error('the quote carries no PCK certificate chain');
  const [leaf] = dcap.utils.extractCerts(Buffer.from(q.rawCertChain()));
  if (!leaf) throw new Error('the quote carries no PCK certificate');
  const fmspc = Buffer.from(dcap.utils.getFmspc(dcap.utils.getIntelExtension(leaf))).toString('hex');
  const cn = AsnConvert.parse(leaf, Certificate)
    .tbsCertificate.issuer.flat()
    .filter((a) => a.type === COMMON_NAME)
    .map((a) => a.value.toString());
  const ca = { 'Intel SGX PCK Platform CA': 'platform', 'Intel SGX PCK Processor CA': 'processor' }[cn.at(-1)];
  if (!ca) throw new Error(`the PCK certificate's issuer ${JSON.stringify(cn.at(-1))} is not an Intel PCK CA`);
  return [fmspc, ca];
}

/** The CRL distribution point URLs of a certificate, as crypto/x509 lists them. */
function crlUrls(der) {
  const ext = (AsnConvert.parse(der, Certificate).tbsCertificate.extensions ?? []).find((e) => e.extnID === CRL_DISTRIBUTION_POINTS);
  if (!ext) return [];
  const dps = AsnConvert.parse(ext.extnValue.buffer, CRLDistributionPoints);
  return dps.flatMap((dp) => dp.distributionPoint?.fullName ?? []).flatMap((n) => (n.uniformResourceIdentifier !== undefined ? [n.uniformResourceIdentifier] : []));
}

/**
 * go-tdx-guest's obtainCollateral, served by the capture as archived.go's captureGetter
 * serves it, through the signed-member check pcverify puts over it. Throws
 * CannotVerify for an item it lacks.
 */
function captureCollateral(raw, responses) {
  const [fmspc, ca] = fmspcAndCa(raw);
  const byUrl = new Map(responses.map((r) => [r.url, r])); // a repeated URL: the last one
  const get = (url) => {
    const r = byUrl.get(url);
    if (!r || r.status !== 200n) throw new CannotVerify(`the capture lacks ${url}`);
    checkSignedMember(url, r.bytes());
    return r;
  };

  let r = get(`${INTEL_PCS}/tdx/certification/v4/tcb?fmspc=${fmspc}`);
  const tcb = issuerChain(r, TCB_INFO_CHAIN);
  const [tcbInfo, tcbSig] = signedDoc(r, 'tcbInfo');
  r = get(`${INTEL_PCS}/tdx/certification/v4/qe/identity`);
  const qe = issuerChain(r, QE_IDENTITY_CHAIN);
  const [qeIdentity, qeSig] = signedDoc(r, 'enclaveIdentity');
  r = get(`${INTEL_PCS}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`);
  const pck = issuerChain(r, PCK_CRL_CHAIN);
  const pckCrl = r.bytes();
  go.parseRevocationList(pckCrl);

  // The root CA CRL: at the first of the QE Identity root's distribution points that
  // serves one. A point the capture lacks still makes the check one that cannot run.
  const urls = crlUrls(qe.root);
  if (urls.length === 0) throw new Error('the QE Identity root certificate names no CRL');
  let rootCrl = null;
  const lacks = [];
  for (const u of urls) {
    const rr = byUrl.get(u);
    if (!rr || rr.status !== 200n) {
      lacks.push(u);
      continue;
    }
    try {
      go.parseRevocationList(rr.bytes());
    } catch {
      continue;
    }
    rootCrl = rr.bytes();
    break;
  }
  if (lacks.length) throw new CannotVerify(`the capture lacks ${lacks.join(', ')}`);
  if (rootCrl === null) throw new Error('no root CA CRL');
  return {
    pck_crl_issuer_chain: pck.chain,
    root_ca_crl: rootCrl,
    pck_crl: pckCrl,
    tcb_info_issuer_chain: tcb.chain,
    tcb_info: tcbInfo,
    tcb_info_signature: hexBytes(tcbSig, 'the TCB Info signature'),
    qe_identity_issuer_chain: qe.chain,
    qe_identity: qeIdentity,
    qe_identity_signature: hexBytes(qeSig, 'the QE Identity signature'),
    pck_certificate_chain: null,
  };
}

/** secs (a number) as ns, rounded down. */
const toNs = (secs) => {
  const whole = Math.floor(secs);
  return BigInt(whole) * 1000000000n + BigInt(Math.floor((secs - whole) * 1e9));
};

/**
 * V2 with one archived capture: DCAP at t = max(floorSecs, issued) (§7). Returns
 * { time } (seconds) on success; throws CannotVerify when the capture cannot vouch for
 * t, and any other Error when the quote fails.
 */
export function verifyArchived(raw, captureBytes, floorSecs) {
  const v = quoteVersion(raw);
  if (v !== 4) throw new CannotVerify(`quote version ${v}; only version 4 is defined (§3.3)`);
  const responses = parseCapture(captureBytes);
  const [issued, next, nextItem] = window(responses);
  const floor = toNs(floorSecs);
  const t = floor > issued ? floor : issued;
  if (!(t < next)) {
    throw new CannotVerify(`the capture expired at ${isoNs(next)} (${nextItem} nextUpdate), not after the evaluation time ${isoNs(t)}`);
  }
  const collateral = captureCollateral(raw, responses);
  verifyQuote(raw, collateral, Number(t / 1000000000n));
  return { time: Number(t) / 1e9 };
}

const isoNs = (ns) => iso(Number(ns / 1000000n) / 1000);

export const iso = (s) => new Date(s * 1000).toISOString().replace(/\.000Z$/, 'Z');
