// Generated from web/src/lib/verdict.ts by web/scripts/build-skill.mjs (pnpm skill). Do not edit.
// What `pcverify cert -json` reports (client/certcheck.Document in 0g-pc-e2ee), and how
// this site says it in plain words. Pure: runs at build time and in the browser alike.
const TONE_RANK = { '': 0, off: 1, ok: 2, warn: 3, bad: 4 };
/** The tone of several things together: the one that most needs a look. */
export function worstTone(tones) {
    return tones.reduce((w, t) => (TONE_RANK[t] > TONE_RANK[w] ? t : w), '');
}
export const STATUS = {
    attested: { label: 'Verified', tone: 'ok' },
    revoked: { label: 'Revoked', tone: 'off' },
    attestation_incomplete: { label: 'Incomplete', tone: 'warn' },
    attestation_failed: { label: 'Failed', tone: 'bad' },
    no_record: { label: 'No evidence', tone: 'bad' },
};
/** The reason (RFC 5280 CRLReason) our own revocations carry, as when a version is retired. */
export const ROUTINE_REASON = 'cessationOfOperation';
/**
 * Whether a revocation's reason says that someone else may hold the private key. Unlike
 * the others it reaches back: when the key got out is not known.
 */
export const keyCompromised = (reason) => reason === 'keyCompromise';
/** Whether a certificate's private key was reported compromised, by its own revocation or by that of another with its key. */
export function leaked(c) {
    return keyCompromised(c.revocationReason) || c.leakedWith !== undefined;
}
/**
 * A certificate's result as it is shown. Its status alone does not say that the CA has
 * revoked a certificate whose evidence does not verify: `revoked` is only for one whose
 * evidence does (§6.3). Nor does it say that the key was compromised, which is an alert
 * even if the evidence verifies.
 */
export function resultOf(status, revoked, reason, leakedWith) {
    const st = STATUS[status];
    if (leaked({ revocationReason: revoked ? reason : undefined, leakedWith }))
        return { label: status === 'revoked' || status === 'attested' ? 'Key compromised' : `${st.label}, key compromised`, tone: 'bad' };
    if (!revoked)
        return st;
    return status === 'revoked' ? st : { label: `${st.label}, revoked`, tone: st.tone };
}
export const STEP_OUTCOME = {
    pass: { label: 'pass', tone: 'ok' },
    fail: { label: 'fail', tone: 'bad' },
    incomplete: { label: 'incomplete', tone: 'warn' },
    skipped: { label: 'not needed', tone: '' },
    '': { label: 'not run', tone: '' },
};
/** The six steps of GATEWAY-EVIDENCE.md §6.2, in plain words. */
export const STEPS = [
    {
        step: 'V1',
        title: 'Evidence on file',
        what: 'The archive is filed under the SHA-256 of this certificate and of its hardware report, every file matches the manifest (sha256sum.txt), and the certificate names this domain.',
        failed: 'the archived evidence is not this certificate’s, or was altered',
        incomplete: 'the archived evidence is incomplete',
    },
    {
        step: 'V2',
        title: 'Signed by Intel',
        what: "The hardware report (TDX quote) carries Intel's signature, checked against the certificate chain and revocation lists archived with it, at a time fixed by a public Sigstore timestamp.",
        failed: "Intel's signature on the hardware report does not verify",
        incomplete: "the hardware report could not be checked (Intel's collateral or a timestamp is missing)",
    },
    {
        step: 'V3',
        title: 'Bound to the certificate',
        what: "The report's report_data is the hash of the evidence manifest, so this certificate came from this machine.",
        failed: 'the hardware report does not bind this certificate',
        incomplete: 'whether the hardware report binds this certificate could not be checked',
    },
    {
        step: 'V4',
        title: 'OS image approved',
        what: "The machine's OS image (MRTD, RTMR1, RTMR2) is a published one. The next two steps rest on it: this OS writes the boot log, and refuses to boot an app other than the one the host declared.",
        failed: 'the OS image is not approved',
        incomplete: 'whether the OS image was approved could not be determined',
    },
    {
        step: 'V5',
        title: 'Boot log replays',
        what: "Each boot event was folded into RTMR3, a register that only code inside the TD can extend — the host and the operator cannot. Replaying the log reproduces the report's RTMR3, so every entry was recorded from inside the machine (by its boot code or the apps it runs), unaltered.",
        failed: 'the boot log does not match the hardware report',
        incomplete: 'the boot log is missing',
    },
    {
        step: 'V6',
        title: 'Code version approved',
        what: 'The code the machine booted (the hash of its app-compose) was published and in force when the certificate was issued.',
        failed: 'the code version it ran was not approved when the certificate was issued',
        incomplete: 'whether the code version was approved could not be determined',
    },
];
export const short = (h, n = 8) => (h.startsWith('0x') ? h.slice(0, n + 2) : h.slice(0, n));
/** "2026-12-03 09:52 UTC", or '' for an empty input. */
export function fmtUTC(iso) {
    if (!iso)
        return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()))
        return iso;
    return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}
/** The record a certificate's status rests on: pcverify lists passing records first. */
export function primaryRecord(c) {
    return c.records[0] ?? null;
}
const bare = (h) => h.toLowerCase().replace(/^0x/, '');
/** The version records.json gives an approval's record, or ''. */
export function labelOf(a, labels) {
    return a ? (labels[bare(a.record_id)] ?? '') : '';
}
/** The code version a record ran: the release it matched, or the registry record's version. */
export function codeLabel(r, labels) {
    if (!r)
        return '';
    if (r.release)
        return r.release;
    const a = r.compose_approval;
    const l = a ? labels[bare(a.record_id)] : undefined;
    if (l)
        return l;
    return r.compose_hash ? `compose ${short(r.compose_hash)}` : '';
}
export function osLabel(r, labels) {
    if (!r)
        return '';
    const a = r.os_image_approval;
    const l = a ? labels[bare(a.record_id)] : undefined;
    if (l)
        return l;
    return r.os_image ?? '';
}
/** Where an approval came from, in a sentence. */
export function approvalBasis(a, label) {
    if (!a)
        return 'Interim rule: no registry contract is deployed for this environment yet, so it is compared with the published releases of 0g-pc-e2ee (and the OS images pcverify lists)';
    const where = a.contract ? `the ${a.env} registry ${short(a.contract, 6)}…` : `the ${a.env} registry`;
    const back = a.backfilled ? ' (the certificate predates the contract, so it is judged by backfilled records)' : '';
    if (a.outcome === 'unknown')
        return `${cap(where)} could not be read`;
    if (a.outcome === 'rejected' && !label)
        return `Not approved in ${where}${back}`;
    const verdict = a.outcome === 'approved' ? 'Approved' : 'Not approved';
    return `${verdict} in ${where}, record “${label || short(a.record_id)}”${back}`;
}
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
/** "on 2026-12-24 03:27 UTC (cessationOfOperation)": when the CA revoked it, and the reason it gives. */
function revokedOn(rv) {
    return [rv?.revoked_at ? `on ${fmtUTC(rv.revoked_at)}` : '', rv?.reason ? `(${rv.reason})` : ''].filter(Boolean).join(' ');
}
/** What a certificate's result means, in a sentence or two. */
export function headline(c, labels) {
    if (c.leaked_with !== undefined)
        return `Its private key was reported compromised${c.leaked_with ? ` (${c.leaked_with})` : ''}. When that happened is not known, so it is not to be trusted at any time. ${ownHeadline(c, labels)}`;
    return ownHeadline(c, labels);
}
/** The same, by the certificate's own evidence and revocation alone. */
function ownHeadline(c, labels) {
    const revoked = c.revocation?.state === 'revoked';
    if (revoked && c.status !== 'revoked')
        return `${evidenceHeadline(c, labels)} Its CA has also revoked it, ${revokedOn(c.revocation)}${keyCompromised(c.revocation?.reason) ? ': its private key was reported compromised' : ''}.`;
    return evidenceHeadline(c, labels);
}
function evidenceHeadline(c, labels) {
    const r = primaryRecord(c);
    const code = codeLabel(r, labels);
    const os = osLabel(r, labels);
    const origin = `key was generated inside an Intel TDX trusted execution environment, on a machine running the published code version ${code || '(unnamed)'}${os ? ` on the OS image ${os}` : ''}.`;
    switch (c.status) {
        case 'attested':
            return `This certificate's ${origin}`;
        case 'revoked':
            if (keyCompromised(c.revocation?.reason))
                return `Its CA revoked this certificate ${revokedOn(c.revocation)}: its private key was reported compromised. When that happened is not known, so it is not to be trusted at any time. Its evidence still verifies: its ${origin}`;
            return `Its CA revoked this certificate ${revokedOn(c.revocation)}, so it is not to be trusted from then on. Its evidence still verifies: its ${origin}`;
        case 'no_record':
            return 'The archive holds no evidence for this certificate, so nothing shows it came from a trusted execution environment.';
        case 'attestation_failed':
        case 'attestation_incomplete': {
            // The evidence passes, so what is missing is the CA's word (§6.4).
            if (c.status === 'attestation_incomplete' && r?.outcome === 'pass')
                return "The check is incomplete: the evidence verifies, but whether the CA has revoked this certificate could not be determined. Nothing was found that contradicts it.";
            const want = c.status === 'attestation_failed' ? 'fail' : 'incomplete';
            const i = r ? r.steps.findIndex((s) => s.outcome === want) : -1;
            const why = i >= 0 ? STEPS[i][want === 'fail' ? 'failed' : 'incomplete'] : '';
            return c.status === 'attestation_failed'
                ? `The check failed${why ? `: ${why}` : ''}.`
                : `The check is incomplete${why ? `: ${why}` : ''}. Nothing was found that contradicts it.`;
        }
    }
}
/** A SHA-256 fingerprint as people copy it (colons, spaces, either case) → 64 hex, or null. */
export function normalizeFingerprint(s) {
    const h = s.trim().replace(/^sha-?256\s*(fingerprint)?\s*[:=]?\s*/i, '').replace(/[\s:]/g, '').toLowerCase();
    return /^[0-9a-f]{64}$/.test(h) ? h : null;
}
/** Whether t falls in a certificate's validity: before, during or after. */
export function validityAt(r, t) {
    if (!r?.not_before || !r.not_after)
        return 'unknown';
    if (t < new Date(r.not_before))
        return 'before';
    if (t > new Date(r.not_after))
        return 'after';
    return 'valid';
}
/** The trust chain as a picture shows it: five links, each one or two of the six steps. */
/**
 * What the five links check, in one sentence. "Check", not "show": it sits above the
 * newest certificate's chain whatever that certificate's result is.
 */
export const CHAIN_CLAIM = 'The five links check that this certificate’s key was created inside a genuine Intel TDX machine, running approved code on an approved OS image.';
/**
 * The five links of the trust chain. `plain` says what a link establishes, for a reader
 * who does not know the registers in `kicker`; `steps` are the spec's step ids, shown
 * only where steps are listed one by one (they match pcverify's output).
 */
export const CHAIN = [
    { key: 'cert', kicker: 'TLS · archived', title: 'Certificate', plain: 'The evidence on file is this certificate’s, unaltered.', steps: ['V1'] },
    { key: 'intel', kicker: 'TDX quote', title: 'Signed by Intel', plain: 'A genuine Intel TDX machine vouches for this certificate.', steps: ['V2', 'V3'] },
    { key: 'os', kicker: 'MRTD · RTMR1-2', title: 'OS image', plain: 'Its operating system is an approved image, which the next two links rely on.', steps: ['V4'] },
    { key: 'boot', kicker: 'RTMR3 replay', title: 'Boot log', plain: 'Only code inside the machine (its boot code and the apps it runs) can write this log — not the host, not the operator. It names the app it booted.', steps: ['V5'] },
    { key: 'code', kicker: 'App-compose', title: 'Code version', plain: 'The code it ran was approved when the certificate was issued.', steps: ['V6'] },
];
const STEP_RANK = { pass: 0, skipped: 0, '': 1, incomplete: 2, fail: 3 };
/** One link's outcome: the worst of its steps; a link with no steps run is ''. */
export function linkOutcome(r, steps) {
    if (!r)
        return '';
    const got = r.steps.filter((s) => steps.includes(s.step));
    if (got.length === 0)
        return '';
    return got.reduce((w, s) => (STEP_RANK[s.outcome] > STEP_RANK[w] ? s.outcome : w), got[0].outcome);
}
/** Why a link did not pass, in the words of its first failing step, or ''. */
export function linkReason(r, steps) {
    if (!r)
        return '';
    for (const s of r.steps) {
        if (!steps.includes(s.step))
            continue;
        const plain = STEPS.find((p) => p.step === s.step);
        if (s.outcome === 'fail')
            return plain?.failed ?? s.detail;
        if (s.outcome === 'incomplete')
            return plain?.incomplete ?? s.detail;
    }
    return '';
}
