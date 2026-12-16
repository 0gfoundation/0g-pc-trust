// Generated from web/src/lib/check.ts by web/scripts/build-skill.mjs (pnpm skill). Do not edit.
// The lookup on /check/, over what is on file for a domain: `pctrust-monitor ctcheck
// -from-history -json` (CI, .github/workflows/web.yml) lists every record of the
// Certificate Transparency history 0g-pc-records keeps, and every certificate
// archived from a gateway machine that the history lacks, expired or not, one per
// issuance, sorted as the live check sorts. Pure, so the client component can
// import it.
import { CT_GROUPS, CT_STATUS, groupOf } from './ct.mjs';
import { fmtUTC } from './verdict.mjs';
/**
 * Whether a certificate naming names is valid for domain, as the monitor decides it
 * (cthistory.Covers): the domain itself, or a wildcard whose single label the domain
 * fills, in any case, a trailing dot ignored.
 */
export function covers(names, domain) {
    const norm = (s) => s.toLowerCase().replace(/\.$/, '');
    const d = norm(domain);
    const dot = d.indexOf('.');
    return names.some((raw) => {
        const n = norm(raw);
        return n === d || (n.startsWith('*.') && dot > 0 && n.slice(2) === d.slice(dot + 1));
    });
}
/** Every SHA-256 an issuance is on file under. */
export function shasOf(c) {
    return [c.cert_sha256, ...(c.also ?? [])];
}
/** Whether t falls within a certificate's validity, both ends included (RFC 5280 §4.1.2.5). */
export function validAt(c, t) {
    const nb = Date.parse(c.not_before);
    const na = Date.parse(c.not_after);
    return !Number.isNaN(nb) && !Number.isNaN(na) && nb <= t.getTime() && t.getTime() <= na;
}
/** The issuance a fingerprint names, by any certificate on file for it. */
export function findOnFile(certs, fp) {
    return certs.find((c) => shasOf(c).includes(fp)) ?? null;
}
/**
 * The issuance a fingerprint names, in the chosen environment first: a wildcard
 * covers every environment's domain, and is on file for each.
 */
export function findInHistory(history, env, fp) {
    const envs = [env, ...Object.keys(history).filter((e) => e !== env)];
    for (const e of envs) {
        const c = history[e] ? findOnFile(history[e], fp) : null;
        if (c)
            return { env: e, c };
    }
    return null;
}
/**
 * When the history began: its earliest record. Every certificate valid from then on
 * is on file. One that had expired by then is on file only if the archive holds it,
 * since Certificate Transparency services list only certificates that have not.
 */
export function historyStart(certs) {
    let first = null;
    for (const c of certs)
        if (c.first_seen && (!first || Date.parse(c.first_seen) < Date.parse(first)))
            first = c.first_seen;
    return first;
}
const ORDER = CT_GROUPS.map((g) => g.key);
/** What could have served a request at t. */
export function atTime(certs, archived, t) {
    const bySha = new Map(archived.map((a) => [a.sha, a]));
    const valid = certs.filter((c) => validAt(c, t));
    const gateway = [];
    const others = [];
    for (const c of valid) {
        const a = shasOf(c)
            .map((s) => bySha.get(s))
            .find((x) => x);
        if (a)
            gateway.push({ c, archived: a });
        else
            others.push(c);
    }
    others.sort((x, y) => ORDER.indexOf(groupOf(x.status)) - ORDER.indexOf(groupOf(y.status)));
    const versions = [...new Set(gateway.map((g) => g.archived.code))];
    const start = historyStart(certs);
    return { valid, gateway, others, versions, beforeHistory: !!start && t.getTime() < Date.parse(start) };
}
/** "15 wildcard, 2 listed": what the others are, by group, in the order a page shows groups. */
export function countByGroup(certs) {
    return CT_GROUPS.map((g) => {
        const n = certs.filter((c) => groupOf(c.status) === g.key).length;
        return n ? `${n} ${GROUP_NOUN[g.key]}` : '';
    })
        .filter(Boolean)
        .join(', ');
}
const GROUP_NOUN = {
    attention: 'needing attention',
    verified: 'with an archived key',
    listed: 'listed with a reason',
    wildcard: 'wildcard',
};
/** Changes when CheckData changes in a way an older reader would misread. */
export const CHECK_DATA_FORMAT = 1;
function outside(t, notBefore, notAfter) {
    if (!t || !notBefore || !notAfter || validAt({ not_before: notBefore, not_after: notAfter }, t))
        return null;
    return t < new Date(notBefore) ? 'before' : 'after';
}
function outsideNotice(o, notBefore, notAfter) {
    if (!o)
        return [];
    const why = o === 'before'
        ? `That time is before this certificate became valid (${fmtUTC(notBefore)})`
        : `That time is after this certificate expired (${fmtUTC(notAfter)})`;
    return [{ tone: 'warn', text: `${why}, so the request cannot have used it. Check the time or the fingerprint.` }];
}
const plural = (n, one, many) => (n === 1 ? one : many);
/**
 * The answer /check/ gives: a fingerprint names a certificate (the archive's first,
 * then what is on file, the chosen environment first); a time lists what could have
 * served the request then. Null when the query has neither.
 */
export function lookup(data, q) {
    const domain = data.envs.find((e) => e.env === q.env)?.domain ?? '';
    const onFile = data.history[q.env] ?? null;
    if (q.fp) {
        const fp = q.fp;
        const found = findInHistory(data.history, q.env, fp);
        const hit = data.certs.find((c) => c.sha === fp) ?? (found ? data.certs.find((c) => c.env === found.env && shasOf(found.c).includes(c.sha)) : undefined);
        if (hit) {
            const o = outside(q.t, hit.notBefore, hit.notAfter);
            const other = hit.env !== q.env ? [{ tone: 'info', text: `This certificate is for ${hit.domain} (${hit.env}), not the service you chose.` }] : [];
            return { kind: 'archived', env: q.env, domain, cert: hit, outside: o, notices: [...other, ...outsideNotice(o, hit.notBefore, hit.notAfter)] };
        }
        if (found)
            return onFileAnswer(q, domain, found);
        return {
            kind: 'not_found',
            env: q.env,
            domain,
            fp,
            history: !!onFile,
            atTime: q.t && onFile ? atTimeAnswer(q.env, domain, q.t, onFile, data.certs, data.generated_at) : null,
        };
    }
    if (!q.t)
        return null;
    if (onFile)
        return atTimeAnswer(q.env, domain, q.t, onFile, data.certs, data.generated_at);
    return archivedAtAnswer(q.env, domain, q.t, data.certs, data.generated_at);
}
function onFileAnswer(q, domain, found) {
    const c = found.c;
    const st = CT_STATUS[c.status];
    const names = c.dns_names.join(', ');
    let headline;
    let text;
    switch (groupOf(c.status)) {
        case 'verified':
            // A certificate whose key is an archived one's, not archived itself.
            headline = 'This certificate has the key of a certificate obtained inside a gateway machine.';
            text = `It is not archived itself: ${c.reason || "its public key is an archived certificate's"}. Look that certificate up on Certificates.`;
            break;
        case 'listed':
            headline = 'This certificate was not obtained inside a gateway machine.';
            text = `It is listed in the records repository with a public reason: ${c.reason || 'none given'}. A connection that used it was not served by a gateway machine.`;
            break;
        case 'wildcard':
            headline = 'This is a wildcard certificate, not obtained inside a gateway machine.';
            text = `It is for ${names}. Whoever holds it can serve ${domain}, so a connection that used it was not served by a gateway machine. Wildcards are a known gap this site reports but cannot close.`;
            break;
        default:
            headline = c.status === 'unexplained' ? 'Nothing explains this certificate.' : st.label;
            text =
                c.status === 'unexplained'
                    ? `It is logged in Certificate Transparency for ${names}, but it was neither obtained inside a gateway machine nor listed with a reason. If your connection used it, report it.`
                    : c.reason || '';
    }
    const o = outside(q.t, c.not_before, c.not_after);
    const other = found.env !== q.env ? [{ tone: 'info', text: `This certificate is on file for the ${found.env} service, not the one you chose.` }] : [];
    return {
        kind: 'on_file',
        env: q.env,
        domain,
        foundIn: found.env,
        cert: c,
        outside: o,
        notices: [...other, ...outsideNotice(o, c.not_before, c.not_after)],
        tone: st.tone || 'warn',
        headline,
        text,
    };
}
function atTimeAnswer(env, domain, t, onFile, certs, generatedAt) {
    const r = atTime(onFile, certs.filter((c) => c.env === env), t);
    const when = fmtUTC(t.toISOString());
    const base = {
        kind: 'at_time',
        env,
        domain,
        t: t.toISOString(),
        valid: r.valid.length,
        gateway: r.gateway.map((g) => g.archived),
        others: r.others,
        versions: r.versions,
        historyStart: historyStart(onFile),
        beforeHistory: r.beforeHistory,
    };
    if (r.valid.length === 0)
        return {
            ...base,
            tone: 'warn',
            headline: `No certificate on file for ${domain} was valid at ${when}.`,
            text: `If that is within the last hour, it may not have been checked yet (results as of ${fmtUTC(generatedAt)}).`,
        };
    const gwOk = r.gateway.length > 0 && r.gateway.every((g) => g.archived.status === 'attested');
    const bad = r.others.some((c) => CT_STATUS[c.status].tone === 'bad');
    const headline = r.gateway.length
        ? gwOk
            ? 'Whichever gateway machine served it, it verified.'
            : 'Not every gateway certificate valid then verified. A fingerprint tells which one you had.'
        : 'No certificate from a gateway machine was valid then.';
    const first = r.gateway.length
        ? `At ${when}, ${r.gateway.length} ${plural(r.gateway.length, 'certificate obtained inside a gateway machine was', 'certificates obtained inside gateway machines were')} valid for ${domain}. The gateway runs blue and green sides, each with its own certificate; a request that reached it was served by one of them.`
        : `At ${when}, none of the certificates valid for ${domain} was obtained inside a gateway machine.`;
    const rest = r.others.length
        ? ` ${r.others.length} other ${plural(r.others.length, 'certificate was', 'certificates were')} valid then (${countByGroup(r.others)}): a server holding one could have answered for ${domain} instead. The fingerprint of your connection tells which certificate it used.`
        : '';
    return { ...base, tone: bad ? 'bad' : gwOk ? 'ok' : 'warn', headline, text: first + rest };
}
function archivedAtAnswer(env, domain, t, certs, generatedAt) {
    const valid = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter));
    const allOk = valid.length > 0 && valid.every((c) => c.status === 'attested');
    const when = fmtUTC(t.toISOString());
    const base = { kind: 'archived_at_time', env, domain, t: t.toISOString(), valid };
    if (valid.length === 0)
        return {
            ...base,
            tone: 'warn',
            headline: `No archived certificate for ${domain} was valid at ${when}.`,
            text: `If that is within the last hour, it may not have been checked yet (results as of ${fmtUTC(generatedAt)}).`,
        };
    return {
        ...base,
        tone: allOk ? 'ok' : 'warn',
        headline: allOk ? 'Whichever machine served it, it verified.' : 'Not every certificate valid then verified. A fingerprint tells which one you had.',
        text: `At ${when}, ${valid.length} certificate${valid.length === 1 ? ' was' : 's were'} valid for ${domain}. The gateway runs blue and green sides, each with its own certificate; your connection used one of them.`,
    };
}
