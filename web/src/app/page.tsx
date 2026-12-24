import { ArrowRight, ArrowUpRight, ShieldCheck } from 'lucide-react'
import Link from 'next/link'
import { CertTimeline } from '@/components/CertTimeline'
import { Stale } from '@/components/Stale'
import { Terminal } from '@/components/Terminal'
import { chainValues, TrustChain } from '@/components/TrustChain'
import { EnvBlock, Kicker, StatusIcon } from '@/components/ui'
import { NEW_TAB, PC, PCVERIFY_REPO } from '@/lib/links'
import { certView } from '@/lib/ct'
import { allReports, buildInputs, ctReport, envTone, newestInForce, noneInForce, runningVersion, type EnvReport } from '@/lib/reports'
import { environments } from '@/lib/site'
import { CHAIN_CLAIM, primaryRecord } from '@/lib/verdict'

export default function Home() {
  // One block per environment; the selected one shows (EnvBlock). Mainnet, unless an
  // internal browser switched.
  const reports = allReports()
  const build = buildInputs()
  const envs = environments()

  return (
    <>
      <section className="hero dotted">
        <span className="pill">
          <i className="live-dot" /> Live evidence · re-checked hourly
        </span>
        <h1>
          <span className="dim">Proof of what</span> the gateway runs.
        </h1>
        <p className="lead">
          Every valid certificate for 0G Private Computer&apos;s gateway domain, listed and explained, and each one obtained
          inside a gateway machine checked against Intel&apos;s signature and the approved versions. Rerun it yourself.
        </p>
        <div className="actions">
          <Link href="/check/" className="button">
            Check a connection <ArrowRight size={16} aria-hidden />
          </Link>
          <a {...NEW_TAB} href={`${PC}/trusted-privacy`} className="button ghost">
            Why this is private <ShieldCheck size={16} aria-hidden />
          </a>
        </div>
        {reports.map((r) => (
          <EnvBlock key={r.env} env={r.env}>
            <Stats r={r} fallback={build?.built_at ?? ''} />
          </EnvBlock>
        ))}
      </section>

      {reports.map((r) => (
        <EnvBlock key={r.env} env={r.env}>
          <EnvHome r={r} hasRegistry={(envs.find((e) => e.name === r.env)?.deployments.length ?? 0) > 0} now={checkedAt(r, build?.built_at ?? '')} />
        </EnvBlock>
      ))}

      <section className="panel split">
        <div>
          <h2>Check it yourself</h2>
          <p className="muted">
            Every result here comes from public inputs. Build the verifier and run it over the archive; you get the same
            answers.
          </p>
          <Link href="/verify/" className="more">
            Every input and step <ArrowRight size={14} aria-hidden />
          </Link>
        </div>
        {reports.map((r) => (
          <EnvBlock key={r.env} env={r.env}>
            <Terminal
              lines={[
                'git clone --depth 1 --branch evidence https://github.com/0gfoundation/0g-pc-records',
                `git clone ${PCVERIFY_REPO} && cd 0g-pc-e2ee/client/cmd/pcverify`,
                'go build -o pcverify .',
                `./pcverify cert -all -archive ../../../../0g-pc-records -domain ${r.domain}`,
              ]}
            />
          </EnvBlock>
        ))}
      </section>

      <section className="links-grid">
        <a {...NEW_TAB} href={`${PC}/trusted-privacy`}>
          <strong>Why this is private</strong>
          <span>What the gateway TEE protects, and what it does not prove.</span>
          <ArrowUpRight size={16} aria-hidden />
        </a>
        <Link href="/check/">
          <strong>Check a connection</strong>
          <span>Which machine served a request, and what it ran.</span>
          <ArrowRight size={16} aria-hidden />
        </Link>
        <Link href="/verify/">
          <strong>Verify it yourself</strong>
          <span>The inputs, the six steps, the exit codes.</span>
          <ArrowRight size={16} aria-hidden />
        </Link>
      </section>
    </>
  )
}

/** When r was last checked: its report's time, else the site build's. */
function checkedAt(r: EnvReport, built: string): string {
  return r.doc?.generated_at || built || new Date().toISOString()
}

function Stats({ r, fallback }: { r: EnvReport; fallback: string }) {
  const checked = r.doc?.generated_at || fallback
  // Every valid certificate, as Certificate Transparency lists them; the archive alone
  // only in a build without that check.
  const ct = ctReport(r.env)
  const v = ct ? certView(ct, r.certs, fallback || checked) : null
  return (
    <>
      <div className="stats">
        <Stat n={String(v ? v.valid : r.certs.length)} label={v ? 'Valid certificates' : 'Archived certificates'} />
        <Stat n={String(v ? v.verified : r.certs.filter((c) => c.status === 'attested').length)} label="Verified in a TEE" />
        <Stat n={checked ? checked.slice(11, 16) : '—'} label={checked ? `Last check · ${checked.slice(0, 10)} UTC` : 'Last check'} />
      </div>
      {checked ? <Stale at={checked} /> : null}
    </>
  )
}

/** Everything on the home page that belongs to one environment. */
function EnvHome({ r, hasRegistry, now }: { r: EnvReport; hasRegistry: boolean; now: string }) {
  // Its newest certificate in force, shown link by link.
  const latest = newestInForce(r.certs, now)
  const none = noneInForce(r.certs, now)
  const latestReport = latest ? r.doc?.certificates.find((c) => c.cert_sha256 === latest.sha) : undefined
  const latestRecord = latestReport ? primaryRecord(latestReport) : null
  return (
    <>
        <section className="envs">
          <EnvCard r={r} hasRegistry={hasRegistry} now={now} />
        </section>

        {latest && latestRecord ? (
          <section>
            <div className="section-head">
              <h2>Every link, checked</h2>
              <p className="muted">
                The newest {r.env} certificate in force,{' '}
                <Link href={`/cert/${latest.sha}/`} className="mono">
                  {latest.sha.slice(0, 12)}…
                </Link>
                , from its key to the approved versions it runs.
              </p>
            </div>
            <div className="panel">
              <p className="chain-claim">{CHAIN_CLAIM}</p>
              <TrustChain
                record={latestRecord}
                values={chainValues(latestRecord, latest.sha, latest.code, latest.os)}
                certPath={`/cert/${latest.sha}/`}
              />
              <Link href="/verify/#steps" className="more chain-more">
                How each link is checked <ArrowRight size={14} aria-hidden />
              </Link>
            </div>
          </section>
        ) : none ? (
          <section>
            <div className="notice warn">
              No certificate archived from a {r.env} gateway machine is in force to show link by link: {none}.
            </div>
          </section>
        ) : null}

        <section>
          <div className="section-head">
            <h2>Certificate timeline</h2>
            <p className="muted">One lane per gateway machine. Click a certificate to see how it was checked.</p>
          </div>
          <div className="panel timelines">
            <div>
              <div className="tl-env">
                <Kicker>{r.env}</Kicker> <span className="mono muted small">{r.domain}</span>
              </div>
              <CertTimeline env={r.env} certs={r.certs} now={now} />
            </div>
            <div className="legend">
              <span title="Every step passed.">
                <i className="sw tone-ok" /> Verified
              </span>
              <span title="Nothing contradicts it, but something the check needs is missing, so it is neither trusted nor untrusted.">
                <i className="sw tone-warn" /> Incomplete
              </span>
              <span title="Something contradicts the claim, or the private key was reported compromised.">
                <i className="sw tone-bad" /> Failed
              </span>
              <span title="It verified, and its CA has revoked it since, as when its version is retired. The bar ends there.">
                <i className="sw tone-off" /> Revoked
              </span>
              <Link href="/verify/#faq" className="legend-more">
                What these mean
              </Link>
            </div>
          </div>
        </section>
    </>
  )
}

function Stat({ n, label }: { n: string; label: string }) {
  return (
    <div className="stat">
      <span className="n">{n}</span>
      <span className="kicker">{label}</span>
    </div>
  )
}

/** "verified · 1 failed · 1 revoked": the certificates that are not verified, by result. */
function countText(certs: EnvReport['certs']): string {
  if (!certs.length) return 'no results yet'
  const by = new Map<string, number>()
  for (const c of certs) if (c.status !== 'attested') by.set(c.label, (by.get(c.label) ?? 0) + 1)
  return ['verified', ...[...by].map(([label, n]) => `${n} ${label.toLowerCase()}`)].join(' · ')
}

function EnvCard({ r, hasRegistry, now }: { r: EnvReport; hasRegistry: boolean; now: string }) {
  const ok = r.certs.filter((c) => c.status === 'attested').length
  const ct = ctReport(r.env)
  const v = ct ? certView(ct, r.certs, buildInputs()?.built_at || r.doc?.generated_at || '') : null
  // A certificate nothing explains outweighs every archived one that verifies.
  const tone = envTone(r.certs, v?.tone ?? '', now)
  return (
    <Link href="/certificates/" className={`env-card tone-${tone}`}>
      <div className="env-top">
        <div>
          <Kicker>{r.env}</Kicker>
          <div className="mono muted small">{r.domain}</div>
        </div>
        <StatusIcon tone={tone} size={32} />
      </div>
      <div className="env-count">
        <span className="n">
          {ok}
          <span className="of">/{r.certs.length}</span>
        </span>
        <span>{countText(r.certs)}</span>
      </div>
      <div className="segments" aria-hidden>
        {[...r.certs].reverse().map((c) => (
          <i key={c.sha} className={`tone-${c.tone}`} />
        ))}
      </div>
      <dl className="env-facts">
        <div>
          <dt>Running</dt>
          <dd className="mono">{runningVersion(r.certs, now)}</dd>
        </div>
        <div>
          <dt>Approved by</dt>
          <dd>{hasRegistry ? 'On-chain registry' : 'Interim rule'}</dd>
        </div>
      </dl>
      <div className={`env-ct tone-${v?.tone ?? ''}`}>
        <StatusIcon tone={v?.tone ?? ''} size={15} />
        <span>
          Certificate Transparency:{' '}
          {!v ? 'not checked in this build' : v.attention ? `${v.attention} of ${v.total} need attention` : `all ${v.total} unexpired certificates accounted for`}
        </span>
      </div>
      <span className="more">
        Certificates <ArrowRight size={14} aria-hidden />
      </span>
    </Link>
  )
}
