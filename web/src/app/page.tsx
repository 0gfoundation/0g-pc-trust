import Link from 'next/link'
import { StatusIcon } from '@/components/ui'
import { allReports, buildInputs, type EnvReport } from '@/lib/reports'
import { environments } from '@/lib/site'
import { fmtUTC, short, STATUS } from '@/lib/verdict'

export default function Home() {
  const reports = allReports()
  const build = buildInputs()
  const envs = environments()
  return (
    <>
      <section className="hero">
        <h1>See for yourself what code 0G&apos;s gateway runs</h1>
        <p className="lead">
          Requests to the 0G Private Computer first reach a gateway that runs inside an Intel TDX trusted execution
          environment (TEE): the operator cannot see the data inside it, and cannot swap the code without it showing. You
          don&apos;t have to take our word for that. Every certificate the gateway has used, every version approved to
          run, and the result of checking each certificate are published here, and anyone can reproduce them.
        </p>
      </section>

      <h2>Current status</h2>
      <div className="cards">
        {reports.map((r) => (
          <EnvStatus key={r.env} r={r} hasRegistry={(envs.find((e) => e.name === r.env)?.deployments.length ?? 0) > 0} />
        ))}
      </div>
      {build ? <p className="muted small">Re-checked every hour against the latest evidence archive. Last checked {fmtUTC(build.built_at)}.</p> : null}

      <div className="card cta" style={{ marginTop: 20 }}>
        <div>
          <h3>Check a connection</h3>
          <div className="muted">
            Give the time of a request, ideally with the certificate fingerprint, and see which gateway machine served it,
            the version it ran, and whether that version was approved.
          </div>
        </div>
        <Link href="/check/" className="button">
          Check a connection
        </Link>
      </div>

      <h2>How a certificate is judged</h2>
      <div className="flow">
        <div className="stage">
          <span className="num">1 · Certificate</span>
          <h3>The HTTPS certificate you connect to</h3>
          <p>Its private key is generated inside the gateway&apos;s TEE and never leaves that machine.</p>
        </div>
        <div className="stage">
          <span className="num">2 · Hardware report</span>
          <h3>A report signed by Intel</h3>
          <p>It binds the certificate and records the code and OS image the machine booted. It cannot be rewritten later.</p>
        </div>
        <div className="stage">
          <span className="num">3 · Approval</span>
          <h3>Versions published on chain</h3>
          <p>A version is approved only once it is published to the registry contract and its timelock has passed. Revocations are public too.</p>
        </div>
      </div>
      <p className="flow-note">
        When all three line up, whoever holds the certificate is a trusted machine running published code. What each step
        checks in detail: <Link href="/verify/">Verify it yourself</Link>.
      </p>

      <h2>What is published</h2>
      <div className="cards three">
        <div className="card">
          <h3>Every certificate</h3>
          <p className="muted">
            Each certificate the gateway has used, with its hardware report, archived every 15 minutes under a public
            timestamp. A monitor alerts when Certificate Transparency shows a certificate the archive cannot explain.
          </p>
        </div>
        <div className="card">
          <h3>Every approved version</h3>
          <p className="muted">
            Gateway code and OS images are reviewed, then published to an on-chain registry. They take effect after a
            timelock; retirements and revocations are recorded on chain too, and cannot be rewritten.
          </p>
        </div>
        <div className="card">
          <h3>Every result</h3>
          <p className="muted">
            The open-source <code>pcverify</code> checks each certificate. Its results are published with the verifier
            version, the evidence version and the time they were reached.
          </p>
        </div>
      </div>
    </>
  )
}

function EnvStatus({ r, hasRegistry }: { r: EnvReport; hasRegistry: boolean }) {
  const failing = r.certs.filter((c) => c.status !== 'attested')
  const latest = r.certs[0]
  const tone = r.status ? STATUS[r.status].tone : ''
  const n = (k: number) => `${k} certificate${k === 1 ? '' : 's'}`
  let line = 'No results yet'
  if (r.status === 'attested') line = r.certs.length === 1 ? '1 certificate, verified' : `All ${n(r.certs.length)} verified`
  else if (r.status) line = `${failing.length} of ${n(r.certs.length)}: ${STATUS[failing[0]!.status].label.toLowerCase()}`
  return (
    <div className="card status-card">
      <div className="env">
        <strong>{r.env}</strong>
        <span className="mono muted">{r.domain}</span>
      </div>
      <div className={`status-line tone-${tone}`}>
        <StatusIcon tone={tone} />
        {line}
      </div>
      <dl className="kv small">
        {latest ? (
          <>
            <dt>Latest certificate</dt>
            <dd>
              <Link href={`/${r.env}/cert/${latest.sha}/`} className="mono">{short(latest.sha, 12)}</Link>
              <span className="muted">, issued {fmtUTC(latest.issued)}</span>
            </dd>
            <dt>Running</dt>
            <dd>{latest.code || '—'}</dd>
          </>
        ) : null}
        <dt>Approved by</dt>
        <dd>{hasRegistry ? 'the on-chain registry' : 'the interim rule (no registry deployed yet; compared with published releases)'}</dd>
      </dl>
      <div className="links">
        <Link href={`/${r.env}/`}>All certificates →</Link>
        <Link href={`/${r.env}/versions/`}>Approved versions →</Link>
      </div>
    </div>
  )
}
