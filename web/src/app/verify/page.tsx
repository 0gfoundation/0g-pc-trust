import type { Metadata } from 'next'
import Link from 'next/link'
import { chainInfo } from '@/lib/chains'
import { domainOf, EVIDENCE_REPO, PCVERIFY_REPO } from '@/lib/reports'
import { environments, REPO } from '@/lib/site'
import { STEPS } from '@/lib/verdict'

export const metadata: Metadata = { title: 'Verify it yourself · 0G Verify' }

export default function VerifyPage() {
  const envs = environments()
  return (
    <>
      <h1>Verify it yourself</h1>
      <p className="lead">
        This site only lays out public material and the results of checking it. It does not need to be trusted: below are
        all of its inputs, and anyone can run the same tool over them and get the same results.
      </p>

      <h2>Every input</h2>
      <div className="table-scroll">
        <table>
          <tbody>
            <tr>
              <td className="nowrap"><strong>Evidence archive</strong></td>
              <td>
                Each certificate with its hardware report, Intel&apos;s certificate chain and revocation lists, and a public
                Sigstore timestamp. The <a href={`${EVIDENCE_REPO}/tree/evidence`}>evidence branch of 0g-pc-records</a>,
                written every 15 minutes by a public GitHub Actions workflow.
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>Registry contract</strong></td>
              <td>
                The approved code versions and OS images.
                {envs.map((e) => {
                  const d = e.deployments.at(-1)
                  const c = chainInfo(e.chainId)
                  return (
                    <span key={e.name}>
                      {' '}
                      {e.name}:{' '}
                      {d ? (
                        <a href={`${c.explorer}/address/${d.address}`} className="mono">{d.address.slice(0, 10)}…</a>
                      ) : (
                        'not deployed yet (the interim rule applies: compared with the published releases of 0g-pc-e2ee)'
                      )}
                      ;
                    </span>
                  )
                })}{' '}
                <Link href={`/${envs.find((e) => e.deployments.length)?.name ?? envs[0]?.name}/versions/`}>browse it here</Link>.
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>Published originals</strong></td>
              <td>
                The file behind each record (an app-compose.json, or an OS image&apos;s measurements) and its code review:{' '}
                <a href={`${REPO}/tree/main/registry`}>0g-pc-trust/registry</a>. The chain stores only a hash; this site
                recomputes it in your browser and compares.
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>Verifier</strong></td>
              <td>
                <a href={`${PCVERIFY_REPO}/tree/main/client/cmd/pcverify`}>pcverify</a>, open source. The commit used for
                each result is shown beside it.
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>Reproduce with pcverify</h2>
      <div className="card">
        <p className="muted" style={{ marginTop: 0 }}>
          Needs Go 1.27. The Intel side runs offline, from the archived material; reading the registry needs the network.
        </p>
        <pre className="cmd">{`git clone --depth 1 --branch evidence ${EVIDENCE_REPO}
git clone ${PCVERIFY_REPO}
cd 0g-pc-e2ee/client/cmd/pcverify && go build .

# one certificate
./pcverify cert -domain ${domainOf('mainnet')} -archive ../../../../0g-pc-records <fingerprint>
# every archived certificate, as the JSON this site shows
./pcverify cert -domain ${domainOf('mainnet')} -archive ../../../../0g-pc-records -all -json`}</pre>
        <p className="muted small" style={{ marginBottom: 0 }}>
          Exit codes: 0 all verified; 1 a certificate failed or has no evidence; 3 nothing failed, but a certificate could
          not be fully checked.
        </p>
      </div>

      <h2>What each of the seven steps checks</h2>
      <ol className="steps">
        {STEPS.map((s) => (
          <li key={s.step}>
            <span className="n">{s.step}</span>
            <div>
              <strong>{s.title}</strong>
              <div className="what">{s.what}</div>
            </div>
          </li>
        ))}
      </ol>
      <p className="muted small">
        The specification: <a href={`${PCVERIFY_REPO}/blob/main/protocol/GATEWAY-EVIDENCE.md`}>GATEWAY-EVIDENCE.md</a>,
        sections 6–8. A certificate is verified when one hardware report filed for it passes all seven.
      </p>

      <h2>What this proves, and what it does not</h2>
      <div className="two">
        <div className="card">
          <h3 className="tone-ok">It proves</h3>
          <ul className="plain">
            <li>The key of an archived certificate was generated inside the trusted execution environment of an Intel TDX machine.</li>
            <li>The code and OS image that machine booted were published and in force when the certificate was issued, and whether they have been revoked since is on record.</li>
            <li>The published code can be read line by line against its source and its code review.</li>
            <li>A certificate in Certificate Transparency that the archive cannot explain raises an alert.</li>
          </ul>
        </div>
        <div className="card">
          <h3 className="tone-bad">It does not prove</h3>
          <ul className="plain">
            <li>That a particular connection of yours used one of these certificates: for that you need the fingerprint from that connection.</li>
            <li>That the published code has no bugs: publishing makes it reviewable, not flawless.</li>
            <li>That Intel TDX itself has not been broken: the hardware is what the scheme still has to trust.</li>
            <li>Anything in real time: results are recomputed every hour, so the newest certificate may not be included yet.</li>
          </ul>
        </div>
      </div>

      <h2 id="faq">FAQ</h2>
      <details className="faq">
        <summary>Why are two certificates valid at the same time?</summary>
        <p>
          The gateway is deployed blue-green: two sets of machines, each generating its own certificate inside its TEE, with
          traffic moved from one to the other on an upgrade. So two certificates are usually valid at once, and a lookup by
          time lists both.
        </p>
      </details>
      <details className="faq">
        <summary>What does “Failed” mean?</summary>
        <p>
          One step of the certificate&apos;s evidence does not hold; the certificate page shows which. The most common
          reason is that the machine ran a code version that was not approved when the certificate was issued. Such a
          certificate should not be serving requests; if you see one in production, please{' '}
          <a href={`${REPO}/issues`}>report it on GitHub</a>. Staging is a test environment and can have machines booted on an
          old version that no longer take traffic.
        </p>
      </details>
      <details className="faq">
        <summary>How is “Could not finish” different from “Failed”?</summary>
        <p>
          “Failed” means something contradicts the claim. “Could not finish” means nothing does, but something needed is
          missing, for example the registry could not be read or a record has no timestamp. It means neither trusted nor
          untrusted.
        </p>
      </details>
      <details className="faq">
        <summary>What is the difference between retired and revoked?</summary>
        <p>
          Retiring is routine: when a new version ships the old one is retired, and certificates issued before that stay
          valid. Revoking means a problem was found: no certificate that rests on a revoked version is trusted, whenever it
          was issued. Marking a version compromised goes further and can name a past block from which it was not to be
          trusted. All of it is recorded on chain and cannot be rewritten.
        </p>
      </details>
      <details className="faq">
        <summary>Why does mainnet have no registry contract?</summary>
        <p>
          The registry is deployed and exercised on staging first. Until it is deployed on mainnet, mainnet is checked under
          an interim rule: the code version must exactly match a published release of 0g-pc-e2ee, and the OS image must be on
          the list built into pcverify. Once it is deployed, the contract decides.
        </p>
      </details>
      <details className="faq">
        <summary>How often are the results updated?</summary>
        <p>
          Evidence is archived every 15 minutes; this site re-checks the latest archive every hour, and every result shows
          when it was reached. A certificate&apos;s page also reads the current state of its approval records from the chain
          when you open it.
        </p>
      </details>
    </>
  )
}
