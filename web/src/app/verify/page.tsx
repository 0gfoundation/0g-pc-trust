import type { Metadata } from 'next'
import { Archive, Check, FileCheck2, Landmark, Minus, Terminal as TerminalIcon } from 'lucide-react'
import Link from 'next/link'
import { Terminal } from '@/components/Terminal'
import { EnvBlock } from '@/components/ui'
import { chainInfo } from '@/lib/chains'
import { NEW_TAB, PC } from '@/lib/links'
import { domainOf, EVIDENCE_REPO, PCVERIFY_REPO } from '@/lib/reports'
import { environments, REPO } from '@/lib/site'
import { CHAIN, STEPS } from '@/lib/verdict'

export const metadata: Metadata = { title: 'Verify it yourself · PC Trust' }

export default function VerifyPage() {
  // One block per environment; the selected one shows (mainnet unless switched).
  const envs = environments()
  return (
    <>
      <header className="page-head">
        <span className="kicker">Verify it yourself</span>
        <h1>Don&apos;t trust this site. Rerun it.</h1>
        <p className="lead">
          Every result here comes from four public inputs. Run the same verifier over them and you get the same answers.
          Why the gateway is private in the first place: <a {...NEW_TAB} href={`${PC}/trusted-privacy`}>Trusted Privacy</a>.
        </p>
      </header>

      <section>
        <h2>The four inputs</h2>
        <div className="input-grid">
          <Input icon={<Archive size={20} strokeWidth={1.6} />} title="Evidence archive" href={`${EVIDENCE_REPO}/tree/evidence`} link="0g-pc-records, evidence branch">
            Each certificate with its Intel hardware report, Intel&apos;s certificate chain and revocation lists, and a public
            timestamp. Written every 15 minutes by a public workflow.
          </Input>
          {envs.map((e) => {
            const d = e.deployments.at(-1)
            const c = chainInfo(e.chainId)
            return (
              <EnvBlock key={e.name} env={e.name}>
                <Input icon={<Landmark size={20} strokeWidth={1.6} />} title="Registry contract" href="/versions/" link="Browse approved versions" internal>
                  The approved code versions and OS images, and any revocations.{' '}
                  {d ? (
                    <>
                      On {e.name}:{' '}
                      <a {...NEW_TAB} href={`${c.explorer}/address/${d.address}`} className="mono">
                        {d.address.slice(0, 10)}…
                      </a>
                      .
                    </>
                  ) : (
                    <>Not deployed on {e.name} yet.</>
                  )}
                </Input>
              </EnvBlock>
            )
          })}
          <Input icon={<FileCheck2 size={20} strokeWidth={1.6} />} title="Published originals" href={`${REPO}/tree/main/registry`} link="0g-pc-trust/registry">
            The file behind each record and its code review. The chain stores only a hash; the versions page rehashes the file
            in your browser.
          </Input>
          <Input icon={<TerminalIcon size={20} strokeWidth={1.6} />} title="Verifier" href={`${PCVERIFY_REPO}/tree/main/client/cmd/pcverify`} link="pcverify, open source">
            Checks each certificate in six steps. Every result names the pcverify commit that reached it.
          </Input>
        </div>
      </section>

      <section className="panel split">
        <div>
          <h2>Run it</h2>
          <p className="muted">Needs Go 1.27. The Intel side runs offline from the archive; reading the registry and the CA&apos;s revocation lists needs the network.</p>
          <div className="exit-codes">
            <span>
              <code className="tone-ok">0</code> all verified
            </span>
            <span>
              <code className="tone-bad">1</code> a certificate failed, has no evidence, or is revoked
            </span>
            <span>
              <code className="tone-warn">3</code> nothing failed, something could not be checked
            </span>
          </div>
        </div>
        {envs.map((e) => (
          <EnvBlock key={e.name} env={e.name}>
            <Terminal
              lines={[
                `git clone --depth 1 --branch evidence ${EVIDENCE_REPO}`,
                `git clone ${PCVERIFY_REPO} && cd 0g-pc-e2ee/client/cmd/pcverify`,
                'go build -o pcverify .',
                `./pcverify cert -domain ${domainOf(e.name)} -archive ../../../../0g-pc-records -all -json`,
              ]}
            />
          </EnvBlock>
        ))}
      </section>

      <section id="steps">
        <div className="section-head">
          <h2>Six steps, five links</h2>
          <a {...NEW_TAB} href={`${PCVERIFY_REPO}/blob/main/protocol/GATEWAY-EVIDENCE.md`} className="more">
            The specification, §6–8
          </a>
        </div>
        <div className="guide">
          {CHAIN.map((l) => (
            <div key={l.key} className="guide-link">
              <span className="kicker">{l.kicker}</span>
              <strong>{l.title}</strong>
              <p className="muted small">{l.plain}</p>
              {l.steps.map((id) => {
                const s = STEPS.find((x) => x.step === id)!
                return (
                  <div key={id} className="guide-step">
                    <span className="mono">{id}</span>
                    <div>
                      <span className="t">{s.title}</span>
                      <p>{s.what}</p>
                    </div>
                  </div>
                )
              })}
            </div>
          ))}
        </div>
        <p className="muted small">
          A certificate is verified when one hardware report filed for it passes all six and, until it expires, the CA that
          issued it has not revoked it: pcverify reads the CA&apos;s revocation list (CRL) as it is now.
        </p>
      </section>

      <section className="split-2">
        <div className="panel">
          <h2>It proves</h2>
          <ul className="claims">
            <Claim ok>An archived certificate was obtained by a genuine Intel TDX machine, whose approved code generates the key inside it.</Claim>
            <Claim ok>The code and OS image that machine booted were approved when the certificate was issued; any revocation since is on record.</Claim>
            <Claim ok>The approved compose can be read line by line, with its review.</Claim>
            <Claim ok>A valid certificate for the domain in Certificate Transparency that nothing explains is flagged here.</Claim>
          </ul>
        </div>
        <div className="panel">
          <h2>It does not prove</h2>
          <ul className="claims">
            <Claim>That your connection used one of these certificates. For that, check its fingerprint.</Claim>
            <Claim>That no one outside a gateway machine holds a key for the domain. Certificates obtained elsewhere are still valid, such as wildcard *.0g.ai certificates and those issued before archiving began; the Certificates page lists each with its reason. Whoever holds one could terminate TLS for a direct connection without a new certificate appearing.</Claim>
            <Claim>That every image an approved version runs was built from its published source. Build provenance is checked before a gateway version is approved, with exceptions: staging&apos;s first version, approved before the check existed, and two mainnet versions built before images carried it, already running before mainnet&apos;s registry. Mainnet&apos;s stand-in rule does not check it.</Claim>
            <Claim>That the published code has no bugs. Publishing makes it reviewable, not flawless.</Claim>
            <Claim>That Intel TDX itself is unbroken. The hardware is what the scheme still trusts.</Claim>
            <Claim>That a browser refuses a revoked certificate. Most do not check; pcverify and this site do.</Claim>
            <Claim>Anything in real time. Results are recomputed hourly.</Claim>
          </ul>
        </div>
      </section>

      <section id="faq">
        <h2>FAQ</h2>
        <Faq q="Why are two certificates valid at the same time?">
          The gateway is deployed blue-green: two sets of machines, each generating its own certificate inside its TEE, with
          traffic moved from one to the other on an upgrade. A lookup by time lists both.
        </Faq>
        <Faq q="What does “Failed” mean?">
          One step does not hold; the certificate page shows which. Most often the machine ran a code version that was not
          approved when the certificate was issued. Such a certificate should not serve traffic; if you see one on mainnet,{' '}
          <a {...NEW_TAB} href={`${REPO}/issues`}>report it</a>. Staging is a test environment and can have machines booted on an old
          version that take no traffic.
        </Faq>
        <Faq q="How is “Incomplete” different from “Failed”?">
          “Failed” means something contradicts the claim. “Incomplete” means nothing does, but something the check needs is
          missing: Intel’s collateral or a timestamp, the boot log, or a registry or a CA&apos;s revocation list that could not be read. It is neither
          trusted nor untrusted.
        </Faq>
        <Faq q="What does “Revoked” on a certificate mean?">
          The CA that issued it has withdrawn it, usually at our request because the version it ran was retired. The evidence
          still shows it came from a gateway machine, and connections made before the revocation were good, unless the
          reason was a compromised key (below). From then on it is not to be trusted. Most browsers do not check and accept it
          until it expires.
        </Faq>
        <Faq q="What does “Key compromised” mean?">
          The CA revoked the certificate because its private key was reported compromised: someone outside the gateway machine
          may hold it. When that happened is not known, so neither is whether connections made before the revocation could be
          trusted.
        </Faq>
        <Faq q="What is the difference between a retired and a revoked version?">
          Retiring is routine: the old version is retired when a new one ships. Certificates issued before stay good until they
          expire, or until we revoke them at the CA. Revoking means a problem was found: nothing that rests on a revoked version is trusted, whenever it was issued.
          Marking a version compromised can also name a past block from which it was not to be trusted. All of it is on
          chain.
        </Faq>
        <Faq q="Why does mainnet have no registry contract?">
          The registry is exercised on staging first. Until it is deployed on mainnet, the code version must exactly match a
          published release of 0g-pc-e2ee, and the OS image must be on pcverify&apos;s list.
        </Faq>
        <Faq q="How often are the results updated?">
          Evidence is archived every 15 minutes and re-checked here every hour. A certificate&apos;s page also reads its
          approvals from the chain when you open it. <Link href="/check/">Check a connection</Link> uses the same results.
        </Faq>
      </section>
    </>
  )
}

function Input({ icon, title, href, link, internal, children }: { icon: React.ReactNode; title: string; href: string; link: string; internal?: boolean; children: React.ReactNode }) {
  return (
    <div className="input-card">
      <span className="icon-box">{icon}</span>
      <strong>{title}</strong>
      <p>{children}</p>
      {internal ? <Link href={href}>{link} →</Link> : <a {...NEW_TAB} href={href}>{link} ↗</a>}
    </div>
  )
}

function Claim({ ok, children }: { ok?: boolean; children: React.ReactNode }) {
  return (
    <li>
      {ok ? <Check className="tone-ok" size={16} aria-hidden /> : <Minus className="muted" size={16} aria-hidden />}
      <span>{children}</span>
    </li>
  )
}

function Faq({ q, children }: { q: string; children: React.ReactNode }) {
  return (
    <details className="fold faq">
      <summary>{q}</summary>
      <p>{children}</p>
    </details>
  )
}
