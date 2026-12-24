# web

The public verification website: <https://0gfoundation.github.io/0g-pc-trust/>.

A static Next.js export (`output: 'export'`), published to GitHub Pages by
[`.github/workflows/web.yml`](../.github/workflows/web.yml) on every push to `main`
that touches `web/`, `registry/`, `contracts/deployments.json` or the ABI.

## What it shows

Its pages:

| Path | What it is |
| --- | --- |
| `/` | The state of each environment at a glance: counts, one card per environment, the trust chain of the newest certificate link by link, a certificate timeline (one lane per gateway machine), and the command to rerun it. |
| `/check/` | **Check a connection**: a time, and optionally a certificate's SHA-256 fingerprint. A time gives every certificate on file that was valid then, expired or not: those obtained inside a gateway machine, with the CVM that held each (app and instance id), the version it ran, whether that was approved, and the versions the gateway could have run then; and every other certificate that could have served the domain (listed, wildcard, unexplained), with what accounts for it. A fingerprint names one of them. It runs over the reports built into the page; nothing typed leaves the browser. |
| `/check/data.json` | What `/check/` looks up, as JSON: every archived certificate with its verdict, and every certificate on file per environment. The [`pc-trust-check` skill](../skills/pc-trust-check/) reads it. |
| `/skills/pc-trust-check.zip` | That skill, as the ZIP Claude's apps take for an upload (its folder at the root), built from the same commit as the data. `/check/` links it, with how to install it. |
| `/certificates/` | Every valid certificate of the environment's domain, as Certificate Transparency lists them (see below), grouped by what accounts for each: needing attention, verified in a gateway machine (each with its five links), listed with a reason, wildcard. Counts, the timeline of archived certificates, and archived certificates no longer valid, folded at the end. |
| `/cert/<sha256>/` | One certificate (its fingerprint names the environment): the verdict in a sentence, the trust chain with the link that failed and why, fact tiles (issued, expires, machine, code version, OS image and what approved them), the six steps (GATEWAY-EVIDENCE.md §6), grouped by link, with pcverify's own detail, and the commands that reproduce it. The approvals are also read again from the chain in the browser, so a revocation since the report shows at once. |
| `/versions/` | The registry, read in the browser: every record on chain with its state, its original fetched and hashed here, compared with `records.json`; every event of the contract. Records are grouped into the gateway's and the providers'. Provider code is summed up in a line, then shows its newest deployment, the others behind "Show more", one card per deployment (one digest), listing each provider it is approved for with that provider's own state: the first few, the rest behind "Show more". Neither toggle hides a provider that is compromised, not in `records.json`, or whose file does not match, and the deployments' toggle says how many behind it have a file that could not be checked. `?rpc=<url>` reads through another endpoint. |
| `/verify/` | The four inputs, how to rerun `pcverify`, the six steps grouped into the five links, what this proves and does not, FAQ. |

### One set of pages, one environment at a time

URLs carry no environment. Every page is built with a block per environment, and
`<html data-env>` decides which one shows: mainnet unless something says otherwise.
A script in `<head>` sets it before the page paints, so a browser on staging never
flashes mainnet. In order, the environment comes from:

1. the URL: `?env=staging`, or a certificate page's own environment;
2. the one this browser selected, with the switch or by a URL as above;
3. mainnet.

Opening any page with `?internal` (or `?internal=1`) shows a Mainnet / Staging switch
in the header, and flipping it changes every page; the selection lasts on that
browser. `?internal=0`, or the button on the banner, hides the switch again. Any other
browser that follows a staging link (`?env=staging`, a staging certificate) sees
staging with an "internal" banner and the switch, so it can go back; there the
selection lasts only for the tab. Staging's certificate pages carry a `noindex`
robots tag. Which environments are internal is `INTERNAL_ENVS` in
`src/lib/visibility.ts`.

None of this is access control: the site is static, every page carries staging's
results, and staging's evidence and registry are public anyway. To share a page as
staging shows it, add `?env=staging`.

Why the gateway is private at all is explained on 0G Private Computer's own
[Trusted Privacy](https://pc.0g.ai/trusted-privacy) page; this site links there
rather than repeating it, and shows the evidence.

### Look

The site follows 0G Private Computer's look: its dark palette, sand accent, mono
numerals and dotted surfaces, from PC's design tokens. PC's licensed sans is not
used here; Geist (SIL Open Font License, the `geist` package) stands in, with Geist
Mono for numbers and hashes. Icons are `lucide-react`.

The trust chain groups the six steps into five links (`CHAIN` in
[`src/lib/verdict.ts`](src/lib/verdict.ts)), in the order the steps depend on each
other: certificate (V1), signed by Intel (V2, V3), OS image (V4), boot log (V5), code
version (V6). The OS image comes before the boot log and the code version because
both rest on it. A link shows the worst outcome of its steps. Each link carries a
one-line `plain` description; the step ids (V1–V6) are shown only where steps are
listed one by one (the certificate page, grouped by link, and `/verify`), because
they match pcverify's output and the specification. A
certificate whose check could not run to the end is labelled **Incomplete**: nothing
contradicts it, but something the check needs is missing, or its CA's revocation list
could not be read. One whose evidence verifies but which its CA has revoked is
**Revoked**: not to be trusted since, and not an alert, because revoking is how a
retired version's certificates are ended (GATEWAY-EVIDENCE.md §6.4). A revoked
certificate whose evidence does not verify keeps its failure ("Failed, revoked").
One revoked because its key was compromised (`keyCompromise`) is **Key compromised**,
an alert, and never called good for any time, since when the key got out is not known.
A listed or wildcard certificate stays in its group, revoked or not. A revocation is of one certificate,
and says nothing here of another with the same key (monitor/README.md, Limits). It counts
whether pcverify read it off the CA's list or Cert Spotter reports it, as the monitor has
it too. CAs drop a certificate from their lists once it expires, and may serve a list older than the revocation, so each build carries over the revocations the site already publishes
(`/check/data.json`), marked `recorded` in its report. They are this site's word, not
the CA's: rerunning pcverify on an expired certificate does not show them.

### The certificate reports

[`web.yml`](../.github/workflows/web.yml) builds `pcverify` from 0g-pc-e2ee at the
commit `PCVERIFY_REF` pins, runs `pcverify cert -all -json` over the evidence archive
(0g-pc-records, branch `evidence`) for each domain in
[`src/lib/domains.json`](src/lib/domains.json), and writes `web/reports/<env>.json`
with `web/reports/build.json` (the evidence commit, the pcverify commit, the run).
A CA's revocation list that cannot be read is tried again. After that, a certificate
the list did not have when an earlier build read it stays verified for six hours from
then, and is incomplete from there on
([`scripts/pcverify-report.sh`](scripts/pcverify-report.sh)).
The site shows these inputs beside every result. It runs on every build and every
hour, so the reports follow the archive; `web/reports/` is never committed.

The same build then checks Certificate Transparency: it builds `pctrust-monitor`
from this repository and runs `ctcheck` for each environment with the evidence
archive, the records repository's `ct/<domain>.json` (main) and `-verified` set to
that environment's pcverify report, writing `web/reports/<env>.ct.json` and the
records commit into `build.json`. A certificate that nothing accounts for, or whose
archived evidence fails, turns the environment's card on `/` red and is listed under
"Needs attention" on `/certificates/`: the site shows the alert. A check that cannot
run (Cert Spotter unreachable, say) fails the build instead, and the last deployment
stays up; the home page says so once its results are more than three hours old. It
is the same check, with the same statuses, that the
records repository's workflow runs every 15 minutes
([monitor README](../monitor/README.md#checking-certificate-transparency)).

For `/check/`, the build also runs `ctcheck -from-history` over the same inputs,
writing `web/reports/<env>.history.json`: every certificate on file for the domain,
from the Certificate Transparency history the records workflow keeps on the
evidence branch and from the archive, expired or not, one per issuance, classified
the same way ([monitor README](../monitor/README.md#listing-what-is-on-file)). A
domain with a history and no such report fails the build. Without one (a local
build, or before the history began) `/check/` falls back to the archived
certificates alone and says so. For a time before the history's first record it
says the list may be incomplete: a certificate that had expired by then is on file
only if the archive holds it.

The lookup itself is `lookup()` in [`src/lib/check.ts`](src/lib/check.ts): the page
renders its answer, and the build publishes the data it runs over at
`/check/data.json` (`checkData()` in [`src/lib/reports.ts`](src/lib/reports.ts)), so
the [`pc-trust-check` skill](../skills/pc-trust-check/) can run the same function
over the same data and give the same answer. The build also publishes the skill's
folder as `/skills/pc-trust-check.zip` ([`src/lib/skillzip.ts`](src/lib/skillzip.ts)),
stored uncompressed with fixed times, so a rebuild gives the same bytes. The skill
carries a transpiled copy of `check.ts` and the modules it imports; after changing
them, run `pnpm skill`
([`scripts/build-skill.mjs`](scripts/build-skill.mjs)). A test fails while the copy
is stale. `format` in the data (`CHECK_DATA_FORMAT`) changes when an older copy
would misread it.

To build with reports locally, run the same command into `web/reports/` (or point
`REPORTS_DIR` elsewhere). Without them every page still builds and says there is no
result yet.

## Not a root of trust

Everything this site shows comes from the chain, the published originals,
self-authenticating evidence and an open-source verifier at a pinned commit.
Anyone can run the same verifier over the same inputs and get the same result.

## Develop

```
cd web
corepack enable
pnpm install
pnpm dev        # http://localhost:3000
pnpm test       # digest and id rules, the ABI, compose parsing, how a report is worded
pnpm build      # out/; PAGES_BASE_PATH=/0g-pc-trust for the Pages path
```

Dependencies resolve only to versions published at least 14 days earlier
(`minimumReleaseAge` in `pnpm-workspace.yaml`).
