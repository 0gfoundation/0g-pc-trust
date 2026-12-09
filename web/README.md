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
| `/check/` | **Check a connection**: a time, and optionally a certificate's SHA-256 fingerprint, give the certificate(s) valid then on the timeline, the CVM that held each (app and instance id), the version it ran and whether that was approved. It runs over the reports built into the page; nothing typed leaves the browser. |
| `/<env>/` | Every archived certificate of the environment's domain: counts, the timeline, and each certificate with its five links. |
| `/<env>/cert/<sha256>/` | One certificate: the verdict in a sentence, the trust chain with the link that failed and why, fact tiles (issued, expires, machine, code version, OS image and what approved them), the seven steps (GATEWAY-EVIDENCE.md §6) with pcverify's own detail, and the commands that reproduce it. The approvals are also read again from the chain in the browser, so a revocation since the report shows at once. |
| `/<env>/versions/` | The registry, read in the browser: every record on chain with its state, its original fetched and hashed here, compared with `records.json`; every event of the contract. `?rpc=<url>` reads through another endpoint. |
| `/verify/` | The four inputs, how to rerun `pcverify`, the seven steps grouped into the five links, what this proves and does not, FAQ. |

### Staging is built but not linked

The public pages lead only to mainnet. `/staging/` and everything under it is still
built and reachable by its URL, with an "internal" banner and a `noindex` robots tag,
but the home page, the menu, `/check/` and `/verify/` do not offer it. Which
environments count as internal is `INTERNAL_ENVS` in `src/lib/visibility.ts`.

Opening any page with `?internal` (or `?internal=1`) makes that browser show staging
in the menu and among `/check/`'s services; `?internal=0`, or the button on the banner,
undoes it. It is a localStorage preference, not access control: the site is static and
staging's evidence and registry are public anyway.

Why the gateway is private at all is explained on 0G Private Computer's own
[Trusted Privacy](https://pc.0g.ai/trusted-privacy) page; this site links there
rather than repeating it, and shows the evidence.

### Look

The site follows 0G Private Computer's look: its dark palette, sand accent, mono
numerals and dotted surfaces, from PC's design tokens. PC's licensed sans is not
used here; Geist (SIL Open Font License, the `geist` package) stands in, with Geist
Mono for numbers and hashes. Icons are `lucide-react`.

The trust chain groups the seven steps into five links (`CHAIN` in
[`src/lib/verdict.ts`](src/lib/verdict.ts)): certificate (V1, V2), signed by Intel
(V3, V4), boot log (V5), code version (V6), OS image (V7). A link shows the worst
outcome of its steps. Each link carries a one-line `plain` description; the step
ids (V1–V7) are shown only where steps are listed one by one (the certificate page
and `/verify`), because they match pcverify's output and the specification. A
certificate whose check could not run to the end is labelled **Incomplete**: nothing
contradicts it, but something the check needs is missing.

### The certificate reports

[`web.yml`](../.github/workflows/web.yml) builds `pcverify` from 0g-pc-e2ee at the
commit `PCVERIFY_REF` pins, runs `pcverify cert -all -json` over the evidence archive
(0g-pc-records, branch `evidence`) for each domain in
[`src/lib/domains.json`](src/lib/domains.json), and writes `web/reports/<env>.json`
with `web/reports/build.json` (the evidence commit, the pcverify commit, the run).
The site shows these inputs beside every result. It runs on every build and every
hour, so the reports follow the archive; `web/reports/` is never committed.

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
