# web

The public verification website: <https://0gfoundation.github.io/0g-pc-trust/>.

A static Next.js export (`output: 'export'`), published to GitHub Pages by
[`.github/workflows/web.yml`](../.github/workflows/web.yml) on every push to `main`
that touches `web/`, `registry/`, `contracts/deployments.json` or the ABI.

## What it shows

The site is in Chinese. Its pages:

| Path | What it is |
| --- | --- |
| `/` | What the site is for, the state of each environment (from the certificate reports), how a certificate is judged, what is published. |
| `/check/` | **Check a connection**: a time, and optionally a certificate's SHA-256 fingerprint, give the certificate(s) valid then, the CVM that held each (app and instance id), the version it ran and whether that was approved. It runs over the reports built into the page; nothing typed leaves the browser. |
| `/<env>/` | Every archived certificate of the environment's domain and its result. |
| `/<env>/cert/<sha256>/` | One certificate: the result in a sentence, the CVM, the code version and OS image with what approved them, the seven steps (GATEWAY-EVIDENCE.md §6) with pcverify's own detail, and the commands that reproduce it. The approvals are also read again from the chain in the browser, so a revocation since the report shows at once. |
| `/<env>/versions/` | The registry, read in the browser: every record on chain with its state, its original fetched and hashed here, compared with `records.json`; every event of the contract. `?rpc=<url>` reads through another endpoint. |
| `/verify/` | Every input and how to reproduce the results with `pcverify`, what each step checks, what this proves and does not, FAQ. |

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
