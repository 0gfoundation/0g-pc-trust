# Checking the data yourself

`/check/data.json` is built by this repository's CI
([`.github/workflows/web.yml`](../../../.github/workflows/web.yml)) from public
inputs. `data.inputs` in every answer names their commits. Anyone can rebuild it from
the same commits and get the same answer, without trusting the site.

| Input | Where | Commit |
|---|---|---|
| Evidence archive and Certificate Transparency history | [0g-pc-records](https://github.com/0gfoundation/0g-pc-records), branch `evidence` | `inputs.evidence_commit` |
| Certificates listed with a reason (`ct/<domain>.json`) | 0g-pc-records, branch `main` | `inputs.known_commit` |
| The verifier, `pcverify` | [0g-pc-e2ee](https://github.com/0gfoundation/0g-pc-e2ee), `client/cmd/pcverify` | `inputs.pcverify_commit` |
| The classifier, `pctrust-monitor`, and the lookup | [0g-pc-trust](https://github.com/0gfoundation/0g-pc-trust) | the commit the site was built from (the `run_url` run shows it) |

Needs Git, Go, Node.js 22 and pnpm. Steps for mainnet; for staging use
`router-api-staging.0g.ai` and `staging`.

```bash
# 1. The inputs, at the commits the answer names.
git clone --branch evidence https://github.com/0gfoundation/0g-pc-records evidence
git -C evidence checkout <evidence_commit>
git clone https://github.com/0gfoundation/0g-pc-records records
git -C records checkout <known_commit>
git clone https://github.com/0gfoundation/0g-pc-e2ee pc-e2ee
git -C pc-e2ee checkout <pcverify_commit>
git clone https://github.com/0gfoundation/0g-pc-trust trust

# 2. The tools.
(cd pc-e2ee/client/cmd/pcverify && go build -trimpath -o "$PWD/../../../../pcverify" .)
(cd trust/monitor && go build -trimpath -o "$PWD/../../pctrust-monitor" ./cmd/pctrust-monitor)

# 3. Verify every archived certificate, then classify every certificate on file.
#    pcverify reads a release list from GitHub; GITHUB_TOKEN raises its rate limit.
mkdir -p reports
./pcverify cert -domain router-api.0g.ai -archive evidence -all -json > reports/mainnet.json
./pctrust-monitor ctcheck -from-history -domain router-api.0g.ai -archive evidence \
  -known records/ct/router-api.0g.ai.json -verified reports/mainnet.json \
  -json reports/mainnet.history.json

# 4. Build the site over those reports, and run the skill over its data.
(cd trust/web && pnpm install --frozen-lockfile && REPORTS_DIR="$PWD/../../reports" pnpm build)
node trust/skills/pc-trust-check/scripts/check.mjs --data trust/web/out/check/data.json --time <time>
```

`pcverify` exits 1 when a certificate failed or is revoked, and 3 when one is
incomplete. Those are results, not a broken run. It reads the CAs' revocation lists as
they are when it runs, so a certificate revoked since the build shows as revoked. `ctcheck` exits 1 when something is unexplained or
failed, and still writes its report.

Steps 1–3 alone are enough to check one certificate.
`reports/mainnet.json` holds pcverify's verdict on every archived certificate.
`reports/mainnet.history.json` lists every certificate on file, with what accounts
for each.
`ctcheck -from-history` reports a history record as FAIL, and leaves it out, when
its `cert.der` is not the certificate the record is named after, or when its
`meta.json` disagrees with that certificate. See
[the monitor README](../../../monitor/README.md#listing-what-is-on-file).
