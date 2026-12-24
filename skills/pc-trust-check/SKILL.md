---
name: pc-trust-check
description: Checks a request to the 0G Private Computer router (router-api.0g.ai) against the PC Trust records. From the time of the request, it lists which gateway machines (TEE/CVM) could have served it and the gateway versions possible then. From the TLS certificate fingerprint, it tells whether that connection was served by an attested gateway machine. Use when someone asks whether a request to the 0G router reached the TEE gateway, which version served it at a given time, or whether a certificate for router-api.0g.ai is legitimate.
---

# PC Trust: check a request

This skill gives the same answer as https://0gfoundation.github.io/0g-pc-trust/check/
from the same data. `scripts/check.mjs` runs the page's own lookup code over the data
the page is built from (`/check/data.json`).

It works from **TLS certificates**, not from the request itself. Every gateway
machine obtains its certificate inside the TEE, and an archive keeps the evidence of
that. Every certificate ever issued for the domain is logged publicly in Certificate
Transparency. So the time of a request tells which certificates could have served
it, and the fingerprint of the connection tells which one did.

## 1. Get the inputs

- **When** the request was sent, as a date, a time and a **time zone**. A time
  without a zone is a different instant in every zone. If the user gives none, ask,
  or convert from what they said ("an hour ago" → now minus an hour, in UTC). Never
  guess the zone.
- **The certificate fingerprint**, if the user has it. This is the SHA-256 of the
  certificate their connection used. It is optional, but it is the only thing that
  pins down the machine. A fingerprint taken now applies only to a connection made
  now:

  ```bash
  openssl s_client -connect router-api.0g.ai:443 -servername router-api.0g.ai </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256
  ```

  In a browser: padlock → certificate → SHA-256 fingerprint. For a past request,
  only a client that recorded the certificate has it.

## 2. Run the check

Needs Node.js 18 or later. Paths are relative to this skill's folder.

```bash
node scripts/check.mjs --time 2026-12-12T08:30:00+08:00
node scripts/check.mjs --time 2026-12-12T00:30:00Z
node scripts/check.mjs --time now --fp 05:BD:9F:45:...
```

It prints one JSON document:

- `query`: what was looked up, with the time in UTC.
- `data`: when the results were built (`generated_at`), and the commits they were
  computed from (`inputs`).
- `page`: the same lookup on the website. Give it to the user.
- `notes`: the notices the page shows above the answer, such as a certificate of the
  other service or a time outside its validity, and caveats about this query, such
  as a time later than the results. Report every one.
- `answer`: what the page shows.

Exit 1 means the data could not be read. Without network access, get
`https://0gfoundation.github.io/0g-pc-trust/check/data.json` some other way (if you
cannot, ask the user to download it and attach it) and pass `--data <file>`. Exit 2
means a bad argument; the message says which.

## 3. Read the answer

`answer.kind` says which answer it is.

| kind | What it means |
|---|---|
| `at_time` | A lookup by time, with no fingerprint. `gateway` lists the certificates obtained inside gateway machines that were valid then, each with the version it ran (`code`), its verdict (`label`, `status`) and the CVM (`appId`, `instanceId`). `versions` lists the versions the gateway could have run then; `""` means a version that is not known. `revoked` lists gateway certificates the CA had revoked by then. `others` lists every other certificate valid then, not obtained inside a gateway machine, each with a `status` and a `reason`. |
| `archived` | The fingerprint is of a certificate obtained inside a gateway machine. `cert` is that machine: the service it served (`domain`, `env`), the version it ran (`code`), whether that was approved (`label`, `headline`, `status`), and the CVM. `cert.domain` may not be the service asked about; `notes` then says so. If `outside` is set, the time is `before` or `after` the certificate's validity, so the time or the fingerprint is wrong. If `cert.revokedAt` is set, its CA revoked it then, for `cert.revocationReason`; `notes` says what that means for the time asked about. If `cert.leakedWith` is set, another certificate with the same key was revoked because the key was compromised, so treat this one as compromised too, whatever its `status`. |
| `on_file` | The fingerprint is of a certificate that was **not** obtained inside a gateway machine. `headline` and `text` say what accounts for it. `foundIn` is the environment it is on file for. |
| `not_found` | No certificate on file has that fingerprint. If a time was given, `atTime` is the `at_time` answer for it. |
| `archived_at_time` | The rare fallback when the build has no Certificate Transparency history: the archived certificates valid at the time, and nothing else. |

For `at_time`, `on_file` and `archived_at_time`, `tone` (`ok`, `warn`, `bad`),
`headline` and `text` are the page's own words. Report from them; do not invent a
stronger claim.

**What a time alone can and cannot say.** It gives the versions the gateway could
have run then, and whether every gateway certificate valid then verified. It
**cannot** say that a request reached the gateway. Certificates not obtained inside a
gateway machine were also valid then, above all wildcard certificates for `*.0g.ai`.
A server holding one of them could have answered for the domain. Say so whenever
`others` is not empty, and say that the connection's fingerprint settles it.

**Statuses.** A gateway certificate has one of these:

- `attested`: verified, and the version it ran was approved.
- `revoked`: verified, and its CA revoked it at `revokedAt`, usually because the
  version it ran was retired. A connection made before that was good. One made after
  should not have been trusted, though most browsers do not check. The exception is
  `revocationReason` `keyCompromise`: when the key got out is not known, so whether a
  connection could be trusted cannot be determined for any time before the revocation
  either. Never call one of those good. The same goes for a certificate of any status
  with `leakedWith` set.
- `attestation_failed`: the check failed. Report it plainly as a failure, whether or
  not the certificate has been revoked since.
- `attestation_incomplete`: something the check needs is missing. This is not a
  failure, and not a pass either.
- `no_record`: there is no evidence for the certificate in the archive.

Among `others`, the statuses fall in the groups the page shows, in this order:

- **Needs attention** (`unexplained`, `key_compromised`, `bundle_failed`, `bundle_incomplete`):
  nothing accounts for the certificate, its private key was reported compromised, or it
  is archived with evidence that fails or a check that could not be finished. This is
  the alert the site exists to raise. Tell the user to report an unexplained one at https://github.com/0gfoundation/0g-pc-trust/issues.
- **Verified in a gateway machine** (`attested`, `bundle_unverified`): the key of a
  certificate obtained inside a gateway machine, on a certificate not archived
  itself.
- **Revoked** (`revoked`): obtained inside a gateway machine, and revoked at the CA
  since. Not to be trusted from then on, though most browsers still accept it.
- **Listed with a reason** (`known`): listed in 0g-pc-records with a public
  reason (`reason`), mostly certificates issued before archiving began.
- **Wildcard certificates** (`wildcard_gap`): a wildcard for the parent domain. This
  is a known gap, reported but not closable.

## 4. Answer the user

In the user's language:

1. Lead with the conclusion: `headline`, or for `archived`, `cert.label` and
   `cert.headline`.
2. Give the gateway versions possible at the time, and for a fingerprint the machine
   and version.
3. Give the caveats that apply: what else could have served the domain (by time
   alone), and the limits below where they touch this query.
4. Give the `page` link, and say what the results were built from: `generated_at`
   and `inputs.evidence_commit`.

## Limits

- **Results are as of `data.generated_at`.** They are rebuilt every hour. Evidence
  is archived every 15 minutes. A certificate issued after the build is not in them;
  `notes` says when the request time is after the build.
- **Before the history began** (`answer.beforeHistory`): Certificate Transparency
  services list only certificates that have not expired. A certificate that had
  expired before the history began is on file only if the gateway archive holds
  it. Other certificates valid then may be missing. All of them are on
  https://crt.sh/?q=router-api.0g.ai.
- **Wildcards** for the parent domain can serve this domain at any time. They are
  reported, not prevented.
- **Trust.** This repository's CI builds the data from public inputs. To check it
  without trusting the site, see [references/verify-yourself.md](references/verify-yourself.md).

## Internal environments

The team also runs a staging service, router-api-staging.0g.ai. The website does not
link it, and this skill does not offer it either: do not ask users which service they
mean, and do not suggest checking staging. Check it only when someone names it or its
domain, with `--env staging`. Its answers read the same way.

This is about what you offer, not what you report. A note in `notes` that names
staging, such as one saying the fingerprint is of a staging certificate, is still
reported like every other note: it changes what the answer means.
