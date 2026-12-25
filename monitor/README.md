# monitor

Watches the public endpoint and its certificates, and publishes what it sees.
Open source, so that anyone can run an independent copy.

`pctrust-monitor` (Go, standard library only) does two jobs:

- **`archive`** fetches the evidence bundle of every gateway CVM and stores each
  new one in the records repository, write-once, together with what a later
  verification needs and cannot get once the CVM is gone: its app-compose
  manifest, Intel's DCAP collateral, and a Sigstore timestamp over its quote. It
  also keeps a per-domain `index.json`
  listing every record, for readers that cannot list directories.
- **`ctcheck`** lists every certificate Certificate Transparency knows for the
  gateway domain and checks each one against the archive. With `-history` it also
  files each one, so that the certificates valid at a past moment can still be
  listed once they have expired
  ([Keeping a Certificate Transparency history](#keeping-a-certificate-transparency-history)),
  and with `-from-history` it classifies what is on file instead, expired or not
  ([Listing what is on file](#listing-what-is-on-file)).

> **Quotes are not verified yet.** Both commands check that a bundle is
> internally consistent, not that its quote is a genuine TDX quote with approved
> measurements. A bundle for any certificate can be made by anyone, so a green run
> today means *every certificate is accounted for*, not *every certificate came
> from a CVM*. In particular it does not detect a certificate obtained by whoever
> can also plant a bundle for it: anyone who can write to the archive's branch,
> control the zone the side records are published in, or intercept the
> archiver's connections to the platform (a side presents the domain's
> certificate, so that connection authenticates the domain, not the side). Quote verification (DCAP signature, then
> measurements and compose hash against the registry) comes with `pcverify cert`;
> DCAP alone would not be enough, since anyone can rent a TDX machine.
> `ctcheck -verified` takes pcverify's verdicts and fails on a certificate whose
> bundles do not verify (see [Checking Certificate Transparency](#checking-certificate-transparency));
> the verification website runs it that way, the records workflow does not yet.

Both run every 15 minutes from a workflow in the records repository, which
commits bundles to its `evidence` branch
([`examples/records-archive.yml`](examples/records-archive.yml)). A red run is the
alert.

```sh
go install github.com/0gfoundation/0g-pc-trust/monitor/cmd/pctrust-monitor@<commit>

pctrust-monitor archive -domain router-api.0g.ai -out <records checkout> \
    -dstack-zone integratenetwork.work
pctrust-monitor ctcheck -domain router-api.0g.ai -archive <records checkout> \
    -known <records checkout>/ct/router-api.0g.ai.json \
    [-verified <pcverify cert -all -json output>] \
    [-history <records checkout> [-cosign <cosign binary>]]
pctrust-monitor ctcheck -from-history -domain router-api.0g.ai -archive <evidence checkout> \
    -known <records checkout>/ct/router-api.0g.ai.json [-verified …] [-json …]
```

## Archiving evidence bundles

A certificate check needs the evidence bundle of the CVM that obtained the
certificate, and that bundle exists only while the CVM is running. Archiving is
what makes later checks possible: certificates issued before archiving began can
never be checked.

`archive` fetches only from each blue/green side's platform address,
`https://<app_id>-443s.<cluster>/evidences/`, which the platform routes by app id.
Sides are found through the public DNS records the deploy scripts publish
(`_dstack-app-address.<domain>.<label>.<zone>` and the side's cluster alias);
`-endpoint` adds more platform addresses. A standby side obtained its certificate
when it booted, and that certificate is valid for the domain whether or not
traffic reaches it.

It never fetches from `https://<domain>/evidences/`, and refuses an `-endpoint`
under the domain. The certificate this check hunts is a mis-issued one for the
domain, and whoever holds one can often also steer connections to the domain
(DNS or HTTP-01 hijack). Fetching there would let them serve a bundle of their
own and have the archiver file it as the explanation for their own certificate,
in the same run that checks it. Every CVM that serves the domain is a side, so
nothing is lost. If no side can be reached, the run fails.

Each bundle is checked before it is stored: every file in `sha256sum.txt` is
present and matches, the `report_data` field of the TDX quote is SHA-256 of
`sha256sum.txt` (read from the quote bytes), and the certificate names the
domain. These are consistency checks only: the quote's signature, its
measurements and the certificate chain are not checked, so they reject damaged
or mismatched bundles, not forged ones. A bundle that fails them is not stored
and fails the run.

A certificate is public, so anyone can build a bundle for it. Bundles are
therefore stored per certificate *and* per quote, and nothing already stored is
replaced: a forged bundle written first cannot shut out the genuine one. The run
that stores a second, different bundle for a certificate fails, once, so a human
looks at it. The same CVM regenerating its quote also causes this.

An unreachable endpoint is only a warning: a standby can be down.

### What else a record needs

Verifying a certificate later ([`pcverify cert`, 0g-pc-e2ee
`protocol/GATEWAY-EVIDENCE.md`](https://github.com/0gfoundation/0g-pc-e2ee/blob/main/protocol/GATEWAY-EVIDENCE.md))
needs three things the bundle does not contain, and all are filed next to it:

- **The app-compose manifest** the quote's compose hash names. It is what gets
  compared with a published release. `archive` fetches it from each side
  (`/v1/gateway/app-compose`) and files it once per domain, under
  `app-compose/<sha256>.json`, when some record's quote names that SHA-256, so it
  needs no other authentication. Many records share one manifest (every
  certificate a deployment obtains), and a reader finds it from the compose hash
  alone. A record written in a run that cannot get it fails the run; an older
  record whose CVM is gone just stays without one.
- **Intel's DCAP collateral** (TCB Info, QE Identity, PCK CRL, root CA CRL) for
  the platform that signed the quote. Intel serves only the current version, and
  a TCB recovery after the certificate was issued would otherwise be applied to a
  quote made before it. `archive` captures it the first time it sees a record
  without one, as the HTTP responses keyed by the exact URLs go-tdx-guest
  requests, so a verifier replays them unchanged.
  `-pccs <url>` fetches through a PCCS mirror instead of Intel PCS; responses are
  recorded under the Intel URLs either way, and are signed by Intel either way.
  Because a capture is never replaced, each response is checked before it is
  filed: TCB Info is TDX TCB Info for the quote's FMSPC, QE Identity is the TD
  QE's, both CRLs parse and come from the expected Intel CA, every item is
  current (`nextUpdate` after now, not issued in the future), and the issuer
  chains are present. An error page served with status 200, the wrong item or an
  expired cache is refused and retried on the next run. Intel's signatures are
  left to the verifier.
- **A timestamp over the quote** (`timestamps/<time>.sigstore.json`): a Sigstore
  bundle signing the record's `quote.json`, whose transparency-log entry (and
  timestamp-authority token) show the quote existed by then. Nothing else in a
  record bounds when the quote was made, and without that bound a capture from
  before a TCB recovery would vouch for a quote made after it (GATEWAY-EVIDENCE.md
  §7). `archive -cosign <path>` obtains one for every record that has none by
  running `cosign sign-blob --yes --bundle`, keyless, and only in GitHub Actions:
  the job needs `id-token: write`, and the certificate names the workflow that ran.
  Anywhere else cosign would wait for a browser login, so the monitor refuses
  instead. Timestamps are taken after every record's collateral, each signing is
  bounded by `-cosign-timeout` (one minute), and the first failure stops signing
  for the run, so a signer that hangs cannot cost a record its collateral. They go
  newest first, and each takes a few seconds (Fulcio, Rekor, a timestamp
  authority), so the first run with `-cosign` on an existing archive may run out of
  `-timeout` before every record has one: the rest are only warned about and the
  following runs finish them. A record written in the run itself is the exception,
  since a run that always runs out would otherwise never say so. The
  monitor stays standard-library only; the signing is cosign's. It checks that the
  result is a bundle over that `quote.json` with a log entry and a time (an
  integrated time, or a timestamp-authority token, which is all a Rekor v2 entry
  has) before filing it, since a record keeps the first timestamp filed, and leaves
  verifying it to the verifier. Without `-cosign` no timestamps are taken.

What fails the run depends on whether retrying can help:

| Failure | In the run that writes the record | While the record is under 7 days old | Later |
| --- | --- | --- | --- |
| permanent: the quote cannot be read (PCK chain, compose hash), Intel does not know its platform, no side serves its app-compose | fails | warning | warning |
| may pass on retry: the network, a PCS error, a response refused by the checks, a timestamp that cannot be obtained | fails | fails | warning |

A record is filed after the consistency checks only, so its quote may be one this
code cannot read: a forged bundle, or a quote format newer than this code. A record
is never removed, so if such a failure failed every run, one bad record would keep
the job red for good and hide the alerts it exists for. A collateral capture is
worth most near the certificate's issuance; after a week, what Intel serves is
simply current collateral, still filed when it can be. A timestamp is retried on
every run until one is filed, but obtained late it only holds the record to a later
time, so it fails the run on the same schedule. A `first_seen` in the future counts
as old.

None is trusted for being in the archive. The verifier checks the manifest's
hash against the quote, the collateral's signatures against Intel's root, and the
timestamp against Sigstore's; it takes the time it evaluates the collateral at from
the collateral's signed issue dates and the timestamp.

### Layout in the records repository

```
evidence/<platform>/<domain>/              (on the evidence branch)
    <cert_sha256>/<quote_sha256>/          one record
        bundle/                            every bundle file, byte for byte as served
        collateral/<time>.json             Intel DCAP collateral, captured when first seen
        timestamps/<time>.sigstore.json    Sigstore timestamp over bundle/quote.json
        meta.json                          first seen, source URL, and a summary of the bundle
    app-compose/<compose_hash>.json        manifests, named by their SHA-256
    index.json                             every record, derived (see below)
ct-history/<domain>/                       (on the evidence branch) every certificate CT has shown,
                                           see Keeping a Certificate Transparency history
revocations/<domain>/                      (on the evidence branch) the CRL that shows a certificate revoked,
                                           see Keeping revocations
ct/<domain>.json                           certificates explained by hand (see below), on main
```

`<cert_sha256>` is the SHA-256 of the leaf certificate in DER form, the value
Certificate Transparency tools call the certificate's SHA-256; `<quote_sha256>`
is the SHA-256 of `quote.json` as served. `bundle/` and `meta.json` are written
once and never changed; manifests, collateral captures and timestamps are added
when missing and never replaced. `meta.json` is a convenience; `ctcheck` recomputes everything from
`bundle/` and fails if a stored bundle no longer passes, sits under the wrong
names, or a manifest is not named by its SHA-256.

`index.json` exists for readers that fetch files by path but cannot list
directories, such as a web page reading `raw.githubusercontent.com`. Every other
path follows from content the reader already holds (a certificate gives
`<cert_sha256>`, a quote its compose hash), except two: which quotes a
certificate has, and the names of the collateral captures and timestamps. The
index lists, per record, the certificate and quote digests, the validity dates,
`first_seen`, the compose hash the quote claims, and the collateral and timestamp
file names, plus the manifests on file. `archive` rebuilds it at the end of every run and rewrites it only when
it changes; it never writes one over an archive that fails to load. It is not
evidence: a verifier takes paths from it and checks what it fetches.

## Checking Certificate Transparency

`ctcheck` queries [Cert Spotter](https://sslmate.com/certspotter/api/) for every
unexpired certificate valid for the domain, including wildcard certificates that
cover it, from every publicly trusted CA. It does not filter by issuer: the
certificate worth finding is the one another CA issued. The verification website
runs the same check when it is built (hourly) and shows every certificate with its
status; it does not query Cert Spotter from the browser.

Each certificate gets one status:

| Status | Meaning | Fails the run |
| --- | --- | --- |
| `bundle_unverified` | a bundle for its certificate, or for a certificate with the same public key, is on file; **not** evidence it came from a CVM (see above). Only without `-verified` | no |
| `attested` | as above, and pcverify verified it: its own bundle, or else the best among the bundles of certificates with the same public key, whether or not those have been revoked | no |
| `revoked` | as `attested`, and its CA has revoked it since (by pcverify or by Cert Spotter, whichever knows): ours, and dealt with | no; printed as `WARN:` unless the reason is `cessationOfOperation`, the one `certrevoke` gives |
| `key_compromised` | its CA revoked it with the reason `keyCompromise` (by pcverify or by Cert Spotter): someone else may hold the private key, and most browsers accept the certificate until it expires | **yes**, until it expires |
| `bundle_incomplete` | as above, but pcverify could not finish (or reported nothing for it): a source it could not read, or a bundle made so that it never finishes, which whoever files one can do | **yes**, as `FAIL:`, not `ALERT:`, since an outage does it too |
| `bundle_failed` | as above, and pcverify's verdict is `attestation_failed` or `no_record`, revoked or not | **yes** |
| `known` | listed in `ct/<domain>.json`, with a label shown publicly, revoked by its CA or not | no |
| `wildcard_gap` | a wildcard certificate covering the domain, a documented gap ([trust model](../docs/trust-model.md#known-gaps)), revoked by its CA or not | no |
| `unexplained` | none of the above | **yes** |

`-verified <file>` reads the output of `pcverify cert -all -json` over the same
archive and replaces `bundle_unverified` with one of the five statuses after it. A
certificate that is an archived one's precertificate takes that one's verdict.
It cannot be combined with `-write-baseline`: a baseline lists only `unexplained`
certificates, never one whose evidence fails.

`ct/<domain>.json` explains certificates that are legitimately not from a CVM, for
example a failover target outside a TEE, and the certificates that predate the
archive. Each entry names exactly one `cert_sha256` or `spki_sha256` and a label:

```json
{"certs": [{"cert_sha256": "…", "label": "failover (non-TEE)", "note": "why, and the incident it belongs to"}]}
```

There is no date cut-off. A certificate's `not_before` is chosen by the CA that
issued it, the party this check watches, so excusing certificates by date would
excuse a back-dated one. Instead, when archiving begins, run once with
`-write-baseline <file>`: it writes the known file plus every certificate that is
unexplained at that moment, labelled `issued before archiving began`. Review it
and commit it; from then on older certificates are recognised by hash. Because
every change to `ct/<domain>.json` silences an alert, it changes only through
reviewed pull requests.

For notification independent of this workflow, enable Cert Spotter's own email
monitoring for the domain as well.

### Keeping a Certificate Transparency history

Cert Spotter lists only unexpired certificates, so the check above can say which
certificates are valid *now* but not which were valid at a past moment: once a
certificate expires it drops out of every answer, including the non-TEE ones a
reader of the past most needs to see. crt.sh keeps expired certificates but is too
often unavailable to depend on.

`-history <root>` files every certificate a run lists, under
`<root>/ct-history/<domain>/`, before anything is judged. A certificate is
unexpired for its whole life, so a run every 15 minutes files every certificate
issued after filing began. Certificates that expired before then are not on file.

```
ct-history/<domain>/                       (on the evidence branch)
    <cert_sha256>/                         one certificate or precertificate
        cert.der                           its DER, byte for byte, as Cert Spotter served it (cert_der)
        meta.json                          first seen, source (the Cert Spotter issuance), and what the DER says
        timestamps/<time>.sigstore.json    Sigstore timestamp over cert.der
    index.json                             every record, derived, for readers that cannot list directories
```

What a reader has to take on trust, and what not:

- **A record matches its own bytes.** Its directory is the SHA-256 of `cert.der`,
  and its summary (names, validity, issuer, serial, public key, `tbs_sha256`,
  precertificate or not) is derived from `cert.der` alone, not from what Cert
  Spotter says about it. Every run reloads the history and fails if a record does
  not. Such a record is reported on every run until it is repaired, keeps its last
  listing in `index.json` marked with a `problem`, so the certificate does not drop
  out of the index, and keeps none of the others from being timestamped and
  indexed.
  The summary in `meta.json` was derived by the Go release that filed the record,
  and a later one may read the same bytes differently. So only what a DER fixes
  whoever reads it is checked strictly: `cert_sha256`, `tbs_sha256`, `precert`,
  `spki_sha256`, `serial` and the validity. `issuer` and `dns_names` are
  renderings: a difference there only warns, and `index.json` lists what the
  running build reads. A `cert.der` the running build cannot parse at all (Go
  1.23 began refusing negative serial numbers) is listed as its `meta.json` says,
  with a warning, once its SHA-256, `tbs_sha256` and domain check out. Upgrading
  Go does not fail records already filed; a certificate it cannot parse can still
  not be filed anew.
- **That a record is genuine is not shown here, only checkable.** A DER is filed
  only when its SHA-256 is the one Cert Spotter lists it under, but the monitor
  checks no CA signature and no log inclusion itself, and neither does reloading:
  whoever can write to the evidence branch could add a record no CA issued, and it
  would load. Look the directory name up in Certificate Transparency instead
  (`https://crt.sh/?sha256=<cert_sha256>`, or the logs directly). A record CT does
  not hold would be made up, and stays as visible as a missing one.
- **That none is missing is not shown here either.** It is checked against
  Certificate Transparency the same way, at any time: crt.sh when it answers, or
  the logs directly. A certificate the logs hold and the history lacks is the
  operator's omission, and stays visible for good.
- **A record removed later is detectable.** Each record's `cert.der` is
  timestamped like a bundle's quote, keylessly by the same records workflow, and
  the transparency-log entry outlives the file. An entry's digest is the SHA-256
  of the file it signs, and the workflow signs three kinds of file, each filed under
  its digest: a bundle's `quote.json`, as an archive record's `<quote_sha256>`,
  a `cert.der`, as `ct-history/<domain>/<cert_sha256>` (under any domain: a
  wildcard certificate is filed under each domain it covers), and a `crl.der`, as
  `revocations/<domain>/<cert_sha256>/<crl_sha256>`. An entry of the
  workflow's that names a directory in none of these places is a record removed, with
  two exceptions, both of a run that signed a record but could not push it.
  For a certificate that normally leaves no such entry: Cert Spotter keeps listing the certificate, so the next run files
  the same `cert.der` and signs the same bytes. But if, before that next run,
  Cert Spotter replaced a precertificate with its certificate, or the certificate
  expired, the entry is left without a directory. Looking the digest up in
  Certificate Transparency tells that apart from a removal: the precertificate's
  certificate (same `tbs_sha256`) is on file, or the certificate expired minutes
  after the entry's time.
  For a CRL, the next run may read a newer one and file that instead, and its digest
  cannot be looked up: Certificate Transparency holds no CRLs, and the CA serves only
  its latest. The certificate that signed the entry names the workflow run, and that
  run's log says which record it filed and whether the push failed. GitHub deletes logs
  after at most 90 days; after that such an entry cannot be told from a removal.
  `first_seen` and the source in `meta.json` are not timestamped: they are the
  operator's word, and the entry's own time is the bound that counts.

A certificate and its precertificate are separate records sharing `tbs_sha256`
(the TBSCertificate without the SCT-list and poison extensions, as RFC 6962 and
Cert Spotter define it; a precertificate from a Precertificate Signing
Certificate, which no CA in use issues, would not match). When Cert Spotter first
knows only the precertificate and later the certificate, both are filed.

The history is filed right after Cert Spotter answers, before the known
certificates, the archive or the verdicts are loaded, so a file that does not load
keeps nothing off it. A certificate that cannot be filed (no DER, one that does not
parse, or one whose SHA-256 is not the one Cert Spotter lists) fails the run; one
that does not cover the domain is not filed and only warns. Timestamps
follow the archive's rules: a failure fails the run while the record is less than
seven days old, the first failure stops signing for the run, and a record the
deadline (`-history-timeout`, 3 minutes) kept from being timestamped is taken up by
the next run. When the history is first switched on, every unexpired certificate is
timestamped, a few seconds each, so the first runs use that budget up and the rest
follows over the next runs. The job's own time limit has to stay above the sum of
its steps' bounds (see the example workflow): a job cut off part-way can lose the
commit of what it filed.

### Keeping revocations

A CA drops a certificate from its CRL once the certificate has expired. After that
nothing the CA serves shows that it was ever revoked, and Cert Spotter's answer
(`revoked`, with a time and a reason) carries no signature and ends with the
certificate too. So with `-history <root>` each run also reads the CRL that every
unexpired archived certificate names, and files the first one that lists it:

```
revocations/<domain>/                      (on the evidence branch)
    <cert_sha256>/<crl_sha256>/            one revocation
        cert.der                           the certificate
        chain.pem                          the CA certificates above it, its issuer first, up to a root
        crl.der                            the CRL, byte for byte as the CA served it
        meta.json                          first seen, and the URL the CRL was read from
        timestamps/<time>.sigstore.json    Sigstore timestamp over crl.der
    index.json                             every record, derived, for readers that cannot list directories
```

- **A record needs no trust in whoever filed it.** The CA's signatures on `cert.der`
  and `crl.der`, and the certificate's serial number in the CRL, are the revocation;
  every run checks them again and fails if one no longer holds. The reader decides
  whether the root `chain.pem` ends in is one to trust.
  [0g-pc-records' README](https://github.com/0gfoundation/0g-pc-records#revocations) has
  the OpenSSL commands. The certificate and the CRL have to be checked with the same one
  CA certificate, the first in `chain.pem`: checked against the whole file, a CRL made
  with another key under the CA's name can pass. A record that no longer holds keeps its last listing in
  `index.json`, marked with a `problem`, so damage does not hide a revocation.
- **One record per reason.** The CA may change the reason to `keyCompromise` later, so
  a revoked certificate's CRL is read until that is on file or the certificate expires.
- **Filed whatever else fails.** The CRLs are read without Cert Spotter's answer and with
  bundles that no longer check, which fail the run on their own. A certificate whose
  archived file is damaged is taken from the history instead.
- **Only certificates with a bundle on file.** The known and wildcard certificates were
  never vouched for here, revoked or not.
- **What fails the run.** A CRL that cannot be read, is out of date or is not the one
  the certificate names only warns, since the next run reads it again. Once Cert Spotter
  says the certificate is revoked, a revocation not on file fails the run, and so does a
  `keyCompromise` on file only with an earlier reason: there is only until the
  certificate expires to file it. Timestamps
  follow the history's rules and share its `-history-timeout`.

A CRL is read only for a certificate that chains to a root the system trusts, and a
redirect is not followed: anyone can file a bundle, and a certificate names whatever
address its signer chose.

### Listing what is on file

`ctcheck -from-history` answers the question the history is kept for: which
certificates could have served the domain at a past moment. It asks Cert Spotter
nothing and files nothing. Its list is every record of the history under
`-archive`'s `ct-history/<domain>/` that loads, plus every leaf archived with a
bundle that the history does not hold (archived before the history began and
expired since, or whose record does not load), expired or not. Each is classified
exactly as the live check classifies Cert Spotter's answer, `-known` and
`-verified` included.

A certificate and its precertificate are one issuance, and the list has one entry
for it, as Cert Spotter's has: the member something explains rather than one
nothing does, then the certificate rather than its precertificate (only the
certificate can be archived and matched by its own SHA-256), then the lower
SHA-256. A failing certificate is never replaced by its precertificate's reason.
The JSON report adds, per entry:

| field | |
|---|---|
| `id` | `ct-history` (from a record) or `archive` (a leaf only the archive holds), in place of a Cert Spotter issuance id |
| `precert` | what speaks for the issuance is its precertificate, whose SHA-256 is not the fingerprint a browser shows |
| `also` | the other certificates on file for the issuance |
| `first_seen` | the earliest `first_seen` of its records; absent for a leaf only the archive holds |

This list does not read the revocations on file, so `revoked` is `true` there only for an
issuance a report given with `-listed` (repeatable) lists as revoked, with when and why
(`revocation`): the live check's, and an earlier one of this list for a certificate that
has expired since. Without it a certificate whose revocation only Cert Spotter reports is
`revoked` in the live check and `attested` here.

A history record that does not load fails the run, and the report lists the rest;
an alert or an incomplete bundle fails it as in the live check, so the exit status alone does not say
whether the report was written. Neither `-history` nor `-write-baseline` goes with
it: the history is filed from Cert Spotter's answer, and a baseline excuses what
is unexplained now, not what once was.

Certificates that had expired before the history began are on file only if the
archive holds them, so for a moment before the first record a list from here can
be incomplete. The verification website says so for such a moment.

### Limits

- **Replicas.** A side with several replicas answers from whichever wins the
  connection, so a run sees one replica's bundle per endpoint. Every replica's
  certificate is in Certificate Transparency, so one missed by archiving shows up
  as `unexplained` rather than passing silently.
- **Short-lived CVMs.** A CVM that obtains a certificate and is gone before the
  next run is never archived and shows up the same way. Triggering the workflow
  after each deploy narrows the window.
- **One key, one certificate.** A revocation counts for the certificate it is of, not
  for others with the same public key, even when the key was compromised. The gateway
  generates a new key for every certificate (dstack-ingress's certbot neither reuses one
  on renewal nor, without `DETERMINISTIC_TLS_KEY`, derives it), so no two share one. A
  deployment whose certificates keep one key, as a KMS-derived one does, needs a rule for
  this first.
- **Wildcard certificates** are reported but do not fail the run, because they are
  a known gap until the gateway's name is no longer covered by them.
- **Unauthenticated Cert Spotter use is rate limited.** One query every 15 minutes
  is well within it; set `CERTSPOTTER_API_TOKEN` to lift it.

## Endpoint prober (optional, not implemented)

Periodically resolves the domain and performs a TLS handshake from several regions
and networks, recording the resolved address and the certificate actually served.
A certificate that is not from an evidence bundle, or a resolution away from the
expected gateway, raises an alert. Third-party measurement networks (for example
Globalping or RIPE Atlas) can supplement our own probes.

Probes only show what a probe saw at that moment; they complement Certificate
Transparency, they do not replace it. If probing is run, its raw results stay out
of git and only daily summaries, with their hashes anchored on chain, go into the
records repository.
