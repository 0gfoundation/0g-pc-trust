# monitor

Watches the public endpoint and its certificates, and publishes what it sees.
Open source, so that anyone can run an independent copy.

`pctrust-monitor` (Go, standard library only) does two jobs:

- **`archive`** fetches the evidence bundle of every gateway CVM and stores each
  new one in the records repository, write-once.
- **`ctcheck`** lists every certificate Certificate Transparency knows for the
  gateway domain and checks each one against the archive.

Both run every 15 minutes from a workflow in the records repository, which
commits bundles to its `evidence` branch
([`examples/records-archive.yml`](examples/records-archive.yml)). A red run is the
alert.

```sh
go install github.com/0gfoundation/0g-pc-trust/monitor/cmd/pctrust-monitor@<commit>

pctrust-monitor archive -domain router-api.0g.ai -out <records checkout> \
    -dstack-zone integratenetwork.work
pctrust-monitor ctcheck -domain router-api.0g.ai -archive <records checkout> \
    -known <records checkout>/ct/known.json -since <first archive date>
```

## Archiving evidence bundles

A certificate check needs the evidence bundle of the CVM that obtained the
certificate, and that bundle exists only while the CVM is running. Archiving is
what makes later checks possible: certificates issued before archiving began can
never be checked.

`archive` fetches from:

- `https://<domain>/evidences/`, whichever side is serving;
- each blue/green side directly, at `https://<app_id>-443s.<cluster>/evidences/`,
  found through the public DNS records the deploy scripts publish
  (`_dstack-app-address.<domain>.<label>.<zone>` and the side's cluster alias).
  A standby side obtained its certificate when it booted, and that certificate is
  valid for the domain whether or not traffic reaches it;
- any extra `-endpoint` URL.

Each bundle is checked before it is stored: every file in `sha256sum.txt` is
present and matches, the TDX quote's `report_data` is SHA-256 of `sha256sum.txt`
(read from the quote bytes), and the certificate is valid for the domain. This is
integrity and binding only. The quote's signature, its measurements and the
registry are checked later, by `pcverify cert` and the SDKs. A bundle that fails
these checks is not stored and fails the run.

An unreachable endpoint is only a warning: a standby can be down.

### Layout in the records repository

```
evidence/<platform>/<domain>/<cert_sha256>/     (on the evidence branch)
    bundle/            every bundle file, byte for byte as served
    meta.json          first seen, source URL, and a summary of the bundle
ct/known.json          certificates explained by hand (see below), on main
```

`<cert_sha256>` is the SHA-256 of the leaf certificate in DER form, the value
Certificate Transparency tools call the certificate's SHA-256. Directories are
written once and never changed. `meta.json` is a convenience; `ctcheck` and other
verifiers recompute everything from `bundle/` and fail if a stored bundle no
longer verifies.

## Checking Certificate Transparency

`ctcheck` queries [Cert Spotter](https://sslmate.com/certspotter/api/) for every
unexpired certificate valid for the domain, including wildcard certificates that
cover it, from every publicly trusted CA. It does not filter by issuer: the
certificate worth finding is the one another CA issued. Cert Spotter allows
cross-origin requests, so the verification website runs the same query in the
browser.

Each certificate gets one status:

| Status | Meaning | Fails the run |
| --- | --- | --- |
| `archived` | its certificate, or its public key, is in a verified bundle | no |
| `known` | listed in `ct/known.json`, with a label shown publicly | no |
| `wildcard_gap` | a wildcard certificate covering the domain, a documented gap ([trust model](../docs/trust-model.md#known-gaps)) | no |
| `pre_archive` | issued before `-since`, so no bundle can exist | no |
| `unexplained` | none of the above | **yes** |

`ct/known.json` explains certificates that are legitimately not from a CVM, for
example a failover target outside a TEE. Each entry names exactly one
`cert_sha256` or `spki_sha256` and a label:

```json
{"certs": [{"cert_sha256": "…", "label": "failover (non-TEE)", "note": "why, and the incident it belongs to"}]}
```

For notification independent of this workflow, enable Cert Spotter's own email
monitoring for the domain as well.

### Limits

- **Replicas.** A side with several replicas answers from whichever wins the
  connection, so a run sees one replica's bundle per endpoint. Every replica's
  certificate is in Certificate Transparency, so one missed by archiving shows up
  as `unexplained` rather than passing silently.
- **Short-lived CVMs.** A CVM that obtains a certificate and is gone before the
  next run is never archived and shows up the same way. Triggering the workflow
  after each deploy narrows the window.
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
