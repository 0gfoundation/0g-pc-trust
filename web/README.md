# web

The public verification website.

Not implemented yet.

## Pages

- **Registry**: every record, filterable by kind and status, with its original,
  the browser-side recomputation of its hash, its review report and the diff
  against the previous version.
- **Recent activity**: publications, retirements, revocations and compromise
  marks by block, newest first, with
  subscriptions for notifications.
- **Certificate check**: for a time range, every certificate valid for the domain
  in Certificate Transparency, each traced through its evidence bundle and quote
  to a trusted `OS_IMAGE` and `GATEWAY` entry at every reference block it was in
  service, or flagged when it is not. Approved, retired, revoked and compromised
  status are shown separately, so routine upgrades (retired) do not look like
  incidents (revoked or compromised).
- **Certificate transparency view**: the domain's certificates over time and their
  evidence bundles, with known gaps marked.

## Not a root of trust

Everything this site shows comes from the chain, the published originals and
self-authenticating evidence. Each check runs in the visitor's browser and can be
repeated offline with the SDKs or `pcverify`.
