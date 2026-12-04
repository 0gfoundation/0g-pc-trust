# web

The public verification website.

Not implemented yet.

## Pages

- **Registry**: every record, filterable by kind and status, with its original,
  the browser-side recomputation of its hash, its review report and the diff
  against the previous version.
- **Recent activity**: publications and revocations by block, newest first, with
  subscriptions for notifications.
- **Certificate check**: for a time range, every certificate valid for the domain
  in Certificate Transparency, each traced through its evidence bundle and quote
  to a registry entry, or flagged when it has none.
- **Certificate transparency view**: the domain's certificates over time and their
  evidence bundles, with known gaps marked.

## Not a root of trust

Everything this site shows comes from the chain, the published originals and
self-authenticating evidence. Each check runs in the visitor's browser and can be
repeated offline with the SDKs or `pcverify`.
