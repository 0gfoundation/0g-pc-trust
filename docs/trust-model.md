# Trust model

This document states what the 0G Private Computer's public verification proves,
what it does not, and what you still have to trust. It is the public counterpart
of the internal design; where the two disagree, this document is the commitment.

> **Status:** this describes the target design, and parts of it are in service.
> In service: the evidence archive, quote verification (`pcverify`, run hourly by
> the verification website over the archive), the Certificate Transparency check,
> and the registry contract on staging. Not yet: a registry on mainnet (until then
> mainnet's certificates are judged by a stand-in rule: the compose must be a
> published release of `0g-pc-e2ee`, the OS image on `pcverify`'s list), the local
> verification SDKs, and reading the chain through several nodes. Each guarantee
> applies from the date its component ships; in
> particular, certificate checks cover only certificates issued after evidence
> archiving begins.

## What is published

The registry contract (see [`contracts/`](../contracts/)) holds one entry per
approved deployment:

| Kind | Identified by |
| --- | --- |
| Gateway | the gateway CVM's compose hash: SHA-256 of its `app-compose.json` |
| Guest OS image | the dstack OS measurement (MRTD and RTMR1–2) of the gateway's CVMs |
| Provider deployment | the provider CVM's compose hash, defined the same way |
| Provider OS image | the same OS measurement, of the provider CVMs: a list of its own |
| TeeTLS line | the compose hash of a forwarder 0G runs, defined the same way: a list of its own, because the model behind it does not run in a TEE (see [what you still trust](#what-you-still-trust)). No gateway in service reads this list yet |
| Tool machine | the compose hash of a machine that runs tools (web search), defined the same way: a list of its own, because it runs no model and sends a redacted query to an outside search service (see [what you still trust](#what-you-still-trust)). It approves the code, not who runs the machine. No gateway reads this list yet |

Each entry links to its original (the app-compose or measurement file) and its
review report. Entries are append-only. The blocks that mark an entry's lifecycle
(published, retired, revoked) are those of the transactions that performed them,
written by the contract; nobody can set or back-date them, including the
publisher. The only retroactive statement is marking an entry compromised from a
past block, which is a separate, one-time, public record (see
[approved and trusted](#approved-and-trusted)).

## What the chain of evidence proves

For a period of time and the domain `router-api.0g.ai`:

1. every certificate valid for the domain during the period, as logged in
   Certificate Transparency, has an evidence bundle, except the wildcard
   certificates listed under [known gaps](#known-gaps); each bundle's TDX quote
   shows the certificate was obtained inside a CVM;
2. that CVM booted a registry-approved OS image (MRTD, RTMR1–2) and a deployment
   whose compose hash is a registry-approved `GATEWAY` entry, both trusted for
   that certificate at every reference block in which it was in service (see
   [reference time](#reference-time)). The compose hash is recovered from the
   quote's `mr_config_id`: directly for the V1 layout, and for dstack 0.6's V3
   layout by replaying the RTMR3 event log and rebuilding the launch document.
   The OS check is what makes this meaningful: `mr_config_id` only reflects the
   compose that actually booted if the guest OS enforces that binding;
3. that deployment's gateway forwards requests only to providers whose OS image
   and compose hash are trusted registry entries, and refuses to serve encrypted
   requests when its view of the registry is stale.

Point 3 is a property of the published gateway code, not something proven per
request, and it relies on the gateway's own view of the chain (see
[what you still trust](#what-you-still-trust)).

## Reference time

Registry state changes over time, so every check is made at a reference block.

- **Time to block.** A wall-clock time `t` maps to the latest finalized block whose
  timestamp is at or before `t`.
- **Certificate checks over a period.** A certificate is in service from the later
  of its `notBefore` and the start of the period, to the earlier of its `notAfter`
  and the end of the period. The OS image and compose entries its quote names must
  be trusted for it at every block in that interval. Sub-intervals where they are
  not are reported with the reason, and fail.
- **Connection-time checks by an SDK.** The reference block is the latest
  finalized block in the SDK's view of the chain, and the SDK refuses to connect
  if that view is too old. The SDK also reads the certificate authority's revocation
  list, and refuses a certificate that is on it or whose list it cannot read. Someone
  who controls the client's network can serve it an older list until that expires (about
  9 days for Let's Encrypt), and so delay a revocation for that client.

This imposes an order on operations:

- **Publish first, then deploy.** The OS image and gateway entries must be
  effective (including any timelock) before the CVM boots, because the CVM
  obtains its certificate at boot. A certificate issued before its entries were
  effective fails.
- **Upgrade by retiring, not revoking.** Publish the new version, deploy it, then
  retire the old one. A retired entry stays trusted for certificates issued before
  it was retired, until they expire, so a routine upgrade does not make the old
  certificates' remaining validity (up to about 90 days) look like an incident.
- **Revoke for security.** A revoked entry stops being trusted at the revoking
  block, for every certificate. Revocation should be accompanied by shutting down
  the CVMs that run it.

## Approved and trusted

At block `B` an entry has separate properties, which verifiers report separately:

- **approved**: it was effective at `B` and not yet retired or revoked;
- **retired** or **revoked**: and from which block;
- **compromised**: `markCompromised` recorded a `compromisedFrom` and
  `B >= compromisedFrom`.

An entry is **trusted for a certificate** at `B` when the certificate was issued
while the entry was approved, `B` is before any revocation, and `B` is before any
`compromisedFrom`. Verifiers decide on trusted.

`markCompromised` can be recorded once per entry, at any time, including long
after the entry was retired or revoked, with `eff <= compromisedFrom <= end of
trust` (the revocation block, or the current block if there is none; a retired
entry is still trusted for older certificates, so this can lie after retirement).
It also revokes the entry if it is not revoked yet. Blocks from `compromisedFrom`
on fail, shown as "approved at the time, later found compromised from block X".
The approval history itself is never rewritten.

## Two kinds of clients

| | Direct connection | Local verification SDK |
| --- | --- | --- |
| Examples | browsers, the stock OpenAI SDK, `curl` | the SDKs in [`sdk/`](../sdk/) |
| When an impersonating endpoint is noticed | after the fact: a new certificate for the domain appears in Certificate Transparency without an evidence bundle | at connection time: the endpoint's TLS key is not attested, so no request is sent |
| Affected by the [known gaps](#known-gaps) | yes | no |

Browsers cannot expose the server certificate to page code, and the stock OpenAI
SDKs do not check it against anything but the public CA system. Neither can be
given connection-time guarantees without running verification code.

## What you still trust

- **The TEE hardware and its attestation** (Intel TDX, and NVIDIA confidential
  computing where providers use it).
- **The publisher's approvals.** 0G's publisher decides which deployments enter
  the registry. The publisher is one address: a multisig or a single key, and
  which one is public on chain. A single key is one secret away from approving
  anything; a multisig needs several. Every approval is public, permanent and
  linked to its original and review report, so a bad approval can be found and
  attributed, but it is not prevented.
- **For a model served over TeeTLS: 0G and the vendor.** Such a model runs at an outside
  vendor, reached through a forwarder 0G runs in a TEE. The vendor reads the request and
  writes the answer, in plaintext, on machines nothing attests. Which vendors may be
  used is 0G's choice, public in a contract the forwarder reads (through RPC nodes it
  trusts, as the gateway does its own). The registry entry covers only the forwarder's code.
- **For web search on a tool machine: the redaction, and Exa.** No tool machine is in
  service yet, and nothing here describes a search made any other way. The machine that
  runs the tool opens the request and redacts the query inside a TEE, then sends the
  redacted query to Exa, an outside search service, on machines nothing attests. Exa
  receives that query, not the conversation. But the query is written from the
  conversation, and redaction does not remove everything sensitive, so Exa may still read
  some of it. Exa also chooses the results, which the model reads. The registry entry
  covers only the machine's code, not who runs it; no gateway reads these entries yet.
- **The verification code you run**: `pcverify` is open source and is built from
  source at a pinned commit (the website names the commit behind every result);
  it has no signed releases yet. The Node SDK is a prototype, also built from
  source, and Python's is not started.
- **The chain views, on both sides.** Everything that reads the registry does so
  through JSON-RPC, and a node can return a fresh-looking but false state; a
  staleness check does not catch that.
  - *Your side*: the SDKs and the website. Trusting one node means trusting its
    answer. Today the website and `pcverify` each read through one node, the
    chain's public endpoint by default; you can point them at your own node
    (`?rpc=` on the website, `-rpc-url` for `pcverify`). Cross-checking several
    independent nodes is planned, not implemented.
  - *The gateway's side*: the gateway reads the registry from inside its TEE to
    decide which providers to use (point 3 above). Its host or its RPC nodes could
    feed it a forged state that admits an unapproved provider. The first
    mitigation is cross-checking several independent nodes operated by different
    parties; the target is a light client inside the TEE that verifies finalized
    headers and state proofs.
- **The guardian and the publisher, for revocation.** Either can revoke an
  entry, which can make the service unavailable. Either can also mark an entry
  compromised from a past block, which retroactively turns that period of history
  untrusted. Neither can approve anything through these actions, and every one of
  them is public and permanent.
- **0G's control of DNS and certificate issuance policy (CAA).** With it, 0G can
  obtain a new certificate for the domain. Any such certificate appears in
  Certificate Transparency without an evidence bundle that passes the checks
  above, since no approved deployment obtained it, so it is detected after the
  fact rather than prevented. Filing a bundle for it is not enough: its quote
  would have to verify and name approved measurements.

## Known gaps

- **Wildcard certificates.** Valid `*.0g.ai` certificates exist that were not
  obtained inside a CVM. Their holders could terminate TLS for `router-api.0g.ai`
  without a new certificate appearing in Certificate Transparency. Direct
  connections are exposed to this; the local verification SDK is not. We plan to
  close it, either by serving the gateway under a name no wildcard covers or by
  retiring the wildcards.
- **Failover.** If the TEE deployment is unavailable, traffic may be failed over
  to infrastructure outside a TEE; this has not happened so far. The failover
  target holds no certificate prepared in advance: it obtains one when traffic
  moves to it, so a failover appears in Certificate Transparency as a certificate
  without an evidence bundle, which the verification website shows under "Needs
  attention". (A Google-managed certificate obtained on GCP before the migration
  to CVMs is listed on the website's Certificates page until it expires on
  2026-12-21.) During a failover nothing is end-to-end encrypted: a request that
  requires encryption (`X-0G-Encrypted-Transit: required`, or an account or key
  rule) is refused rather than served in the clear, and every response states
  `X-0G-Encrypted-Transit-Status`. That refusal is the router's, outside a TEE,
  and comes after the request has reached the failover target, so it does not
  keep that request confidential; only a client that verifies the endpoint
  before sending (the local verification SDK) does. Wildcard certificates (above)
  are a separate gap.
- **Unlogged mis-issuance.** A compromised certificate authority could issue a
  certificate without logging it. Browsers reject such certificates; most
  programmatic HTTP clients do not. The local verification SDK rejects them.
- **Intercepted client environments.** If a client trusts a locally installed
  root certificate (for example a corporate TLS inspection proxy), none of the
  direct-connection guarantees apply.
