# Trust model

This document states what the 0G Private Computer's public verification proves,
what it does not, and what you still have to trust. It is the public counterpart
of the internal design; where the two disagree, this document is the commitment.

> **Status:** this describes the target design. None of it is in production yet:
> the registry contract, the evidence archive, the monitors and the SDKs are still
> to be built. Each guarantee applies from the date its component ships; in
> particular, certificate checks cover only certificates issued after evidence
> archiving begins.

## What is published

The registry contract (see [`contracts/`](../contracts/)) holds one entry per
approved deployment:

| Kind | Identified by |
| --- | --- |
| Gateway | the gateway CVM's compose hash |
| Guest OS image | the dstack OS measurement (MRTD and RTMR1–2) |
| Provider deployment | the provider CVM's exact compose hash |

Each entry links to its original (the app-compose or measurement file) and its
review report. Entries are append-only: an entry's effective block is the block of
the transaction that published it (plus a per-kind timelock, currently zero), and
its revoked block is the block of the transaction that revoked it. Neither can be
set or changed by anyone, including the publisher.

## What the chain of evidence proves

For a period of time and the domain `router-api.0g.ai`:

1. every certificate valid for the domain during the period, as logged in
   Certificate Transparency, has an evidence bundle, except the wildcard
   certificates listed under [known gaps](#known-gaps); each bundle's TDX quote
   shows the certificate was obtained inside a CVM;
2. that CVM booted a deployment whose compose hash was a valid registry entry at
   the time;
3. that deployment's gateway forwards requests only to providers whose
   deployments are valid registry entries, and refuses to serve encrypted requests
   when its view of the registry is stale.

Point 3 is a property of the published gateway code, not something proven per
request.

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
- **The publisher's approvals.** 0G's publishing multisig decides which
  deployments enter the registry. Every approval is public, permanent and linked
  to its original and review report, so a bad approval can be found and
  attributed, but it is not prevented.
- **The verification code you run**: the SDKs and `pcverify` are open source, and
  their releases are signed.

## Known gaps

- **Wildcard certificates.** Valid `*.0g.ai` certificates exist that were not
  obtained inside a CVM. Their holders could terminate TLS for `router-api.0g.ai`
  without a new certificate appearing in Certificate Transparency. Direct
  connections are exposed to this; the local verification SDK is not. We plan to
  close it, either by serving the gateway under a name no wildcard covers or by
  retiring the wildcards.
- **Failover.** If the TEE deployment is unavailable, traffic may be failed over
  to infrastructure outside a TEE. Such periods are announced and marked on the
  verification website, and requests during them are not end-to-end encrypted.
  No certificate for the failover target is issued in advance, so a failover
  always shows up in Certificate Transparency.
- **Unlogged mis-issuance.** A compromised certificate authority could issue a
  certificate without logging it. Browsers reject such certificates; most
  programmatic HTTP clients do not. The local verification SDK rejects them.
- **Intercepted client environments.** If a client trusts a locally installed
  root certificate (for example a corporate TLS inspection proxy), none of the
  direct-connection guarantees apply.
