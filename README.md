# 0g-pc-trust

Public trust infrastructure for the **0G Private Computer**: everything a third
party needs to check, without taking our word for it, which code serves their
requests.

The 0G Private Computer routes inference through an attested gateway that runs in
a TEE (Intel TDX, deployed with [dstack](https://github.com/Dstack-TEE/dstack)).
The gateway itself lives in
[`0g-pc-e2ee`](https://github.com/0gfoundation/0g-pc-e2ee). This repository holds
the pieces that let anyone verify it:

- an on-chain **registry** of every gateway, guest-OS and provider (broker)
  deployment that is allowed to serve requests;
- a **verification website** that shows the registry, the published originals and
  how each certificate traces back to a published deployment;
- **local verification SDKs** that check, on every connection, that the endpoint
  is an attested gateway;
- **monitors** that watch Certificate Transparency and the public endpoint, which
  anyone can run independently.

> **Status:** scaffold. The layout and the design are settled; none of the
> components below is implemented yet.

## How verification works

```
                                                    ┌─▶ OS measurement (MRTD, RTMR1–2) ──▶ registry: OS_IMAGE
TLS certificate ──▶ evidence bundle ──▶ TDX quote ──┤
 served by the       report_data binds              └─▶ compose hash (mr_config_id) ────▶ registry: GATEWAY
 gateway             the certificate
```

1. The gateway's TLS key is generated inside the CVM, and the certificate is
   obtained there. The CVM publishes an evidence bundle whose TDX quote binds the
   certificate.
2. The quote's OS measurement (MRTD, RTMR1–2) must be an approved `OS_IMAGE` entry
   in the registry. This step is not optional: `mr_config_id` only means "this
   compose booted" if the guest OS enforces that binding, so a modified OS could
   claim any compose hash.
3. The quote's compose hash (`mr_config_id`) must be an approved `GATEWAY` entry,
   i.e. exactly which containers booted.
4. Both checks are made at a defined reference block (see
   [the trust model](docs/trust-model.md#reference-time)). Entries are
   append-only; their effective and revoked blocks are written by the contract
   itself and cannot be back-dated.
5. The gateway, in turn, only forwards requests to providers whose OS image and
   compose hash are both approved entries in the same registry.

What a client gets out of this depends on whether it runs any verification code:

| Client | What it gets |
| --- | --- |
| Direct connection (browser, stock OpenAI SDK) | **Detection after the fact.** Any newly issued certificate for the domain is logged in Certificate Transparency and checked against the evidence archive. See [known gaps](docs/trust-model.md#known-gaps). |
| Local verification SDK ([`sdk/`](sdk/)) | **Checked on every connection.** The SDK verifies the gateway's TLS key against attested evidence and the registry before any request leaves the machine. |

The full model, including what remains trusted and the known gaps, is in
[`docs/trust-model.md`](docs/trust-model.md).

## Layout

| Path | What it holds |
| --- | --- |
| [`contracts/`](contracts/) | The registry contract, deployment scripts and per-network addresses |
| [`sdk/python/`](sdk/python/), [`sdk/node/`](sdk/node/) | Local verification SDKs |
| [`web/`](web/) | The verification website |
| [`monitor/`](monitor/) | Certificate Transparency monitor and active endpoint prober |
| [`docs/`](docs/) | The public trust model |

## Relationship to `0g-pc-e2ee`

The gateway and the reference verifier live in `0g-pc-e2ee`. Today:

- The certificate-binding format the SDKs must verify is dstack-ingress's evidence
  bundle (`report_data = SHA-256(sha256sum.txt)`). It is **not** in `SPEC.md`,
  which defines a different `report_data` layout (§4.2) for provider quotes.
- The code that verifies evidence bundles and compares certificates is
  `client/evidence` (behind `pcverify -gateway`), not the `protocol` module.
- The existing known-answer tests are Go constants for the response-signature
  format (SPEC §8). There are no test vectors for certificate binding, and none in
  a form other languages can run.

So the SDKs here have prerequisites in `0g-pc-e2ee`:

1. specify the evidence bundle format and the full chain (quote → certificate →
   OS measurement and compose hash) in `SPEC.md`;
2. publish end-to-end test vectors as JSON files (evidence bundle, quote,
   certificate, expected OS measurement and compose hash, expected verdict), so
   every SDK can run the same vectors in CI and reach the same verdicts.

Dependency direction:

- `0g-pc-e2ee` does **not** depend on this repository. The registry's ABI and
  per-network addresses are published from [`contracts/`](contracts/), and the
  gateway imports them at a pinned version.
- `pcverify`, the command-line verifier, stays in `0g-pc-e2ee` for now because it
  shares packages with the gateway.

## Principles

- **The website is not a root of trust.** Every check it performs can be repeated
  offline with the SDKs or `pcverify`, against the chain and the published
  originals.
- **Storage is not trusted either.** Originals, evidence bundles and quotes are
  content-addressed or self-authenticating; whoever serves them can withhold them
  but cannot alter them undetected.
- **Say what is not proven.** Every component documents its limits next to its
  guarantees.

## License

To be decided before the first release.
