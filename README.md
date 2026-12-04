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
TLS certificate ──▶ evidence bundle (quote) ──▶ compose hash ──▶ registry contract
 served by the        issued inside the CVM;       the exact          published, append-only,
 gateway              report_data binds the cert   deployment         approved by multisig
```

1. The gateway's TLS key is generated inside the CVM, and the certificate is
   obtained there. The CVM publishes an evidence bundle whose TDX quote binds the
   certificate.
2. The quote commits to the deployment's compose hash, i.e. exactly which
   containers booted.
3. The compose hash must be a currently valid entry in the registry contract.
   Entries are append-only; their effective and revoked blocks are written by the
   contract itself and cannot be back-dated.
4. The gateway, in turn, only forwards requests to providers whose deployments are
   valid entries in the same registry.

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

- This repository **depends on** `github.com/0gfoundation/0g-pc-e2ee/protocol`:
  the wire specification (`SPEC.md`), quote parsing and the known-answer test
  vectors. Every SDK runs the same test vectors in CI, so all languages reach the
  same verdicts.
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
