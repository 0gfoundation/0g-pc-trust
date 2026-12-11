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

> **Status:** early. The layout and the design are settled. Implemented so far:
> evidence-bundle archiving and the Certificate Transparency check in
> [`monitor/`](monitor/); the registry contract in [`contracts/`](contracts/),
> deployed on staging (mainnet has no registry yet, and its certificates are judged
> by a stand-in rule); and the verification website in [`web/`](web/), which runs
> `pcverify` over the evidence archive every hour. The local verification SDKs are
> not implemented yet.

## How verification works

```
                                                    ┌─▶ OS measurement (MRTD, RTMR1–2) ─────────▶ registry: OS_IMAGE
TLS certificate ──▶ evidence bundle ──▶ TDX quote ──┤
 served by the       report_data binds              └─▶ mr_config_id + RTMR3 event log
 gateway             the certificate                      └─▶ compose hash = SHA-256(app-compose.json) ──▶ registry: GATEWAY
```

1. The gateway's TLS key is generated inside the CVM, and the certificate is
   obtained there. The CVM publishes an evidence bundle whose TDX quote binds the
   certificate.
2. The quote's OS measurement (MRTD, RTMR1–2) must be an approved `OS_IMAGE` entry
   in the registry. This step is not optional: `mr_config_id` only means "this
   compose booted" if the guest OS enforces that binding, so a modified OS could
   claim any compose hash.
3. The compose hash (SHA-256 of the CVM's `app-compose.json`, i.e. exactly which
   containers booted) must be an approved `GATEWAY` entry. The quote does not
   always carry it in the clear: older dstack images use a V1 `mr_config_id`
   (`0x01 ‖ compose_hash`), but dstack 0.6 uses V3
   (`0x03 ‖ SHA-256("dstack-mr-config-v3:" ‖ 0x00 ‖ document)`). For V3 the
   verifier replays the RTMR3 event log against the quote, rebuilds the launch
   document, and accepts the compose hash only if it reproduces `mr_config_id`.
   The evidence bundle must therefore include the event log.
4. Both checks are made at a defined reference block (see
   [the trust model](docs/trust-model.md#reference-time)). Entries are
   append-only; the blocks at which they were published, retired or revoked are
   written by the contract itself and cannot be back-dated. The one retroactive
   statement, marking an entry compromised from a past block, is a separate
   public record that never rewrites the approval history.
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
| [`contracts/`](contracts/) | The registry contract, deployment scripts and per-environment addresses |
| [`registry/`](registry/) | What each registry approves, one manifest per environment, and how a record is proposed and checked |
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
- Recovering the compose hash from a dstack 0.6 (V3) `mr_config_id` needs the RTMR3
  event log; `client/evidence/mrconfig.go` replays it and rebuilds the launch
  document. `protocol/attest` extracts the hash only from V1.
- Parts of the chain already have fixtures: known-answer tests in
  `protocol/attest` (`reportdata_test.go`, `tdxquote_test.go`) and real quotes as
  JSON in `protocol/attest/testdata/` and `client/evidence/testdata/{rtmr3,mrconfig}/`
  (including a dstack 0.6.1 quote). What is missing is an end-to-end
  certificate-binding vector.

So the SDKs here have prerequisites in `0g-pc-e2ee`:

1. specify in `SPEC.md` the evidence bundle format and the full chain: quote →
   certificate binding → OS measurement, and compose hash from `mr_config_id`
   for V1 and V3, with the RTMR3 event log as part of the bundle;
2. extend the shared known-answer tests that SPEC §10 already requires for Go, TS
   and Rust to cover this chain: end-to-end JSON vectors (evidence bundle with
   event log, expected OS measurement and compose hash, expected verdict), for
   both V1 and V3 quotes, so every SDK runs the same vectors in CI.

Dependency direction:

- `0g-pc-e2ee` does **not** depend on this repository. The registry's ABI and
  per-environment addresses are published from [`contracts/`](contracts/), and the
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
