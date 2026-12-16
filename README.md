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
> by a stand-in rule); the verification website in [`web/`](web/), which runs
> `pcverify` over the evidence archive every hour; and a prototype of the Node
> local verification SDK in [`sdk/node/`](sdk/node/). Python is not started.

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
| [`skills/`](skills/) | Agent skills: `pc-trust-check` answers what `/check/` answers, for an AI assistant |
| [`monitor/`](monitor/) | Certificate Transparency monitor and active endpoint prober |
| [`docs/`](docs/) | The public trust model |

## Relationship to `0g-pc-e2ee`

The gateway and the reference verifier live in `0g-pc-e2ee`, and so does the
definition of what a verifier checks:

- `protocol/GATEWAY-EVIDENCE.md` specifies the gateway's evidence bundle and the
  full chain: certificate binding (`report_data = SHA-256(sha256sum.txt)`), the
  quote, the OS measurement, and the compose hash from `mr_config_id` for V1 and V3
  (replaying the RTMR3 event log). It is separate from `SPEC.md`, whose
  `report_data` layout (§4.2) is for provider quotes.
- `protocol/testdata/gateway-evidence` holds end-to-end vectors for it, with the
  verdict each must get. `pcverify` (`client/evidence`) and the SDKs here all run
  them.
- `client/evidence/osimages.json` is the OS-image allowlist that stands in for the
  registry where there is none yet (mainnet).

This repository uses `0g-pc-e2ee` at one pinned commit, `PCVERIFY_REF` in
[`web.yml`](.github/workflows/web.yml): the website builds `pcverify` from it, and
[`sdk-node.yml`](.github/workflows/sdk-node.yml) runs the vectors and checks the
SDK's copy of the allowlist against it.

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
