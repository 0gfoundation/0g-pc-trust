# Admitting a provider

How a provider (broker) deployment gets a `PROVIDER_COMPOSE` record: what it approves
is in [contracts/README.md](../contracts/README.md#what-a-provider_compose-record-approves),
how a merged record reaches the chain in
[Publishing records](../contracts/README.md#publishing-records). This page is the part
those leave open: who asks, what they hand in, and who decides.

In short: **the provider side proposes, the PC side decides, merging publishes.** A
provider's admin opens a pull request here with the provider's `app-compose.json`; a
PC reviewer checks it against the live provider and merges; the `registry records`
workflow writes the record to the chain. Nothing is published by hand.

## Roles

| Who | Does | Does not |
| --- | --- | --- |
| **Provider admin**: the person who runs the operator's deployment | opens the pull request (a fork is fine: no write access needed), supplies the compose and fills in the description | approve or merge it |
| **PC reviewer** | checks the pull request against the live provider (below), asks for changes, approves and merges | write the description for the provider: what the compose leaves open is the provider's statement, checked by the reviewer |
| **Guardian** | revokes a record outside this flow when it must no longer be trusted | publish anything |

The person who merges must not be the one who opened the pull request.

## What one record means

One record is **one compose run by one provider address in one environment**:

- **The compose** is the CVM's `app-compose.json`, byte for byte. Its SHA-256 is the
  compose hash the provider's TDX quote binds, so any edit to it (a changed image, an
  added environment variable, even a renamed app) is a new record.
- **The provider address** is the provider's account in the InferenceServing contract
  that the environment's gateway grounds providers on. Today both staging's and
  mainnet's gateways use **0G mainnet's** InferenceServing (`ZG_GATEWAY_NETWORK=mainnet`),
  so it is a mainnet provider address in both registries. The gateway binds that address
  to the quote by checking the contract's `teeSignerAddress` (`-onchain-enforce`).
- **The environment** is the registry the record is in: admission to staging and to
  mainnet are separate pull requests and separate records.

A compose run by several provider addresses is listed once per address. The lines can
share one file.

## The pull request

Add to `registry/<environment>/`:

- `provider/<operator>/<version>.json`: the `app-compose.json` exactly as the CVM was
  deployed with it. `<operator>` is a short lowercase name for the operator
  (`compute-network-20`), `<version>` whatever the operator calls this deployment.
- one line per provider address in `records.json`:

  ```json
  {"kind": "PROVIDER_COMPOSE", "version": "<version>", "file": "provider/<operator>/<version>.json", "provider": "0x…"}
  ```

The pull request's description is published as the record's `reviewURI`, so it is the
review report and must be final when merged. Use this outline:

```markdown
## Provider
- Operator: <name, and how to reach them>
- Provider address(es): 0x…
- Network of those addresses: 0G mainnet InferenceServing
- Serves: <models / service types>

## Compose
- Compose hash (SHA-256 of the file): <hex>
- Where it runs: <dstack / Phala Cloud app id, or other>
- Images: <each image@sha256:…, and where it is built from>

## What the compose leaves to whoever runs it
- Environment variables: <each one that can be set, and what it changes>
- Replaceable at runtime: <images the controller can swap, and how a swap is recorded (RTMR3)>
- Upstreams: <whether the set of upstream endpoints / API keys can change, and how>
- Anything else the operator can change without changing the compose hash

## Replaces
<the record this one supersedes, if any, and when it will be retired>
```

## What the reviewer checks

1. **The file is what runs.** `pcverify -provider 0x… ` (0g-pc-e2ee) against the live
   provider: its quote verifies, its on-chain signer matches, and the compose hash it
   reports equals the digest `registry-check` lists for the record.
2. **The address is the operator's.** The address is registered in the InferenceServing
   contract named above and is the one the operator says it runs.
3. **The description is complete.** Every environment variable, runtime-replaceable
   image and upstream setting in the compose appears under "What the compose leaves to
   whoever runs it". This is the part a record vouches for; a freedom left out of it is
   approved without anyone having said so.
4. **The images are pinned.** Every image is pinned by digest. (`registry-check` checks
   build provenance only for `GATEWAY` records today; a provider's images are reviewed by
   hand.)
5. **`registry-check` passes**, and its summary publishes exactly the records the pull
   request adds.

## Changing and ending an admission

| To | Do |
| --- | --- |
| deploy a new compose | a pull request adding the new file and line, reviewed as above |
| retire the old compose | a later pull request deleting its line, labelled `registry-retire`, once the provider runs the new one. A pull request that adds and retires for the same provider is refused |
| stop admitting an operator, for operational reasons (leaves the network) | delete its lines, labelled `registry-retire` |
| stop trusting an operator or a compose, for security reasons | the guardian revokes the record directly; then a pull request deletes its line |

Retiring keeps the record trusted for what came before it; revoking ends trust
altogether. See [Lifecycle](../contracts/README.md#lifecycle).

## Where this is checked

Publishing a record changes nothing on its own: something has to read it. The gateway
already judges every provider it seals to against a recorded deployment, from a file
built into its binary (0g-pc-e2ee `client/evidence/compose/brokercompose.json`), and only
observes the result unless `-provider-enforce` is on. Reading these records instead is
planned in the same order: **observed first** (counted, logged, alerted on; routing
unchanged), enforced only once every provider routed to has a record.

## Not decided yet

- **Who the PC reviewers are.** Until a `CODEOWNERS` rule names them, any maintainer
  of this repository can approve.
- **mainnet.** mainnet has no registry deployment yet, and is not operated from this
  repository (contracts/README.md, Operating a registry). Until it is, provider records
  can be published on staging only.
