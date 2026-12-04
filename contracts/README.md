# contracts

The registry contract: the on-chain list of deployments allowed to serve 0G
Private Computer requests.

Not implemented yet. Planned toolchain: Foundry.

## Record kinds

| Kind | Digest |
| --- | --- |
| `GATEWAY` | compose hash of a gateway CVM (the value in the quote's `mr_config_id`) |
| `OS_IMAGE` | dstack guest-OS measurement (MRTD and RTMR1–2; RTMR0 records VM shape and is left out). Verifiers must check it alongside the compose hash: `mr_config_id` is only meaningful if an approved guest OS enforced it |
| `PROVIDER_COMPOSE` | exact compose hash of a provider (broker) CVM |

Each record also carries a content URI for the original, a review-report URI, a
human-readable version, a scope (network, optionally provider addresses), and its
effective and revoked blocks.

## Invariants

These are contract semantics. They cannot be changed after deployment, so they
are audited on their own before launch.

- **Append-only.** Records are never deleted, and a record's digest never
  changes. Changing content means revoking the old record and publishing a new
  one.
- **The contract writes the blocks.** `eff = block of the publish transaction +
  timelock[kind]`; `rev = block of the revoke transaction`. No function accepts a
  caller-supplied block number, and `rev` can be set only once. Otherwise a signer
  could back-date a revocation to invalidate honest receipts, or back-date a
  publication to legitimise a deployment after the fact.
- **Compromise is a separate fact.** To record that a deployment was compromised
  from some block on, a revocation may carry an optional `compromisedFrom`. It can
  only be set in the revoking transaction, must satisfy
  `eff <= compromisedFrom <= rev`, can never change afterwards, and never alters
  `eff` or `rev`.
- **Approved and trusted are different.** A record is *approved* at block `B` if
  and only if `eff <= B < rev`. It is *trusted* at `B` if it is approved and not
  (`compromisedFrom` is set and `B >= compromisedFrom`). Verifiers report both and
  decide on trusted; see
  [the trust model](../docs/trust-model.md#approved-and-trusted).

## Permissions

- Publishing and revoking require the publishing multisig; revocation may also be
  done by a separate guardian multisig.
- The timelock is a per-kind parameter, currently zero for every kind. Changing it
  also requires the multisig and waits for the longer of the old and new values.
- Events: `Published`, `Revoked`, `TimelockChanged`. The website and monitors
  index only these.

## Outputs for other repositories

The ABI and the per-network addresses are published from here.
`0g-pc-e2ee` imports them at a pinned version; it never depends on this
repository's source.

| Network | Address |
| --- | --- |
| — | not deployed |
