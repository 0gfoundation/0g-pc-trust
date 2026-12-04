# contracts

The registry contract: the on-chain list of deployments allowed to serve 0G
Private Computer requests.

Not implemented yet. Planned toolchain: Foundry.

## Record kinds

| Kind | Digest |
| --- | --- |
| `GATEWAY` | compose hash of a gateway CVM: SHA-256 of its `app-compose.json`. This is **not** the raw `mr_config_id`: only V1 layouts carry the hash in the clear, while dstack 0.6 (V3) commits to a launch document that verifiers rebuild from the RTMR3 event log |
| `OS_IMAGE` | dstack guest-OS measurement (MRTD and RTMR1–2; RTMR0 records VM shape and is left out). Verifiers must check it alongside the compose hash: the compose hash recovered from `mr_config_id` is only meaningful if an approved guest OS enforced it |
| `PROVIDER_COMPOSE` | compose hash of a provider (broker) CVM, defined as for `GATEWAY` |

Each record also carries a content URI for the original, a review-report URI, a
human-readable version, a scope (network, optionally provider addresses), and the
blocks described below.

## Lifecycle

A record is published once and can end in one of two ways:

| Action | Meaning | Block written |
| --- | --- | --- |
| `publish` | approved from this block on | `eff = block of the transaction + timelock[kind]` |
| `retire` | superseded by a newer version, for operational reasons; no security concern | `ret = block of the transaction` |
| `revoke` | must no longer be trusted, for security reasons | `rev = block of the transaction` |
| `markCompromised` | was compromised from a past block on (see below) | `compromisedFrom`, a caller-supplied block |

`retire` exists so that routine upgrades do not turn the history red. After an
upgrade, the old version's certificates stay valid for up to about 90 days; that
remainder is expected and must not look like an incident. A retired record stays
trusted for certificates issued before `ret`, until they expire. A certificate
issued after `ret` for a retired record fails: a retired version must not be
deployed again.

## Invariants

These are contract semantics. They cannot be changed after deployment, so they
are audited on their own before launch.

- **Append-only.** Records are never deleted, and a record's digest never
  changes. Changing content means publishing a new record and retiring (or
  revoking) the old one.
- **The contract writes the lifecycle blocks.** `eff`, `ret` and `rev` come from
  the block of the transaction; no function accepts a caller-supplied value for
  them. Each can be set only once, and a record has at most one of `ret` and
  `rev`, except that a retired record can still be revoked later (which then ends
  its remaining trust). This prevents back-dating a revocation to invalidate
  honest results, or back-dating a publication to legitimise a deployment after
  the fact.
- **Compromise is the one deliberate exception, and it is separate.**
  `markCompromised(record, fromBlock)` can be called once per record, at any time,
  including long after the record was retired or revoked. It requires
  `eff <= fromBlock <= min(end, current block)`, where `end` is `ret` or `rev` if
  set; if the record is still approved, the same call also revokes it. It never
  alters `eff`, `ret` or `rev`, so the approval history stays intact while
  verifiers can reject the compromised period after the fact.
- **Approved and trusted are different.** At block `B`, a record is *approved* if
  `eff <= B` and it was not yet retired or revoked at `B`. It is *trusted* for a
  given certificate if the certificate was issued while it was approved, `B` is
  before `rev`, and `B` is before `compromisedFrom` (when set). See
  [the trust model](../docs/trust-model.md#approved-and-trusted).

## Permissions

- `publish` and `retire` require the publishing multisig.
- `revoke` and `markCompromised` can be called by the publishing multisig or by a
  separate guardian multisig. Both actions only ever narrow trust, but
  `markCompromised` can do so retroactively; this power is listed in
  [what you still trust](../docs/trust-model.md#what-you-still-trust).
- The timelock is a per-kind parameter on `publish`, currently zero for every
  kind. Changing it also requires the publishing multisig and waits for the longer
  of the old and new values.
- Events: `Published`, `Retired`, `Revoked`, `CompromiseMarked`,
  `TimelockChanged`. The website and monitors index only these.

## Outputs for other repositories

The ABI and the per-network addresses are published from here.
`0g-pc-e2ee` imports them at a pinned version; it never depends on this
repository's source.

| Network | Address |
| --- | --- |
| — | not deployed |
