# contracts

The registry contract: the on-chain list of deployments approved to serve 0G
Private Computer requests.

[`src/PCRegistry.sol`](src/PCRegistry.sol), built and tested with Foundry. Not
deployed yet (see [Deployments](#deployments)).

```
forge build
forge test                    # unit, fuzz and invariant tests
forge test --mt invariant -vv # also prints how many calls of each kind succeeded
```

`forge-std` is a git submodule: clone with `--recurse-submodules`, or run
`git submodule update --init` once.

## Record kinds

| Kind | Digest |
| --- | --- |
| `GATEWAY` | compose hash of a gateway CVM: SHA-256 of its `app-compose.json`. This is **not** the raw `mr_config_id`: only V1 layouts carry the hash in the clear, while dstack 0.6 (V3) commits to a launch document that verifiers rebuild from the RTMR3 event log |
| `OS_IMAGE` | dstack guest-OS measurement (MRTD and RTMR1–2; RTMR0 records VM shape and is left out). Verifiers must check it alongside the compose hash: the compose hash recovered from `mr_config_id` is only meaningful if an approved guest OS enforced it |
| `PROVIDER_COMPOSE` | compose hash of a provider (broker) CVM, defined as for `GATEWAY` |

The digests above are dstack's. A record also names its **platform** (`dstack`,
later others such as 0G tapp, which measures a deployment differently), and the
digest is computed by that platform's rule. The contract stores the digest as
32 bytes and never interprets it. How each kind and platform maps a measurement
to those 32 bytes (for example, an `OS_IMAGE` of three 48-byte registers) is
fixed by the specification the verifiers implement, not here.

Each record also carries:

- a **scope**: the network it serves (`mainnet`, `testnet`), and optionally
  provider addresses, listed in increasing order so that each scope has one
  encoding;
- a content URI for the original, a review-report URI and a human-readable
  version. These three are emitted in the `Published` event and not stored.

A record's id is `keccak256(abi.encode(kind, platform, digest, scopeHash))`,
where `scopeHash = keccak256(abi.encode(network, providers))`. An id can be
published once, ever.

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

Edge cases, as implemented:

- `retire` needs an effective record (`eff <= current block`). To withdraw a
  publication still waiting out its timelock, `revoke` it.
- `revoke` works on a retired record (ending the trust that remains for older
  certificates) and on a record not yet effective (cancelling it).
- `markCompromised` on a record that is not yet effective always fails: no block
  is in its approval period yet.

## Invariants

These are contract semantics. They cannot be changed after deployment, so they
are audited on their own before launch. Each one is checked by
[`test/PCRegistry.invariant.t.sol`](test/PCRegistry.invariant.t.sol) over random
sequences of every call, from every role and from strangers.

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
  `eff <= fromBlock <= rev`, or `<= current block` when the record is not
  revoked: the bound is the end of trust, not the end of approval. A retired
  record stays trusted for the certificates issued before retirement, so a
  compromise after retirement (a key stolen from a decommissioned machine) has
  to be expressible. If the record is not yet revoked, the same call revokes it,
  so a compromised record is always revoked. It never alters a block already
  written, so the approval history stays intact while verifiers can reject the
  compromised period after the fact.
- **Approved and trusted are different.** At block `B`, a record is *approved* if
  `eff <= B` and it was not yet retired or revoked at `B`. It is *trusted* for a
  given certificate if the certificate was issued while it was approved, `B` is
  before `rev`, and `B` is before `compromisedFrom` (when set). See
  [the trust model](../docs/trust-model.md#approved-and-trusted).

## Permissions

Two roles, each a single address. Either can be a multisig (a Safe) or a plain
key; the contract does not tell them apart, and the same address may hold both.

| Role | Can call | Effect on trust |
| --- | --- | --- |
| **publisher** | `publish`, `retire`, `setTimelock`, `revoke`, `markCompromised` | the only role that can make something trusted |
| **guardian** | `revoke`, `markCompromised` | only ever narrows trust |

The guardian exists for the day the publisher cannot act or must not be trusted:
if the publisher's key is stolen, the guardian can still revoke what the thief
publishes. That protection holds only if the two are different parties.

- **Moving a role** takes two steps: the holder proposes an address
  (`transferPublisher`, `transferGuardian`), and that address accepts. Only the
  guardian can move the guardian role, so a stolen publisher key cannot remove
  the party that can revoke its publications. This is how a role held by a single
  key moves to a multisig later without a new contract.
- **The timelock** is per kind, in blocks, currently zero for every kind, and at
  most `MAX_TIMELOCK` (2,592,000 blocks). A change takes effect after the longer
  of the old and the new value, so lowering it cannot rush a publication through.
  A non-zero timelock gives monitors time to raise an alarm before a new record
  takes effect, at the cost of waiting that long before every deployment.
- Events: `Published`, `Retired`, `Revoked`, `CompromiseMarked`,
  `TimelockChanged`, and for the roles `PublisherTransferStarted`,
  `PublisherChanged`, `GuardianTransferStarted`, `GuardianChanged`. The website
  and monitors index only these.

## Not upgradeable, on purpose

The contract has no proxy and no admin. Whoever could upgrade it could replace it
with code that rewrites history, and the invariants above would then rest on
trusting that party instead of on the code.

A defect is handled by deploying a new contract. The old one stays on chain,
readable, and keeps the history of the blocks it covered. So a network has a list
of deployments, each covering a block range, and a verifier reads the deployment
whose range contains the block it is checking. Records are not copied from one
deployment to the next. The intent is that a network keeps one deployment for as
long as possible; the list exists for the case where it cannot.

To keep the chance of a second deployment low, the contract holds as little logic
as possible: everything about how digests are computed and certificates judged
lives in the verifiers, which can be fixed by a release.

## Deployments

[`deployments.json`](deployments.json) lists every deployment per chain id
(16661: 0G mainnet; 16602: 0G Galileo testnet, which also carries staging),
oldest first:

```json
{
  "16661": [
    {"address": "0x…", "fromBlock": 123, "toBlock": null}
  ]
}
```

`fromBlock` is the contract's `deployedAt`. `toBlock` is null for the deployment
in use; when it is replaced, it becomes the block the next deployment starts at.
Verifiers pin this file, and the ABI in [`abi/PCRegistry.json`](abi/PCRegistry.json),
at a released version.

Deploy with:

```
PUBLISHER=0x… GUARDIAN=0x… forge script script/Deploy.s.sol \
  --rpc-url <rpc> --broadcast --account <keystore name>
```

The deploying key gets no role. Regenerate the ABI after any change to the
contract: `forge inspect PCRegistry abi --json > abi/PCRegistry.json`. CI fails
when it is out of date.

0G mainnet and Galileo testnet both execute Cancun opcodes, checked with
`eth_call` against each RPC, so `foundry.toml` pins `evm_version = "cancun"`.

## Outputs for other repositories

The ABI and `deployments.json` are published from here. `0g-pc-e2ee` imports
them at a pinned version; it never depends on this repository's source.
