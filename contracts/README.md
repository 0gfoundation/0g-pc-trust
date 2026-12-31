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

## Records

A record's key has four parts. The contract interprets none of them:

| Part | Type | What it is |
| --- | --- | --- |
| `kind` | `uint8` | what the record approves; numbered below |
| `platform` | `bytes32` | which platform's rule computes the digest: `dstack`, later others such as 0G tapp, which measures a deployment differently. A left-aligned, zero-padded string |
| `digest` | `bytes32` | the measurement, reduced to 32 bytes by the rule for this kind and platform |
| `scope` | `bytes` | what else the record is bound to, encoded by the rule for this kind (empty for most kinds) |

A record's id is `keccak256(abi.encode(kind, platform, digest, keccak256(scope)))`.
An id can be published once, ever.

The meaning of a kind, its digest rule and its scope encoding are fixed by the
specification the verifiers implement, not by the contract. So a new kind, or a
new rule for an existing one (published as a new kind number), needs a release
of the verifiers, never a new contract. The cost is that the contract checks
none of it: a record with a kind or scope the verifiers do not know is accepted
here and ignored by them, and a mistaken one is withdrawn with `revoke`.

Kinds so far:

| Kind | Name | Digest (`dstack`) |
| --- | --- | --- |
| 0 | `GATEWAY` | compose hash of a gateway CVM: SHA-256 of its `app-compose.json`. This is **not** the raw `mr_config_id`: only V1 layouts carry the hash in the clear, while dstack 0.6 (V3) commits to a launch document that verifiers rebuild from the RTMR3 event log |
| 1 | `OS_IMAGE` | guest-OS measurement of a CVM 0G Private Computer runs itself (the gateway): SHA-256(MRTD ‖ RTMR1 ‖ RTMR2), 144 bytes in. RTMR0 records VM shape and is left out. Verifiers must check it alongside the compose hash: the compose hash recovered from `mr_config_id` is only meaningful if an approved guest OS enforced it |
| 2 | `PROVIDER_COMPOSE` | compose hash of a provider (broker) CVM, defined as for `GATEWAY` |
| 3 | `PROVIDER_OS_IMAGE` | guest-OS measurement of a provider CVM (a broker's, a TeeTLS line's or a tool machine's), defined as for `OS_IMAGE` |
| 4 | `PROVIDER_TEETLS_COMPOSE` | compose hash of a TeeTLS line's CVM, defined as for `GATEWAY` |
| 5 | `PROVIDER_TOOL_COMPOSE` | compose hash of a tool machine's CVM, defined as for `GATEWAY` |

Scopes:

| Kind | `scope` |
| --- | --- |
| `GATEWAY`, `OS_IMAGE`, `PROVIDER_OS_IMAGE`, `PROVIDER_TEETLS_COMPOSE`, `PROVIDER_TOOL_COMPOSE` | empty |
| `PROVIDER_COMPOSE` | `abi.encode(address provider)`: exactly one provider. A compose run by several providers is published once per provider |

The environment (mainnet, staging) is not in the scope: each environment
has its own deployment of this contract (see [Deployments](#deployments)), so a
record's environment is the contract it is in. That lets each environment have its
own publisher and guardian, so staging never needs mainnet's keys, and leaves no
network name to get wrong. The id is computed from the scope's bytes, so one meaning
must have one encoding; a later kind that binds several addresses must fix their
order (strictly increasing) for the same reason.

### What a `PROVIDER_COMPOSE` record approves

A provider's CVM is run by a third-party operator, and its compose hash does not
cover everything that matters to its security: values of environment variables are
not in it, what the compose lets the operator change at runtime (images, the set of
upstreams) is recorded only in the runtime measurement (RTMR3), and an operator with
physical access to the machine may be able to forge attestation. So a provider record
states two things at once:

1. **the compose is reviewed**: its review report says what it leaves to the
   operator (see `reviewURI` below); and
2. **this operator is admitted** to serve this environment with it.

The second is why the scope names the provider: one operator's admission can be
revoked without touching anyone else's. Who admits an operator, and by what process,
is decided by the publisher's owner and written down before the first provider record
is published: [registry/README.md](../registry/README.md#provider-provider_compose). A record is proposed
by pull request, checked as the registry guide requires, and published by merging.

### What a `PROVIDER_TEETLS_COMPOSE` record approves

A TeeTLS line is a forwarder 0G runs: a CVM that unseals a request and sends it on over
HTTPS to an outside vendor. The vendor is not in a TEE and reads the request. Trusting a
line is trusting 0G, which chooses the vendors, and the vendor chosen. The record makes
the code between the gateway and the vendor public and reviewed; it says nothing about
the vendor.

It is a kind of its own, not a `PROVIDER_COMPOSE`, because that kind says the model runs
in the TEE: a shared list would let the weaker statement pass for the stronger one.

The scope is empty: a line has no account in the InferenceServing contract, so there is
no address to name. So **the record does not say that 0G runs the machine**: anyone can
boot an approved compose, and its quote passes. What ties a line to 0G is the compose
itself: its code must send requests only to domains on the list in a contract of 0G's
that it names, whoever chose the domain. A compose that sends to a domain nothing but an
environment variable or an admin API vouches for, which its hash does not cover, must
not be approved. The checks are in
[registry/README.md](../registry/README.md#teetls-line-provider_teetls_compose).

### What a `PROVIDER_TOOL_COMPOSE` record approves

A tool machine runs the tools a model may call, web search for now: a CVM that unseals a
tool request, redacts the query, sends the redacted query over HTTPS to Exa, an outside
search service, and seals and signs the result. Exa is not in a TEE. The record makes the
code that opens and redacts the query, and the one place it sends to, public and reviewed.
It says nothing about Exa, and does not promise that redaction catches everything.

It is a kind of its own. A `PROVIDER_COMPOSE` record says the model runs in the TEE, and a
`PROVIDER_TEETLS_COMPOSE` one approves handing the whole request to an outside vendor; a
tool machine runs no model, and sends out only the redacted query. Neither statement may
pass for the other.

The scope is empty, as for a TeeTLS line: a tool machine has no account in the
InferenceServing contract. So **the record approves only the code, and does not show that
0G runs the machine**: anyone can boot an approved compose, with an Exa key and tokens of
their own, and its quote passes. Which machine a gateway uses comes from the router's
configuration, not from the registry. The checks are in
[registry/README.md](../registry/README.md#tool-machine-provider_tool_compose).

Numbers are never reused. A kind whose rule changes gets a new number, and the
old number keeps its old meaning for the records already published under it.

### Which kind a new thing gets

A kind is one list of approved versions, for one verifier decision. Two things share
a kind only if their lists would always be the same; otherwise approving a version
for one approves it for the other.

- **OS images: one list for the machines deployed with the gateway, one for
  providers.** `OS_IMAGE` is for the gateway's CVMs, and later for TEE services of
  ours deployed beside it, which boot the same images and are upgraded with it.
  `PROVIDER_OS_IMAGE` is for provider CVMs, whoever operates them: their list holds
  images the gateway does not boot (older versions, kept for providers not yet
  upgraded) and must not widen what the gateway may boot. The same image approved for
  both is two records, with one digest and two ids, so each list retires it on its own
  schedule; a compromised image is revoked in both.
- **Code gets a kind per role.** A code record says the machine may act as that role,
  so a separate CVM with another role (a TEE search service, say) gets its own kind,
  never `GATEWAY`: approving its compose there would let that machine obtain the
  gateway's certificates. The timelock is per kind, so roles can differ in it too.
- **Names**: a kind for our side has no prefix (`GATEWAY`, `OS_IMAGE`); a provider's
  side starts with `PROVIDER_`. The side is where the machine stands, not who runs it:
  whatever the gateway seals requests to is on the provider's, 0G's own TeeTLS lines,
  tool machines and brokers included.

Each record also carries an `Info` (a human-readable version, a URI for the
original and a URI for the review report). It is emitted in the `Published`
event for people to read, not stored, and never read by verifiers. For a compose
(`GATEWAY`, `PROVIDER_COMPOSE`, `PROVIDER_TEETLS_COMPOSE`, `PROVIDER_TOOL_COMPOSE`), the
review report at `reviewURI` must list the freedom the compose leaves to whoever runs it:
which environment variables can be set and what they change, what can be replaced at
runtime, and whether the upstreams can be changed.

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
- A record's key can be published once, ever, and `revoke` is final. A compose
  (`GATEWAY`, `PROVIDER_COMPOSE`, `PROVIDER_TEETLS_COMPOSE`, `PROVIDER_TOOL_COMPOSE`) can
  be approved again by changing its `app-compose.json`, which gives a new digest. An OS
  image (`OS_IMAGE`, `PROVIDER_OS_IMAGE`) cannot: its digest is the upstream image's
  measurement, so once revoked (or retired), that image can be approved again only in a
  new deployment of this contract. `Info` is not part of the key, and verifiers do not
  read it, so a mistake in it does not call for `revoke`.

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
- **Where the events are is on chain too.** Every block in which the contract
  emitted an event is in `changeBlocks`, once, in increasing order, and nothing
  else is; the list is only appended to. `publishedBlock(id)` is the block a
  record was published in. With them a reader can find every event by reading
  those blocks alone (`eth_getLogs` over one block each), never scanning a block
  range: public RPCs refuse ranges in which other contracts logged heavily, which
  on Galileo is any 2,000 blocks since about block 70,450,000. The list has no
  cap, because a full list would stop `revoke` from working; reads are paged, at
  most `MAX_PAGE` (1,000) blocks a call, and the newest page of `limit` starts at
  `count > limit ? count - limit : 0`, where `count` is `changeBlockCount()`.

  **Not used yet.** The deployment on staging (`0xB6aE…C389`) predates these
  functions, and the contract is not upgradeable, so they arrive with its next
  deployment. Until then, and for any deployment without them, the website scans
  the deployment's block range (`web/src/lib/logranges.ts`). Reading
  `changeBlocks` where a deployment has it is follow-up work.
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
  and monitors index only these (see above for where they are read from).

## Not upgradeable, on purpose

The contract has no proxy and no admin. Whoever could upgrade it could replace it
with code that rewrites history, and the invariants above would then rest on
trusting that party instead of on the code.

A defect is handled by deploying a new contract. The old one stays on chain,
readable, and keeps the history of the blocks it covered. So an environment has a list
of deployments, each covering a block range, and a verifier reads the deployment
whose range contains the block it is checking. The contract does not carry records
over: after a replacement, the records workflow, which runs when the pull request
recording the new deployment is merged, publishes into it the records the manifest
lists, which are those in service ([Publishing records](#publishing-records)). The
intent is that an environment keeps one deployment for as long as possible; the list
exists for the case where it cannot ([Replacing the contract](#replacing-the-contract)).

To keep the chance of a second deployment low, the contract holds as little logic
as possible: everything about how digests are computed and certificates judged
lives in the verifiers, which can be fixed by a release.

## Deployments

[`deployments.json`](deployments.json) lists, per environment, the chain it is on
and its deployments, oldest first. staging's contract is on 0G Galileo (16602):
a testnet chain is cheaper, and staging needs no mainnet key. An environment is
added here when it has a service to verify; a Galileo-based one would get its own
contract on the same chain.

```json
{
  "mainnet": {"chainId": 16661, "deployments": [
    {"address": "0x…", "fromBlock": 123, "toBlock": null}
  ]},
  "staging": {"chainId": 16602, "deployments": []}
}
```

`fromBlock` is the contract's `deployedAt`. `toBlock` is null for the deployment
in use; when it is replaced, it becomes the block the next deployment starts at.
Verifiers pin this file, and the ABI in [`abi/PCRegistry.json`](abi/PCRegistry.json),
at a released version.

The SDKs also read this file from `main`, at
`https://raw.githubusercontent.com/0gfoundation/0g-pc-trust/main/contracts/deployments.json`,
but only to explain a refusal: when the registry refuses a certificate and this file
lists a newer deployment, which the installed version does not know, the error says to
upgrade. They never judge by it. If they did, whoever can write to this repository could
point every user at a contract that approves anything. Installed versions keep reading that
address, so the file must not move or change format.

## Replacing the contract

A verifier learns of a deployment only from a new version of itself. One released before
the replacement still reads the old contract, and refuses a version published only in the
new one from the first certificate issued to it: within weeks, and for every gateway once
the certificates issued before have expired (about 90 days). It never accepts what it
should not. That applies to every program that pins this file: the SDKs, `pcverify`, the
gateway (for its providers) and the website.

So for a transition period, **publish in both contracts**:

1. Before replacing anything, extend the records workflow to write to both. Today
   `ops/sync.sh` and `ops/op.sh` publish and retire only in the deployment in use.
2. Deploy the new contract and publish the records in service there, as above.
3. Release every verifier with the new `deployments.json`, and tell users to upgrade.
4. Until the versions that know only the old contract are out of use (plan for six months
   from that release), publish each new record in both, before the certificate it is for is
   issued. Retire in both, and the guardian revokes in both.
5. Then stop writing to the old one. Its address stays in the list: certificates issued
   while it was in use are judged by it.

**Do not do this when the old contract can no longer be trusted**, as when the publisher's
key is stolen or a defect lets someone publish who should not. The contract cannot be
closed, so versions that know only the old one go on accepting whatever is published there.
Publishing in both would keep those versions working, and their users exposed. Instead:

1. **At once, and for as long as the old contract is in anyone's hands**, the guardian
   revokes every record there that we did not publish, one by one as they appear. This
   protects upgraded verifiers too: certificates issued before the new contract started are
   judged by the old one.
2. Deploy the new contract, release every verifier with it, and announce that upgrading is
   required.
3. Have the gateways serve certificates issued under the new contract.
4. Then the guardian revokes our own records still in force in the old one, so that old
   versions refuse every gateway instead of trusting that contract. This also makes every
   verifier refuse certificates issued under it, which is why step 3 comes first.

## Operating a registry

Both registries are operated from GitHub Actions.

| Workflow | Does | Script |
| --- | --- | --- |
| `registry deploy` | by hand: deploys the contract for one environment and opens a pull request adding it to `deployments.json` and to the SDKs' copies of it | [`ops/deploy.sh`](ops/deploy.sh) |
| `registry records` | on every pull request and push to `main` touching [`../registry/`](../registry): publishes and retires records as the manifests say | [`ops/sync.sh`](ops/sync.sh) |

The guardian is an address given at deployment, held by someone else and never by CI: it
is what can still revoke if the CI-held publisher key is stolen. `deploy.sh` refuses a
guardian equal to the publisher. Revocation is not a workflow: the guardian sends it
directly.

[`roles.json`](roles.json) names the roles mainnet's contract is deployed with: a plain
key for each, the publisher's held by GitHub Actions. `deploy.sh` refuses any other
signing key or guardian for an environment listed there, because a mistyped guardian
cannot be corrected afterwards: only the guardian can move that role. It is read at
deployment only; which addresses hold the roles now is on chain. Either can move to a
multisig later ([Permissions](#permissions)).

### The GitHub environments

Each environment needs a GitHub environment named `registry-<environment>` holding
the secret `REGISTRY_PUBLISHER_KEY`: that environment's publisher key, which also pays for gas.
The optional variable `REGISTRY_RPC_URL` overrides the chain's public endpoint; for
mainnet it is `REGISTRY_RPC_URL_MAINNET`, so that one set for the whole repository, which
the check on a pull request needs, is never used on the other chain.

`registry-mainnet` also has protection rules, set in the repository's settings:

- **Deployment branches: `main` only**, required. Otherwise a workflow edited on any
  branch could read the key.
- **Required reviewers**, optional. `main` takes a pull request without an approving
  review, so without this one person with write access can make a version trusted on
  mainnet alone, as on staging. With it (and self-review prevented), a merged change to
  mainnet's records, or a deployment, waits under Actions for someone else's approval.
  It can be turned on at any time; nothing here changes.

Create the environment before a workflow first names it: GitHub creates a missing one by
itself, with no rules. `registry records` runs apply only for the environments a push
concerns ([`ops/affected.sh`](ops/affected.sh)), so with reviewers set on one, another's
changes ask for no approval.
A run approved after `main`'s records for that environment changed again applies nothing
([`ops/superseded.sh`](ops/superseded.sh)): the later push's run does.

If a deployment fails after the contract was sent (an RPC hiccup while reading it
back, say), nothing is recorded, and the job summary names the address, which is
known before sending. Do not rerun: that deploys a second contract. Run the workflow
again with `adopt` set to that address. It sends nothing, and records the address only
if the signer created it, its runtime code is this repository's `PCRegistry` byte for
byte (with the `deployedAt` immutable filled in), and its roles are the signer and the
given guardian.

### Publishing records

Records are published by merging a pull request, never by hand. Each environment has
a manifest, `registry/<environment>/records.json`, and the files it points to. The
manifest lists the records in service now, and nothing else:

```json
{
  "records": [
    {"kind": "OS_IMAGE", "version": "dstack-0.6.5", "file": "os-image/dstack-0.6.5.json"},
    {"kind": "GATEWAY", "version": "release-2026.12.03.1", "file": "gateway/release-2026.12.03.1.json"},
    {"kind": "PROVIDER_COMPOSE", "version": "…", "file": "…", "provider": "0x…"},
    {"kind": "PROVIDER_OS_IMAGE", "version": "dstack-nvidia-0.5.15", "file": "provider-os-image/dstack-nvidia-0.5.15.json"},
    {"kind": "PROVIDER_TEETLS_COMPOSE", "version": "…", "file": "…"},
    {"kind": "PROVIDER_TOOL_COMPOSE", "version": "…", "file": "…"}
  ]
}
```

The digest is never written down: it is computed from the file, so what was reviewed
is what is published. For `GATEWAY`, `PROVIDER_COMPOSE`, `PROVIDER_TEETLS_COMPOSE` and
`PROVIDER_TOOL_COMPOSE` the file is the `app-compose.json` itself, byte for byte, and the
digest its SHA-256. For `OS_IMAGE` and `PROVIDER_OS_IMAGE` it is a JSON object with
`mrtd`, `rtmr1` and `rtmr2` (96 lowercase hex digits each) and anything else worth keeping
beside them (where the image comes from), and the digest is SHA-256(MRTD ‖ RTMR1 ‖ RTMR2).

| To | In a pull request |
| --- | --- |
| approve a version | add its file and a line |
| retire the version it replaces | in a later pull request, after the fleet runs the new one and any rollback window: delete its line, and label the pull request `registry-retire`; its file may go too |
| follow a guardian revocation | delete its line |

The history is not kept in the manifest: it is on chain (`Published`, `Retired`,
`Revoked`) and in git. A deleted file stays reachable: `contentURI` names the commit.

- **On the pull request**, the workflow checks the manifest with no secret and lists
  every record's digest, id and what merging will do: what it publishes, and what it
  retires. A file a merged record points to cannot change: a changed compose is a new
  file and a new record. A pull request that retires anything fails unless it carries
  the `registry-retire` label: retiring cannot be undone (below), and a deleted line
  is easy to miss, in a conflict resolution for one. Only what the pull request itself
  deletes counts: a deletion already on `main` that apply has not acted on yet (its
  pull request lacked the label) is shown as awaiting apply, and asks nothing of later
  pull requests. A pull request that adds a record and retires one of the same kind
  (and provider) fails: certificates the fleet obtains on the old version would stop
  being approved at once, and with a timelock neither would be for a while.
- **On the push to `main`**, it publishes each listed record not yet in the registry
  and retires each record in force that is no longer listed (one not yet effective,
  still in its timelock, is an error: the guardian's `revoke` cancels it). Digests come
  from the committed files. A record is published only if the commit that added its
  line (kind, version, file and provider, all together) came through a pull request
  merged into `main`, and the file's current content too: added by that pull request,
  or by an earlier one and unchanged since. `reviewURI` is that pull request, whose
  description is the review report ([Records](#records)); `contentURI` is the file at
  the commit of it that holds the content published. A record is retired only if the
  commit that deleted its line came through a pull request merged into `main` that
  carries the `registry-retire` label; otherwise apply retires nothing and fails, and
  labelling the merged pull request and rerunning, or putting the line back, clears it.
  apply also holds a retirement, failing until rerun, while a listed record of the
  same kind (and provider) was published in the same run or is still in its timelock.
  A record in force that the manifest never listed (published by hand, or with a
  stolen key) is an error, for the guardian to revoke. A record, a file change or a
  deleted line that reached `main` any other way is refused, and so is a symlink.
  These hold on whatever branch apply runs on.
- **A record retired or revoked in any deployment is never approved again.** Both
  modes read every deployment of the environment, and a listed record that ended in
  any of them is an error. So after a guardian revocation (sent directly, outside CI)
  check and apply fail until a pull request deletes its line, and a replacement
  deployment receives exactly the records in service.

#### Build provenance

A `GATEWAY` record approves a compose, and the compose names images by digest; the
digest says nothing about which code it is. So both modes check the images of every
`GATEWAY` record that no deployment of the environment has approved yet, against
[`registry/provenance.json`](../registry/provenance.json), and list each image and
what it is in the summary. The images are the services' `image`s, read by parsing
the compose (mikefarah `yq`, preinstalled on GitHub's runners; anchors expanded as
the YAML spec has them), not by matching lines: a flow mapping, a quoted key, a value
on the next line or `image :` would slip past a line match, and an image missed is an
image approved. The compose is refused outright if it

- has a service with `build`, `extends` or `provider`, or without a string `image`,
  or whose `image` interpolates (`$`);
- has a top-level key other than `services`, `volumes`, `networks`, `configs`,
  `secrets`, `name`, `version` and `x-*` (so no `include`, no `models`);
- has a duplicate key, or more than one YAML document;
- names, anywhere a line match finds `image:` (comments aside), an image that is no
  service's: a cross-check that the parse and the text agree.

Then:

- every image is pinned by digest;
- an image of ours (its name starts with the policy's `owned`) is listed in the
  policy, and has SLSA build provenance that verifies against Sigstore's public-good
  instance (`gh attestation verify --deny-self-hosted-runners`), signed for one of the
  policy's workflows of its repository (compared exactly, from the certificate's
  `buildSignerURI`: gh's `--signer-workflow` matches a prefix), from a commit on the
  policy's branch. The summary links that commit;
- a third party's image (dstack-ingress, prometheus) is listed as such: it is pinned,
  and reviewed by hand.

A record that fails is refused by check, and apply publishes nothing for it.
0g-pc-e2ee's `docker.yml` and `release.yml` attest the gateway images they build
since 0gfoundation/0g-pc-e2ee#254. A record approved in any deployment is not checked
again, nor when a replacement deployment receives it: staging's
`release-2026.12.03.1`, whose image predates attestation, stays approved. Changing
the policy is a pull request like any other.

The policy's `exempt` lets one image of ours without provenance through in one record,
each entry naming the environment, the record's digest and the image, and saying why. It
is for versions already in service when an environment's registry was first deployed,
which must be listed (0g-pc-e2ee `protocol/GATEWAY-EVIDENCE.md` §8, Backfilled records)
and may have been built before images were attested: rebuilding one gives another image,
not proof of the one that runs. The summary shows such an image as unproven. An entry
does nothing once its record is published: delete it then. Nothing else is exempt: a new
version is built by the workflows, and has provenance.

This proves which workflow built an image, from which commit, on a GitHub-hosted
runner. It still trusts GitHub Actions to have built what it signed (the images are
not reproducible) and the image repository's `main` to hold only reviewed code.

Apply is idempotent; if it fails part way (an RPC error), run the workflow again from
`main`.

Check runs on pull requests as the job `registry-check`, a required status of `main`
(the repository ruleset `registry-check`, beside the organization's
`main-protection`): a pull request whose check fails cannot merge, and no one may
bypass it. It runs on
every pull request, and passes at once when nothing under `registry/`,
`contracts/ops/`, `contracts/deployments.json` or the workflow changed.

Apply does not rely on check for any of this: a change that slips past it (an
unreviewed record, a merged file edited later, a deleted line, a check that was
bypassed or that a pull request's own workflow edit made pass) is refused when
applied. What check adds is refusing before the merge, and keeping merged records as
they were. All of it holds only while `main` takes changes through pull requests,
which the organization's ruleset `main-protection` requires today.

Gas on Galileo costs about 500 times mainnet's (a priority fee near 2,000 gwei
against 4 gwei, measured on both endpoints). Staging's second deployment, in December
2026: the contract 1.58M gas, 3.17 testnet 0G; each of its five records 196k-235k
gas, 0.39-0.47 0G; 5.36 0G in all. A retirement is about 65k gas.

Every record is a transaction of its own, so a publisher that runs out of gas
part-way through apply leaves the registry with some of the manifest's records and
not the rest until a rerun (which picks up where it stopped). So apply, before its
first transaction, counts what it may send (every listed record not in the registry,
every unlisted one in force), prices it at 300k gas a publication and 100k a
retirement at the gas price of the moment, and sends nothing if the publisher holds
less. The job summary shows the balance and that estimate on every run that sends.

mainnet's publisher needs little: at 4 gwei the contract is under 0.01 0G and a
publication under 0.002.

The scripts run anywhere with Foundry, `jq` and git, and
[`ops/test.sh`](ops/test.sh) and [`ops/mainnet_test.sh`](ops/mainnet_test.sh) run them
against a local anvil (CI does too).
Without the scripts, the contract deploys with:

```
PUBLISHER=0x… GUARDIAN=0x… forge script script/Deploy.s.sol \
  --rpc-url <rpc> --broadcast --account <keystore name>
```

With this command the deploying key gets no role. Regenerate the ABI after any change to the
contract: `forge inspect PCRegistry abi --json > abi/PCRegistry.json`. CI fails
when it is out of date.

0G mainnet and Galileo testnet both execute Cancun opcodes, checked with
`eth_call` against each RPC, so `foundry.toml` pins `evm_version = "cancun"`.

## Outputs for other repositories

The ABI and `deployments.json` are published from here. `0g-pc-e2ee` imports
them at a pinned version; it never depends on this repository's source.
