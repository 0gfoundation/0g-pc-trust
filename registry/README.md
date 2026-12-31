# registry

What each environment's registry approves, and how a record gets there. The contract,
its rules and the publishing workflow are in [contracts/README.md](../contracts/README.md);
this page is the part those leave to people: who proposes a record, where its file comes
from, and what is checked before it is merged.

In short: **a pull request proposes, merging publishes.** Whoever proposes a record
opens a pull request adding its file and a line in the environment's manifest, checks
it as its kind requires (below), and merges. The `registry records` workflow then writes
the record to the chain. Nothing is published by hand.

## Layout

```
registry/
├── provenance.json         which code the gateway's own images must be built from
└── <environment>/          staging, mainnet
    ├── records.json        the manifest: every record in service now
    ├── os-image/…          OS_IMAGE files
    ├── gateway/…           GATEWAY files
    ├── provider-os-image/… PROVIDER_OS_IMAGE files
    ├── provider/<operator>/<deployment>-<hash>.json   PROVIDER_COMPOSE files
    ├── provider-teetls/<line>-<hash>.json             PROVIDER_TEETLS_COMPOSE files
    └── provider-tool/tool-<hash>.json                 PROVIDER_TOOL_COMPOSE files
```

Each line of `records.json` is one record:

```json
{"kind": "OS_IMAGE", "version": "dstack-0.6.5", "file": "os-image/dstack-0.6.5.json"}
{"kind": "GATEWAY", "version": "release-2026.12.03.1", "file": "gateway/release-2026.12.03.1.json"}
{"kind": "PROVIDER_COMPOSE", "version": "glm-5.3-26314ed0", "file": "provider/0g-foundation/glm-5.3-26314ed0.json", "provider": "0x…"}
{"kind": "PROVIDER_OS_IMAGE", "version": "dstack-nvidia-0.5.15", "file": "provider-os-image/dstack-nvidia-0.5.15.json"}
{"kind": "PROVIDER_TEETLS_COMPOSE", "version": "<line>-<hash>", "file": "provider-teetls/<line>-<hash>.json"}
{"kind": "PROVIDER_TOOL_COMPOSE", "version": "tool-<hash>", "file": "provider-tool/tool-<hash>.json"}
```

- **What decides trust** is the file's content (its digest is computed from it, never
  written down), the kind, and for a provider the address. Which environment is decided
  by which registry the record is in.
- **`file`** is a path relative to `registry/<environment>/`. Any path inside that
  directory works, its parts made of letters, digits, `.`, `_` and `-` (a domain name
  is fine); the subdirectories above are a convention. A symlink is refused, and a file
  a merged record points to can never change: a new compose is a new file.
- **`version`** is a label for people. It is emitted on chain in the record's `Info`
  and never read by verifiers. The gateway uses its release tag, a provider whatever it
  calls the deployment, an OS image dstack's name for the image (`dstack-0.6.5`,
  `dstack-nvidia-0.5.15`). An OS image's MRTD depends on how the host adds pages when it
  builds the CVM, so one image is one record per mode: the plain name is the
  single-pass mode, which a host on QEMU 9.0 or later uses unless set otherwise, and a
  record for the other mode appends `-two-pass`.

Settle a directory scheme before the first record of a kind. A published record's
`contentURI` names its file's path at the commit that published it, so moving the file
later leaves the chain pointing at the old path (still readable at that commit), and
the workflow's tests do not exercise a move.

## Who merges

The repository's `main` takes changes only through pull requests and requires
`registry-check` to pass, but no approving review: whoever opens a pull request may
merge it. What checks a single person's merge is that it is public (the pull request is
the record's `reviewURI`, on chain) and that the guardian, held by someone else, can
revoke what it published.

An environment can also be set to wait, after the merge, for someone else to approve the
run before it publishes or retires anything
([The GitHub environments](../contracts/README.md#the-github-environments)).

## The pull request description

It is published as the record's `reviewURI`, so it is the review report and must be
final when merged. For every kind it states:

- the record: kind, version, the digest and id `registry-check` lists;
- what was checked, and against what (the checks for its kind, below);
- for a compose, **what it leaves to whoever runs it**: every environment variable that
  can be set and what it changes, anything replaceable at runtime, and whether the
  upstreams can change. A record vouches for exactly this list: a freedom left out of it
  is approved without anyone having said so.
- what it replaces, if anything, and when that will be retired.

[#12](https://github.com/0gfoundation/0g-pc-trust/pull/12) (an OS image) and
[#14](https://github.com/0gfoundation/0g-pc-trust/pull/14) (a gateway) are worked
examples.

## OS image (`OS_IMAGE`)

The guest OS the CVMs boot. Proposed by us, when a dstack OS version is adopted.

**The file**, `os-image/<dstack version>.json`: `mrtd`, `rtmr1` and `rtmr2` (96 lowercase
hex digits each), with where the image comes from (`source`, `os_image_hash`) and how
it was measured (`page_add`).

**Checked before merging:**

1. **The image is dstack's.** The release tarball's hash is `os_image_hash`.
2. **The measurements are computed, not copied.** MRTD, RTMR1 and RTMR2 come from the
   published image with `dstack-mr`, by the procedure in 0g-pc-e2ee
   `client/evidence/osimages.json` ("HOW TO DERIVE ONE"). The page-adding mode matters:
   dstack 0.6 on QEMU 9.0 or later adds pages in a single pass, and the other mode gives
   a different MRTD.
3. **A deployment agrees.** They equal the values in a real TDX quote of a CVM running
   this image (an archived gateway quote in 0g-pc-records `evidence`).
4. **No way in.** It is a production image (`is_dev: false` in the release's
   `metadata.json`), and its root filesystem gives no login. List it with
   `unsquashfs -l` (for a `rootfs.img.parted.verity`, add `-o 1048576`, the partition's
   offset) and look for:
   - no `sshd`, `sshd-session` or `dropbear` binary, and no `ssh.service`. sshd
     configuration and drop-ins without the binary are inert;
   - no getty unit, or each one masked (a link to `/dev/null`);
   - in `/etc/shadow`, every password field `*` or begins with `!`. Extract that one
     file with `unsquashfs [-o 1048576] -d <dir> <image> etc/shadow`.

   Phala's pre-launch script, which an approved gateway compose may carry, appends keys
   the host supplies (`/dstack/user_config`, not measured) to root's `authorized_keys`.
   Only the missing sshd keeps those keys from opening a shell
   ([0g-pc-e2ee#251](https://github.com/0gfoundation/0g-pc-e2ee/issues/251)).
   `dstack-0.6.5` and `dstack-nvidia-0.5.15` pass this check.

Approving an OS image is what makes a compose hash mean anything: the compose hash is
recovered from the quote, and only an approved OS enforces it.

## Gateway (`GATEWAY`)

The gateway CVM's compose. Proposed by us, with each gateway release that is deployed,
and **before** it is deployed: the CVM's ingress issues its certificate on first boot,
and a certificate is held to the record in force when it was issued. So the 0g-pc-e2ee
deploy refuses to create a gateway CVM whose app-compose has no record in force.

**The file**, `gateway/<release tag>-<first 12 hex of its hash>.json`: the CVM's
`app-compose.json`, byte for byte. It is filed with each certificate in the evidence
archive (0g-pc-records `evidence`), and its SHA-256 is the compose hash in the gateway's
quote. The hash is in the name because one release can have more than one app-compose:
the CVM's env keys are part of it, as a list, so the same release deployed with a key
added, removed or moved is another record. (`gateway/release-2026.12.03.1.json` predates this naming.)

**How it is proposed.** A dry run of 0g-pc-e2ee's **Phala deploy** workflow asks Phala
Cloud for the app-compose the CVM would boot with (the provision step, which creates
nothing; it depends on the compose, the env keys and the platform, not on the CVM) and
uploads it as the run's `app-compose-<environment>` artifact. Then, from a clone of this
repository:

    contracts/ops/propose-gateway.sh --env staging --version <release tag> --from-run <run URL>

opens the pull request (or `--file app-compose.json`). Once merged, **registry records**
publishes it; the real deploy then finds it in force and creates the CVM.

**Checked before merging:**

1. **The file is what will run.** Its SHA-256 is the `compose_hash` Phala Cloud returned
   for this compose and these env keys (the pull request names the run). The deploy
   creates the CVM only if the hash it is given again then is a record in force, and
   after the deploy `pcverify` against the live domain confirms the quote carries it.
2. **It is a release.** Its `docker_compose_file` is byte-equal to the
   `docker-compose.release.yml` of a 0g-pc-e2ee release; `pcverify` names which.
3. **Its images are ours or reviewed.** `registry-check` checks each image against
   `provenance.json` automatically: ours must have SLSA build provenance from
   0g-pc-e2ee's release workflows on `main`; third parties' must be pinned by digest and
   are listed for a person to look at. An image the policy exempts is listed as unproven:
   the pull request says why, and what is known of its origin
   ([Build provenance](../contracts/README.md#build-provenance)).
4. **`allowed_envs` is accounted for.** Every variable in it appears in the description
   with what it changes.
5. **Nothing else changed unexplained.** The rest of the file is the platform's: the KMS,
   the gateway and port settings, and the **pre-launch script**, which the CVM runs as
   root before the compose. The deploy already refused an app-compose that does not
   carry the compose and keys it sent, Phala's KMS, or a pre-launch script it pins by
   hash (0g-pc-e2ee `deploy/phala/app-compose.cjs`). The pull request names the
   pre-launch script by version and hash and lists every field other than
   `docker_compose_file` that differs from the newest GATEWAY record. A new pre-launch
   script is read before merging, as a diff against that record's.

## Provider (`PROVIDER_COMPOSE`)

A provider (broker) CVM's compose, admitting one provider to be sealed to. Proposed by
the provider admin: an administrator of this repository who looks after providers.

SPML providers are out of scope: their GPU is not in a TEE, so they must not be
admitted with a `PROVIDER_COMPOSE` record. Their creation and acknowledgement follow a
separate procedure.

**One record is one compose, run by one provider address, in one environment.**

- **The compose** is the provider CVM's `app-compose.json`, byte for byte: any edit to it,
  even a renamed app, is a new record.
- **The provider address** is the provider's account in the InferenceServing contract
  the environment's gateway grounds providers on. Today staging's and mainnet's gateways
  both use **0G mainnet's** (`ZG_GATEWAY_NETWORK=mainnet`), so it is a mainnet address in
  both registries. The gateway binds that address to the quote through the contract's
  `teeSignerAddress` (`-onchain-enforce`).
- **The environment**: admission to staging and to mainnet are separate records.

A compose run by several addresses is listed once per address; the lines can share one
file. Name it `provider/<operator>/<deployment>-<hash>.json`: the operator in lower case
with dashes, the operator's name for the deployment (usually the model it serves), and
the first 8 hex digits of the compose hash, so a new version of the same deployment is
a new file beside the old one. Use the same `<deployment>-<hash>` as the `version`.

**Before merging**, the reviewer checks the following for each address:

- For a new CVM, hash the exact app-compose bytes from Phala provision. Match the
  SHA-256 to both the provision result and `registry-check`. The PR must name the
  operator, tool, source revision and any substitute parameters used.
- For an existing CVM, use its exact live app-compose instead. Check the quote,
  signer, digest and KMS before merging. Run the applicable command below without `-strict`
  during review and inspect every result. Only the missing record and, where
  applicable, a pending acknowledgement may be outstanding.
- Confirm the InferenceServing network and control of each address by a signed
  challenge or confirmation from the service holding the key.
- The PR description must give the expected KMS root public key and its owner.
  Anyone can run the same compose with another KMS. Scoping admission to the
  operator's address holds them accountable for that choice.
- Every image must be pinned by digest. Check provenance and review the location,
  models and runtime changes the operator can make, including image and upstream changes.
- A `pre_launch_script` in the app-compose, if there is one, is read in full. It runs as
  root before the compose, and no image digest covers it. The PR names it by SHA-256 and
  says what it does. Look for code it downloads, which the compose hash does not cover,
  and for a way in: SSH keys it adds are harmless only while nothing in the CVM runs an
  SSH server (check 4 of [OS image](#os-image-os_image)).
- `public_logs` in the app-compose is `false`. If it is true, the containers' logs can be
  read from outside the CVM, and the broker handles requests in plaintext.

**Before creation**, the operator must provision again and confirm that the resulting
hash has an effective record for every address. Otherwise do not create the CVM.
Compare the actual hash immediately after creation. If it differs, withhold
acknowledgement and coordinate rollback. A changed digest needs a new record.

**Before acknowledgement**, once the broker registers on chain, the operator runs
the first command below. Require exit 0 before acknowledging. Immediately afterwards
run the second command and require exit 0 again. For an existing, already acknowledged
CVM, run the second command once its record takes effect. Use staging until there is a
`pcverify` release that knows the mainnet registry. Both commands check the Phala Cloud
`phala` KMS root, the quote, RTMR3, signer and admission.

```sh
pcverify -provider 0x… -registry staging -expect-kms-root phala -strict -pre-ack
pcverify -provider 0x… -registry staging -expect-kms-root phala -strict
```

These gates apply to new CVMs. A CVM already serving when they were introduced
still needs a record. Until it has one, it may be re-acknowledged with a
warning, provided its KMS root and RTMR3 replay match and the record for its
current digest, if any, has not been retired, revoked or marked compromised.
Full verification, including the quote signature, then runs right after
acknowledgement. This interim allowance must end before `-provider-enforce` is
turned on. For a new CVM, the owner of the acknowledgement service may approve a
time-limited exception, only when the record is missing, pending or unreadable.
The KMS check still applies.

Without `-strict`, a missing record alone gives exit 3. Exit 1 means a check
failed or required evidence could not be read.

Record the hash and verification results on the record PR. Investigate any failure
immediately. Take a mismatched provider out of service and ask the guardian to revoke
the record if there is a security concern. Retire unused approvals.

**Where it is read.** The gateway (0g-pc-e2ee `-provider-registry`, set to the
environment its certificate's domain belongs to) looks up the record for each provider it
seals to, by address and the compose hash in the provider's quote, and reports the
result as `provider_record` (`pass`, `no_match`, `no_baseline`, `unavailable`). It only
observes (counted, logged, alerted on; routing unchanged) unless `-provider-enforce` is
on, which is to be turned on once every provider routed to has a record.
`pcverify -provider 0x… -registry <environment>` makes the same lookup.

## TeeTLS line (`PROVIDER_TEETLS_COMPOSE`)

The compose of a TeeTLS line (0g-serving-broker `api/teetls`): a forwarder 0G runs in a
CVM, which unseals a request and sends it on over HTTPS to an outside vendor. The vendor
reads it in plaintext. Trusting a line is trusting 0G and the vendor it chose; what the
record approves, and why it is a kind of its own, is in
[contracts/README.md](../contracts/README.md#what-a-provider_teetls_compose-record-approves).
Proposed by the provider admin.

**Which versions can have a record.** Images built from
[0g-serving-broker#824](https://github.com/0gfoundation/0g-serving-broker/pull/824) or
later. An earlier one takes the vendors' domains from the environment variable
`TEETLS_UPSTREAMS` with no contract to check them against, which fails check 3 below.

**The file**, `provider-teetls/<line>-<hash>.json`: the CVM's `app-compose.json`, byte for
byte. `<line>` is the supply line's name in the router and `<hash>` the first 8 hex digits
of the compose hash; use the same `<line>-<hash>` as the `version`. The line has no
`provider`: it has no account in the InferenceServing contract.

**Checked before merging:**

1. **The file is what will run.** Its SHA-256 is the hash Phala Cloud's provision step
   returned, or, for a CVM already running, the one its quote carries.
2. **Its images are ours or reviewed.** Each is pinned by digest. `registry-check` checks
   the images of `GATEWAY` records only, so check ours by hand:

   ```sh
   commit=$(gh attestation verify oci://ghcr.io/0gfoundation/teetls@sha256:… \
     --repo 0gfoundation/0g-serving-broker \
     --signer-workflow 0gfoundation/0g-serving-broker/.github/workflows/teetls-publish.yml \
     --source-ref refs/heads/main --deny-self-hosted-runners \
     --format json --jq '.[0].verificationResult.signature.certificate.sourceRepositoryDigest')
   echo "$commit"
   gh api "repos/0gfoundation/0g-serving-broker/compare/e3748f38c110e3247eace7b07ae1f131766559a5...$commit" \
     --jq .status | grep -xE 'ahead|identical'
   ```

   It must print `ahead` or `identical` and exit 0. Verifying the provenance is not enough:
   before that commit
   ([0g-serving-broker#820](https://github.com/0gfoundation/0g-serving-broker/pull/820))
   the workflow ran on `main` but could build any branch, and the provenance of such an
   image, `teetls-preview` ones among them, says `main` as well. Since then it builds the
   commit the provenance names, printed first: that is the code to review. If the workflow
   has changed since, check that this still holds.

   A third party's image that handles requests (New API) reads them in plaintext. It must
   be on internal networks only, so that Egress is the one way out for plaintext.
3. **Requests go only to domains on the list in 0G's contract.** The record does not name
   who runs the machine, and anyone can boot an approved compose, so this is all that
   keeps an approved line from sending requests to a vendor 0G did not allow. Which of
   the listed vendors a line uses may be set another way, such as an admin API; the list
   still decides. All of these must hold in the compose and the code it runs:
   - Egress, inside the CVM, reads the contract itself. A list something outside reads
     and passes in is an environment variable again.
   - The contract's address, the chain id and the RPC URLs are literals in the compose or
     the image, and the RPC is HTTPS. An RPC URL a variable can set can answer with any
     domain.
   - Egress checks the domain of every request against the list before sending it,
     whoever chose that domain, and sends over TLS with the certificate chain and the
     hostname verified. It reads the list again while running, so that a domain taken off
     it stops being used without a restart.
   - When it cannot read the contract, or its last reading is too old, it refuses
     requests. It never falls back to a variable or to what an admin API set.
4. **`allowed_envs` is accounted for**, as for any compose (above). Beyond check 3, none of
   its variables may name a contract, a chain, an RPC or a proxy, or turn on logging of
   requests.
5. **The rest of the file is accounted for.** The hash covers it, but reading the compose
   does not show it. The description lists every field other than `docker_compose_file`,
   or, for a new version of a line, those that differ from its newest record. Among them:
   - `pre_launch_script`, if there is one, runs as root before the compose. The
     description names it by version and SHA-256, and it is read before merging: in full,
     or as a diff against the one in an earlier record.
   - `public_logs` is `false`. If it is true, anyone can read the containers' logs, and
     these containers handle requests in plaintext.
   - `runner` is `docker-compose`, and any other field that can carry a script
     (`init_script`, `bash_script`) is absent or empty, with one exception: `init_script`
     may hold exactly one script, Phala's "user_config verification v1", whose SHA-256 is
     `31bdb7e71f97cdfdbb9360976dfc7bc30edfb4cce58cbfe43e9481db6a5dd605`. Phala Cloud adds
     it, not us. This prints that hash only when it is the one script there:

     ```sh
     jq -j '[.init_script] | flatten | join("\n--\n")' <file> | sha256sum
     ```

     It runs as root before the compose. It keeps the `user_config` the host supplies only
     if Phala signed it for this app, and otherwise replaces it with `{}`. It downloads
     nothing and adds no way in. What Phala signs is not covered by the compose hash, so
     the description names the script by its SHA-256 and says what else in the file reads
     `/dstack/user_config`, if anything. Any other script in these two fields,
     a new version of this one included, is first read in full and added here by a pull
     request of its own.
6. **The OS image** is a `PROVIDER_OS_IMAGE` record in force.

**The contract keeps its past readable.** It emits an event for every change to the list,
and one view call returns the whole list, so that the list at any past block can be read
back. It may be upgradeable: a call at a past block runs the code of that time.

**The description also states** what the record does not say:

- **the contract**: its chain and address, its verified source, and who can write to it or
  upgrade it (0G, by which keys);
- **the KMS**: its root public key, as for a `PROVIDER_COMPOSE`. The key a line signs its
  answers with comes from it, and the compose need not name it. The key requests are
  sealed to does not: it is made at random inside the CVM at each start.

**What needs a new record.** Anything in the compose: a new image, or a new variable (each
vendor's API key is one). A change to the contract's list does not.

**Looking back.** For a past block, the registry says which composes were approved, and the
contract each names says which vendors it listed. Which of them a line was running then is
shown only by its quote from that time, and nothing archives those: the evidence archive
(0g-pc-records) holds the gateway's. The same is true of brokers.

**Where it is read.** By a gateway built from
[0g-pc-e2ee#296](https://github.com/0gfoundation/0g-pc-e2ee/pull/296) or later and run with
`-teetls` (`ZG_GATEWAY_TEETLS`). It takes the lines from the router's provider catalog,
looks up the record for the compose hash in each line's quote, and seals to a line only if
that record is in force. `-teetls` is off by default, and needs `-provider-enforce`,
`-verify-responses` and an environment whose registry is deployed. While it is off, a
record here changes nothing the gateway does. The line's address comes from the router
alone, and is not in the record. `pcverify` does not check a line yet.

## Tool machine (`PROVIDER_TOOL_COMPOSE`)

The compose of a tool machine
([0g-tool-server](https://github.com/0gfoundation/0g-tool-server)): a CVM that runs the
tools a model may call, web search for now. Two containers run in it. `tool-shell` is the
only one reachable from outside: it opens sealed requests, and seals and signs the results.
`tool-server` redacts the query and sends it to Exa. What the record approves, and why it
is a kind of its own, is in
[contracts/README.md](../contracts/README.md#what-a-provider_tool_compose-record-approves).
Proposed by the provider admin.

**The record approves only the code. It does not show that 0G runs the machine.** Anyone
can boot an approved compose, and its quote passes. Which machine a gateway uses is decided
by the router's configuration.

**Which versions can have a record.** A `tool-server` image built from
[`5ad8a93`](https://github.com/0gfoundation/0g-tool-server/commit/5ad8a93a0615da966590bcd16ca5cb779c23d396)
or later. An earlier one takes Exa's address, a proxy and the root certificates from its
environment, which fails check 5 below, even where its provenance verifies. The first
`tool-shell` image published is from a later commit,
[`34ad86f`](https://github.com/0gfoundation/0g-tool-server/commit/34ad86ff33e44902f74d90f8c7b8f22461406802),
so the command in check 2 serves both.

**The file**, `provider-tool/tool-<hash>.json`: the CVM's `app-compose.json`, byte for byte.
`<hash>` is the first 8 hex digits of the compose hash; use the same `tool-<hash>` as the
`version`. The record has no `provider`: a tool machine has no account in the
InferenceServing contract.

**Checked before merging:**

1. **The file is what runs.** The machine is created first, then checked, then its record
   is proposed: the file's SHA-256 is the compose hash in the machine's quote. Add the
   machine to a router only once its record is in force in that router's environment: a
   machine that serves both staging and mainnet needs a record in each.
2. **Its images are ours.** Each is pinned by digest. `registry-check` checks the images of
   `GATEWAY` records only, so check these by hand. Run this twice, with each image as
   the compose pins it: `tool-shell@sha256:…`, then `tool-server@sha256:…`.

   ```sh
   image=tool-shell@sha256:…
   commit=$(gh attestation verify "oci://ghcr.io/0gfoundation/0g-tool-server/$image" \
     --repo 0gfoundation/0g-tool-server \
     --signer-workflow 0gfoundation/0g-tool-server/.github/workflows/ci.yml \
     --source-ref refs/heads/main --deny-self-hosted-runners \
     --format json --jq '.[0].verificationResult.signature.certificate.sourceRepositoryDigest')
   echo "$image $commit"
   gh api "repos/0gfoundation/0g-tool-server/compare/5ad8a93a0615da966590bcd16ca5cb779c23d396...$commit" \
     --jq .status | grep -xE 'ahead|identical'
   ```

   Each time it must print `ahead` or `identical` and exit 0. The first line names the
   image checked and the commit it was built from: that is the code to review. The
   comparison is for the code, which must not be older than `5ad8a93` (above). The
   provenance needs no starting commit, unlike a TeeTLS line's: every version of this
   workflow up to `34ad86f` publishes only on a push to `main`, and builds the commit
   pushed. If the workflow has changed since `34ad86f`, check that this still holds.
3. **The containers are exactly `tool-shell` and `tool-server`**, each running the image of
   that name, and neither changes `command` or `entrypoint`. Only `tool-shell` maps a port
   (`3080:3080`) and mounts `dstack.sock`; nothing else of the host is mounted in either, by
   a volume's `driver_opts` included. Neither is `privileged`, is given a capability or a
   device, turns off a protection with `security_opt`, or joins a namespace of the host or
   of another container (`network_mode`, `pid`, `ipc` and the like). Nothing they are made
   from is outside the file, where the hash would not cover it: the compose has no
   `include`, `extends` or `build`. The description lists everything else the compose sets
   on them, `healthcheck` and volumes included.
4. **`allowed_envs` is exactly `EXA_API_KEY`, `TOOL_TOKEN_STAGING` and
   `TOOL_TOKEN_MAINNET`.** `EXA_API_KEY` is passed only to `tool-server`, the two tokens only
   to `tool-shell`, and the compose sets no other environment variable and has no `env_file`.
5. **Queries go only to Exa.** In the code of the commit check 2 prints, Exa's address is
   built in, over HTTPS; no proxy variable is read; and the certificate is verified, against
   the root certificates in the image. Nothing the compose mounts replaces a file of the
   image. Before that, `tool-shell` hands the opened, unredacted request to `tool-server`
   over plain HTTP, and it must not leave the CVM. Four things keep it in:
   - The address, `http://tool-server:8080`, is built into the `tool-shell` image.
   - `tool-shell` sets exactly `dns: [127.0.0.1]`, and `tool-server` sets no `dns`. While
     `tool-server` is not running (it crashed, or was started without its Exa key), Docker
     does not know that name and asks the DNS server outside the machine, whose answer
     could send the request anywhere. With this line it asks inside the `tool-shell`
     container, where nothing answers, and the call fails. `tool-shell` looks up no other
     name.
   - Nothing else in the compose (`extra_hosts`, `links`, a network alias) points that name
     elsewhere.
   - Every network is a plain bridge that the compose itself defines, or its default one:
     none is `external`, has another `driver` or sets `driver_opts`. Another driver, such as
     `macvlan`, can carry what the two containers say to each other over the machine's own
     network card.
6. **The platform's settings.** `port_policy` has `restrict_mode: true` and exactly the ports
   3080 and 8090 (8090 is dstack's guest agent). `public_tcbinfo` is `true`: without it the
   quote endpoint cannot give the app-compose. `public_logs` is `false`. `runner` is
   `docker-compose`.
7. **No scripts.** `pre_launch_script` and `bash_script` are absent or empty.
   `init_script` is absent or empty, or holds exactly the one script Phala Cloud adds: the
   rule, its hash and the command that prints it are in check 5 of
   [TeeTLS line](#teetls-line-provider_teetls_compose).
8. **The OS image** is a `PROVIDER_OS_IMAGE` record in force.

**The description also states** what the checks above do not settle:

- **the KMS**: its root public key, as for a `PROVIDER_COMPOSE`. The key the machine signs
  its results with comes from it. The key requests are sealed to does not: it is made at
  random inside the CVM at each start;
- **every other field** of the file, or, for a new version, those that differ from the
  newest record of this kind;
- **what in the file reads `/dstack/user_config`**, if anything. The host supplies it, and
  the compose hash does not cover it.

**What needs a new record.** Any change to the app-compose: a new image, a new variable, or a
move to a cluster with another KMS, whose identity is in the file. Another machine with the
same app-compose, or the same one created again, needs none. Do not retire a record before
the version that replaces it has proved stable: a retired one is never approved again, so
there would be no going back to that exact compose.

**Where it is read: not yet.** No gateway reads this kind, so a record here changes nothing
the gateway does. `registry-check` does not make the checks above, and `pcverify` does not
check a tool machine.

## Provider OS image (`PROVIDER_OS_IMAGE`)

The guest OS a provider CVM (a broker's, a TeeTLS line's or a tool machine's) may boot: a
list of its own, apart from `OS_IMAGE`, so that what providers run never widens what the
gateway may boot (contracts/README.md, Which kind a new thing gets). Proposed by the
provider admin, when a provider is to run an image the list lacks, and by us as dstack
versions are adopted.

**The file**, `provider-os-image/<image>.json`, has the fields of an `OS_IMAGE` file. An
image on both lists has two files with the same content, and two records.

**Checked before merging:** the four checks of an OS image (above), with the third
against a provider: its TDX quote's MRTD, RTMR1 and RTMR2 equal the file's. The fourth
matters more here: the provider runs the host, so it chooses what `/dstack/user_config`
holds. `pcverify -provider 0x… -registry <environment>` (0g-pc-e2ee) verifies the quote
and prints the id of the record its boot chain needs (`os record id`), which must be the
id `registry-check` lists for the file. Before the environment has a registry, name one
that has: the id does not depend on the environment.

**What it approves**: that a provider on this image can be sealed to, as far as the OS
goes. Nothing about what runs on it: that is the provider's `PROVIDER_COMPOSE` record, the
TeeTLS line's `PROVIDER_TEETLS_COMPOSE` one, or the tool machine's `PROVIDER_TOOL_COMPOSE`
one. Retire an image once no provider routed to runs it.

**Where it is read.** By the gateway (hop 3) and `pcverify -provider`, in every
environment whose registry they are built with (0g-pc-e2ee
`client/registry/deployments.json`). There the record decides: the gateway refuses a
provider whose image has no record in force. The switch is `ZG_GATEWAY_ATTEST_ENFORCE`,
on as deployed, **not** `ZG_GATEWAY_PROVIDER_ENFORCE`, so this holds while the provider
compose check only observes. The gateway's built-in list
(`client/evidence/brokerimages.json`) is then only reported beside it; it still decides
where the build knows no registry. So publish a record for every image providers run
before deploying the first gateway build that knows the environment's registry.

## Changing and ending a record

| To | Do |
| --- | --- |
| approve a new version | a pull request adding its file and line, checked as its kind requires |
| retire the version it replaces | a later pull request deleting the old line, labelled `registry-retire`, once nothing runs the old one. Adding and retiring the same kind (and provider) in one pull request is refused |
| stop admitting a provider, for operational reasons | delete its lines, labelled `registry-retire` |
| stop trusting a record, for security reasons | the guardian revokes it directly; then a pull request deletes its line |

Retiring keeps a record trusted for certificates issued before; revoking ends trust in
it altogether. See [Lifecycle](../contracts/README.md#lifecycle).

## mainnet

mainnet's registry was deployed on 2026-12-31
([`deployments.json`](../contracts/deployments.json)). A certificate issued before that
is judged by the records published afterwards for what was already running, so every
gateway version and OS image in service then is listed.

`release-2026.11.30.1` and `release-2026.12.03.1` were built before images were attested.
`provenance.json` exempted them until they were published; a published record is not
checked again.

The provider OS images are listed because the first gateway release built
with mainnet's registry refuses a provider whose image has no record
([Provider OS image](#provider-os-image-provider_os_image)).

The provider composes are listed so that each provider has its record before mainnet's
gateway first looks one up. Until then nothing reads these records, so nothing reports a
missing one: a provider compose that replaces one of them needs its lines here as well as
in staging.
