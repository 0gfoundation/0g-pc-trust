# web

The public verification website: <https://0gfoundation.github.io/0g-pc-trust/>.

A static Next.js export (`output: 'export'`), published to GitHub Pages by
[`.github/workflows/web.yml`](../.github/workflows/web.yml) on every push to `main`
that touches `web/`, `registry/`, `contracts/deployments.json` or the ABI.

## What it shows today

For each environment in `contracts/deployments.json` (one page each: `/staging/`,
`/mainnet/`), read in the visitor's browser:

- **The contract**: publisher, guardian (and pending transfers), the timelock of each
  kind, the current block.
- **Every record on chain** (`recordCount` / `recordIdAt` / `getRecord`), with its
  state at the current block: in its timelock, in force, retired, revoked or
  compromised. Its version, contentURI and reviewURI come from its `Published` event,
  which is the only place the contract emits them.
- **Its original, hashed here**: the file its contentURI names at a commit is fetched
  from `raw.githubusercontent.com` and its digest recomputed (`src/lib/records.ts`,
  the same rule as `contracts/ops/sync.sh`) and compared with the one on chain. A
  GATEWAY record lists the image of each service in its compose; an OS_IMAGE record
  its measurements.
- **Against `records.json`**: a record in force that the repository does not list is
  flagged (it was published outside a merged pull request, or is about to be
  retired); a listed one not on chain yet is shown apart.
- **Activity**: every event of the contract, newest first, linked to the explorer.

The RPC is the chain's public endpoint by default; `?rpc=<url>`, or the field on
the page, reads through another. The page checks the endpoint serves the expected
chain id.

## Planned

- **Registry**: filters by kind and status, the diff against the previous version.
- **Build provenance** of a GATEWAY record's images, as the registry check reports it.
- **Certificate check**: for a time range, every certificate valid for the domain
  in Certificate Transparency, each traced through its evidence bundle and quote
  to a trusted `OS_IMAGE` and `GATEWAY` entry at every reference block it was in
  service, or flagged when it is not. Approved, retired, revoked and compromised
  status are shown separately, so routine upgrades (retired) do not look like
  incidents (revoked or compromised).
- **Certificate transparency view**: the domain's certificates over time and their
  evidence bundles, with known gaps marked.

## Not a root of trust

Everything this site shows comes from the chain, the published originals and
self-authenticating evidence. Each check runs in the visitor's browser and can be
repeated offline with the SDKs or `pcverify`.

## Develop

```
cd web
corepack enable
pnpm install
pnpm dev        # http://localhost:3000
pnpm test       # digest and id rules, the ABI against contracts/abi, compose parsing
pnpm build      # out/; PAGES_BASE_PATH=/0g-pc-trust for the Pages path
```

Dependencies resolve only to versions published at least 14 days earlier
(`minimumReleaseAge` in `pnpm-workspace.yaml`).
