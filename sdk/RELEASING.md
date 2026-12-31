# Releasing an SDK

| Package | Registry | Name | Import |
| --- | --- | --- | --- |
| [`node/`](node/) | npm | `@0gfoundation/0g-gateway-verify` | the same |
| [`python/`](python/) | PyPI | `0g-gateway-verify` | `zg_gateway_verify` |

Neither has been published yet. The names say what the package does and leave the
product's name out, so a rename of the product or its domain does not reach them: a
published name cannot be changed, only abandoned for another.

[`sdk-publish.yml`](../.github/workflows/sdk-publish.yml) builds, checks and publishes one
package at a time, from `main`, after a reviewer approves. No registry token is stored:
npm and PyPI trust that workflow in its environment, and publish with it a proof of the
commit and the run the files came from.

## Before the first release

In the repository:

- [ ] Decide the license ([README](../README.md#license)). Put its text in
      `sdk/node/LICENSE` and `sdk/python/LICENSE` (a package cannot take it from the
      root), name it in `package.json` (`license`), and correct `pyproject.toml` if it is
      not Apache-2.0.
- [ ] Remove `"private": true` from `package.json` and the `Private :: Do Not Upload`
      classifier from `pyproject.toml`. They are what stops a publish by mistake today.
- [ ] Say in both READMEs and descriptions how to install the package, in place of
      "prototype".

In the repository's settings, **Environments**: create `sdk-node` and `sdk-python`, each
with *Required reviewers*, *Deployment branches* set to `main`, and *Allow administrators
to bypass* cleared. No secrets. The workflow refuses to publish while either has no
reviewers: GitHub would otherwise create a missing environment itself, with no
protection.

On PyPI, from an account of the company's with two-factor authentication and a second
owner: *Publishing* → *Add a new pending publisher* → GitHub, with project
`0g-gateway-verify`, owner `0gfoundation`, repository `0g-pc-trust`, workflow
`sdk-publish.yml`, environment `sdk-python`. The first run creates the project. Until
then the name is not reserved.

On npm a package has to exist before it can trust a workflow, so its first version, a
release candidate, is published by hand by someone who may publish in `@0gfoundation`:

1. Run **sdk-publish** on `main` for `node` with `dry_run` on. Its summary has to say
   *ready to publish*.
2. Download that run's `sdk-node` artifact, compare the file's SHA-256 with the summary's,
   and publish that file, not a build of your own:

   ```sh
   gh run download <run id> -R 0gfoundation/0g-pc-trust -n sdk-node
   sha256sum *.tgz
   npm publish ./0gfoundation-0g-gateway-verify-0.1.0-rc.1.tgz --access public --tag next
   ```

3. On npmjs.com, the package's *Settings* → *Trusted publisher* → GitHub Actions: owner
   `0gfoundation`, repository `0g-pc-trust`, workflow `sdk-publish.yml`, environment
   `sdk-node`, allowed action `npm publish`.
4. Publish the next version with the workflow within 2 days: npm drops a trusted publisher
   that has not been used by then.
5. In *Publishing access*, choose *Require two-factor authentication and disallow tokens*.

## Every release

1. A pull request that sets the version: `package.json` and `package-lock.json`
   (`npm version <version> --no-git-tag-version`), or `pyproject.toml` and `uv.lock`
   (`uv version <version>`). A Node version with a `-` in it goes to the `next` tag, any
   other becomes `latest`; npm refuses one lower than a version already out.
2. Merge it. Run **sdk-publish** on `main` with that version and `dry_run` on, and read
   the summary: the version, what is not ready, and the files' SHA-256.
3. Run it again with `dry_run` off. It runs the SDK's own tests on that commit, builds,
   installs the result in an empty project, and then waits for the approval.

A published version cannot be replaced, and its number cannot be used again. If one is
bad, publish a fixed one and mark the old one (`npm deprecate`, or *Yank* on PyPI).

Installed copies keep the registry contract they were built with. Before a contract is
replaced, a version that knows the new one has to be out
([Replacing the contract](../contracts/README.md#replacing-the-contract)).
