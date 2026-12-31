#!/usr/bin/env bash
# mainnet_test.sh — what mainnet adds to test.sh, against a local anvil with mainnet's
# chain id: the roles roles.json holds a deployment to, publishing beside another
# environment, which environments a push concerns (affected.sh), and a run approved too
# late (superseded.sh). CI runs it; so can you, with Foundry on PATH.
set -euo pipefail
OPS=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8596}
export RPC_URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
HOME=$WORK anvil --chain-id 16661 --port "$PORT" --silent &
ANVIL=$!
trap 'kill $ANVIL; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC_URL" >/dev/null 2>&1 && break; sleep 0.2; done
# Commits below must not depend on the caller's git configuration.
export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=t@example.com

# anvil's well-known development keys
export REGISTRY_PUBLISHER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
PUB=$(cast wallet address --private-key "$REGISTRY_PUBLISHER_KEY")
GUARD=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
OTHER_KEY=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
OTHER=$(cast wallet address --private-key "$OTHER_KEY")

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
refuses() {
	local want=$1 out
	shift
	if out=$("$@" 2>&1); then bad "accepted: $* ($want)"; elif grep -qF -- "$want" <<<"$out"; then ok "refused: $want"; else bad "refused for another reason: $*: $out"; fi
}
is() { [ "$2" = "$3" ] && ok "$1" || bad "$1: got '$2', want '$3'"; }
nonce() { cast nonce --rpc-url "$RPC_URL" "$PUB"; }

# --- The roles in roles.json.
REAL=$OPS/../roles.json
p=$(jq -r .mainnet.publisher "$REAL") g=$(jq -r .mainnet.guardian "$REAL")
[ "$(cast to-check-sum-address "$p")" = "$p" ] && [ "$(cast to-check-sum-address "$g")" = "$g" ] && [ "$p" != "$g" ] &&
	ok "roles.json names two different, checksummed addresses for mainnet" || bad "roles.json: $p $g"
export DEPLOYMENTS=$WORK/deployments.json ROLES=$WORK/roles.json
jq --indent 2 'map_values(.deployments = [])' "$OPS/../deployments.json" >"$DEPLOYMENTS"
n=$(nonce)
refuses "mainnet's publisher must be $p (roles.json), but the signing key is $PUB's" env ROLES="$REAL" "$OPS/deploy.sh" mainnet "$g"
jq -n --arg p "$PUB" --arg g "${GUARD,,}" '{mainnet: {publisher: $p, guardian: $g}}' >"$ROLES"
refuses "mainnet's guardian must be ${GUARD,,} (roles.json), not $OTHER" "$OPS/deploy.sh" mainnet "$OTHER"
refuses "mainnet's publisher must be $PUB" env REGISTRY_PUBLISHER_KEY="$OTHER_KEY" "$OPS/deploy.sh" mainnet "$GUARD"
refuses "mainnet's guardian must be" env ADOPT="$OTHER" "$OPS/deploy.sh" mainnet "$OTHER"
is "a refused deployment sends nothing" "$(nonce)" "$n"
"$OPS/deploy.sh" mainnet "$GUARD" >/dev/null 2>&1 || bad "deploy mainnet"
REG=$(jq -r '.mainnet.deployments[-1].address' "$DEPLOYMENTS")
is "deployed with roles.json's guardian" "$(cast call --rpc-url "$RPC_URL" "$REG" 'guardian()(address)')" "$GUARD"
is "staging is untouched" "$(jq '.staging.deployments | length' "$DEPLOYMENTS")" 0

# --- A repository with both environments, and an origin for superseded.sh to fetch.
REPO=$WORK/repo
git init -q --bare -b main "$WORK/origin.git"
git init -q -b main "$REPO"
git -C "$REPO" remote add origin "$WORK/origin.git"
mkdir -p "$REPO/registry/staging" "$REPO/registry/mainnet/provider-os-image" "$REPO/contracts" "$REPO/.github/workflows" "$WORK/gh"
export REGISTRY_DIR=$REPO/registry GITHUB_REPOSITORY=example/trust REPO_DIR=$REPO
# gh stands in for GitHub: $WORK/prs maps a commit to its pull request.
cat >"$WORK/gh/gh" <<GH
#!/bin/bash
# gh api repos/R/commits/SHA/pulls --jq FILTER
sha=\$(echo "\$2" | cut -d/ -f5)
jq -r -s --arg s "\$sha" "[.[] | select(.sha == \\\$s) | .pr] | \$4" "$WORK/prs"
GH
chmod +x "$WORK/gh/gh"
export PATH=$WORK/gh:$PATH
touch "$WORK/prs"
# commit MSG [PR_URL]: commits everything and pushes it; with PR_URL, as merged through it.
commit() {
	git -C "$REPO" add -A && git -C "$REPO" commit -q -m "$1" && git -C "$REPO" push -q origin main
	[ -z "${2:-}" ] || jq -cn --arg s "$(git -C "$REPO" rev-parse HEAD)" --arg u "$2" \
		'{sha: $s, pr: {html_url: $u, merged_at: "2026-12-01T00:00:00Z", base: {ref: "main"}, labels: []}}' >>"$WORK/prs"
}
head_() { git -C "$REPO" rev-parse HEAD; }
echo '{"records": []}' >"$REPO/registry/staging/records.json"
commit "staging only"

# --- affected.sh: the environments a push concerns.
is "only environments with a manifest" "$("$OPS/affected.sh")" '["staging"]'
first=$(head_)
cp "$OPS/../../registry/staging/provider-os-image/dstack-0.6.5.json" "$REPO/registry/mainnet/provider-os-image/"
echo '{"records": [{"kind":"PROVIDER_OS_IMAGE","version":"dstack-0.6.5","file":"provider-os-image/dstack-0.6.5.json"}]}' >"$REPO/registry/mainnet/records.json"
commit "mainnet's first record" https://github.com/example/trust/pull/1
is "a push to mainnet's records concerns mainnet alone" "$("$OPS/affected.sh" "$first")" '["mainnet"]'
base=$(head_)
echo x >"$REPO/registry/staging/x.json" && commit "staging"
is "a push to staging's concerns staging alone" "$("$OPS/affected.sh" "$base")" '["staging"]'
is "every commit of the push counts" "$("$OPS/affected.sh" "$first")" '["mainnet","staging"]'
base=$(head_)
echo x >"$REPO/registry/README.md" && commit "docs"
is "the README concerns none" "$("$OPS/affected.sh" "$base")" '[]'
for f in registry/provenance.json contracts/deployments.json .github/workflows/registry-records.yml; do
	base=$(head_)
	echo '{}' >"$REPO/$f" && commit "$f"
	is "$f concerns both" "$("$OPS/affected.sh" "$base")" '["mainnet","staging"]'
done
is "a base that is no commit: all" "$("$OPS/affected.sh" 0000000000000000000000000000000000000000)" '["mainnet","staging"]'

# --- superseded.sh: a run that waited for its approval while main moved on.
cp "$REPO/registry/mainnet/records.json" "$WORK/keep.json"
git clone -q "$WORK/origin.git" "$WORK/waiting"
late() { REPO_DIR=$WORK/waiting "$OPS/superseded.sh" mainnet 2>/dev/null; }
is "a run at main's tip is not superseded" "$(late)" false
echo y >"$REPO/registry/staging/x.json" && commit "staging moves on"
is "nor by another environment's change" "$(late)" false
echo '{"records": []}' >"$REPO/registry/mainnet/records.json" && commit "the record is withdrawn before it was published"
is "a run whose manifest main has since changed is" "$(late)" true
git -C "$WORK/waiting" commit -q --allow-empty -m "a branch of its own"
is "a run from another branch is not compared with main" "$(late)" false
refuses "cannot fetch" env REPO_DIR="$WORK/waiting" REGISTRY_BRANCH=none "$OPS/superseded.sh" mainnet
cp "$WORK/keep.json" "$REPO/registry/mainnet/records.json" && commit "listed again" https://github.com/example/trust/pull/1

# --- The workflows.
WF=$OPS/../../.github/workflows
is "apply asks superseded.sh before it signs" "$(yq '[.jobs.apply.steps[] | select(.run == "*superseded.sh*" or .run == "*sync.sh*") | .run | test("superseded")] | @json' -o=json -I=0 "$WF/registry-records.yml" | jq -r .)" "[true,false]"
# REGISTRY_RPC_URL set for the whole repository is staging's: no job may use it for mainnet.
out=$(grep -nE '^ +RPC_URL: .*vars' "$WF"/registry-*.yml | grep -v REGISTRY_RPC_URL_MAINNET || true)
is "mainnet's endpoint has a variable of its own" "$out" ""

# --- Publishing in mainnet.
out=$("$OPS/sync.sh" mainnet apply 2>/dev/null) && grep -q "| dstack-0.6.5 |.*published now (review: https://github.com/example/trust/pull/1)" <<<"$out" &&
	ok "apply publishes mainnet's record" || bad "apply mainnet: $out"

exit $fail
