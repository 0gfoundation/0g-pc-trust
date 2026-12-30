#!/usr/bin/env bash
# mainnet_test.sh — what mainnet adds to test.sh, against a local anvil with mainnet's
# chain id: the roles roles.json holds a deployment to, publishing beside another
# environment, which environments a push concerns (affected.sh), and the hourly watch
# with its issue (watch.sh, watch-issue.sh). CI runs it; so can you, with Foundry on PATH.
set -euo pipefail
OPS=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8596}
export RPC_URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
HOME=$WORK anvil --chain-id 16661 --port "$PORT" --silent &
ANVIL=$!
trap 'kill $ANVIL; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC_URL" >/dev/null 2>&1 && break; sleep 0.2; done
# Commits and pulls below must not depend on the caller's git configuration.
export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=t@example.com

# anvil's well-known development keys
export REGISTRY_PUBLISHER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
PUB=$(cast wallet address --private-key "$REGISTRY_PUBLISHER_KEY")
GUARD_KEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
GUARD=$(cast wallet address --private-key "$GUARD_KEY")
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

# --- A repository with both environments, and an origin for watch.sh to pull.
REPO=$WORK/repo
git init -q --bare -b main "$WORK/origin.git"
git init -q -b main "$REPO"
git -C "$REPO" remote add origin "$WORK/origin.git"
mkdir -p "$REPO/registry/staging" "$REPO/registry/mainnet/provider-os-image" "$REPO/contracts" "$REPO/.github/workflows" "$WORK/gh"
export REGISTRY_DIR=$REPO/registry GITHUB_REPOSITORY=example/trust REPO_DIR=$REPO WAIT=0
# gh stands in for GitHub. Pull requests: $WORK/prs maps a commit to one. Issues: the
# one at $WORK/issue.json, if any, with its comments, one per line, in $WORK/comments.
cat >"$WORK/gh/gh" <<GH
#!/bin/bash
shift # api
method=GET path= title= body= state= jqf=
while [ \$# -gt 0 ]; do
	case "\$1" in
	-X) method=\$2; shift ;;
	--jq) jqf=\$2; shift ;;
	-f) case "\$2" in title=*) title=\${2#title=} ;; body=*) body=\${2#body=} ;; state=*) state=\${2#state=} ;; esac; [ \$method = GET ] && method=POST; shift ;;
	--paginate) ;;
	*) path=\$1 ;;
	esac
	shift
done
[ \${#body} -le 65536 ] || { echo "gh: body is too long (HTTP 422)" >&2; exit 1; }
case "\$method \$path" in
"GET "*/commits/*/pulls)
	sha=\$(echo "\$path" | cut -d/ -f5)
	jq -r -s --arg s "\$sha" "[.[] | select(.sha == \\\$s) | .pr] | \$jqf" "$WORK/prs" ;;
"GET "*/issues\?*creator=github-actions%5Bbot%5D*) if [ -s "$WORK/issue.json" ]; then jq -s . "$WORK/issue.json"; else echo '[]'; fi ;;
"GET "*/issues/7) cat "$WORK/issue.json" ;;
"GET "*/issues/7/comments*) jq -s . "$WORK/comments" ;;
"POST "*/issues) jq -n --arg t "\$title" --arg b "\$body" '{number: 7, title: \$t, body: \$b}' | tee "$WORK/issue.json" ;;
"POST "*/issues/7/comments) jq -cn --arg b "\$body" '{user: {login: "github-actions[bot]"}, body: \$b}' | tee -a "$WORK/comments" ;;
"PATCH "*/issues/7) [ "\$state" = closed ] && : >"$WORK/issue.json"; echo '{}' ;;
*) echo "unexpected gh: \$method \$path" >&2; exit 1 ;;
esac
GH
chmod +x "$WORK/gh/gh"
export PATH=$WORK/gh:$PATH
touch "$WORK/prs" "$WORK/comments"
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
[ "$(yq '.jobs.watch.steps[] | select(.id == "watch") | .timeout-minutes // 999' "$WF/registry-watch.yml")" -lt "$(yq '.jobs.watch.timeout-minutes' "$WF/registry-watch.yml")" ] &&
	ok "a watch that hangs ends before its job, so its issue is still opened" || bad "the watch step has no timeout below the job's"
# REGISTRY_RPC_URL set for the whole repository is staging's: no job may use it for mainnet.
out=$(grep -nE '^ +RPC_URL: .*vars' "$WF"/registry-*.yml | grep -v REGISTRY_RPC_URL_MAINNET || true)
is "mainnet's endpoint has a variable of its own" "$out" ""

# --- Publishing in mainnet.
out=$("$OPS/sync.sh" mainnet apply 2>/dev/null) && grep -q "| dstack-0.6.5 |.*published now (review: https://github.com/example/trust/pull/1)" <<<"$out" &&
	ok "apply publishes mainnet's record" || bad "apply mainnet: $out"

# --- watch.sh.
TRIES=1 "$OPS/watch.sh" mainnet >/dev/null 2>&1 && ok "the watch passes when registry and manifest agree" || bad "watch"
jq '.staging.deployments = []' "$DEPLOYMENTS" >"$WORK/none.json"
mv "$REPO/registry/staging" "$WORK/staging-aside"
out=$(DEPLOYMENTS="$WORK/none.json" "$OPS/watch.sh" staging) && grep -q "nothing to watch" <<<"$out" && ok "an environment not in service is skipped" || bad "skip: $out"
mv "$WORK/staging-aside" "$REPO/registry/staging"
refuses "unknown environment" "$OPS/watch.sh" devnet
# With mainnet deployed but its manifest gone, there is something to say.
mv "$REPO/registry/mainnet/records.json" "$WORK/aside.json"
refuses "no manifest at" env TRIES=1 "$OPS/watch.sh" mainnet
mv "$WORK/aside.json" "$REPO/registry/mainnet/records.json"

# A record merged and applied after the watch checked out main: the pull finds its line.
git clone -q "$WORK/origin.git" "$WORK/stale"
jq '.records += [{"kind":"GATEWAY","version":"v2","file":"v2.json"}]' "$REPO/registry/mainnet/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$REPO/registry/mainnet/records.json"
printf '{"docker_compose_file":"x"}' >"$REPO/registry/mainnet/v2.json"
commit "a second record" https://github.com/example/trust/pull/2
"$OPS/op.sh" mainnet publish 0 "0x$(sha256sum <"$REPO/registry/mainnet/v2.json" | cut -c1-64)" 0x v2 u r >/dev/null 2>&1
REGISTRY_DIR=$WORK/stale/registry TRIES=1 "$OPS/watch.sh" mainnet >/dev/null 2>&1 && ok "the watch reads main as it is now" || bad "stale checkout"

# An RPC that fails on the first attempt only is not a finding.
mkdir "$WORK/flaky"
printf '#!/bin/sh\nif [ "$1" = block-number ] && [ ! -e "%s/flaky/seen" ]; then touch "%s/flaky/seen"; exit 1; fi\nexec %s "$@"\n' "$WORK" "$WORK" "$(command -v cast)" >"$WORK/flaky/cast"
chmod +x "$WORK/flaky/cast"
PATH="$WORK/flaky:$PATH" TRIES=2 "$OPS/watch.sh" mainnet >/dev/null 2>&1 && [ -e "$WORK/flaky/seen" ] && ok "one failed attempt is tried again" || bad "flaky"

# A record published with a stolen key: found, and written to the job summary once.
"$OPS/op.sh" mainnet publish 0 "0x$(printf 'ab%.0s' {1..32})" 0x evil u r >/dev/null 2>&1
export GITHUB_STEP_SUMMARY=$WORK/summary
: >"$GITHUB_STEP_SUMMARY"
TRIES=2 "$OPS/watch.sh" mainnet >"$WORK/report" 2>/dev/null && bad "the watch passed a record nobody merged" || ok "a record nobody merged fails the watch"
grep -q "in force, but never listed" "$WORK/report" && [ ! -s "$GITHUB_STEP_SUMMARY" ] && ok "one report, of the last attempt" || bad "report: $(cat "$WORK/report")"
unset GITHUB_STEP_SUMMARY

# --- watch-issue.sh.
issue() { "$OPS/watch-issue.sh" mainnet "$1" "$2" https://example.com/run; }
is "a finding opens an issue" "$(issue failure "$WORK/report")" "opened #7"
jq -r .body "$WORK/issue.json" | grep -q "in force, but never listed" && ok "which says what was found" || bad "issue: $(cat "$WORK/issue.json")"
is "the same finding an hour later adds nothing" "$(issue failure "$WORK/report")" "#7 already says so"
{ cat "$WORK/report"; echo "| \`0x1\` | 0 | (never listed) | \`0x2\` | **in force, but never listed** |"; } >"$WORK/report2"
is "another finding is a comment" "$(issue failure "$WORK/report2")" "commented on #7"
is "said once" "$(issue failure "$WORK/report2")" "#7 already says so"
is "and so is going back to the first" "$(issue failure "$WORK/report")" "commented on #7"
# A thief who floods the registry does not silence the alert.
for i in $(seq 800); do echo "| \`0x$(printf %08x "$i")…\` | 0 | (never listed) | \`0x$(printf 'ab%.0s' {1..32})\` | **in force, but never listed: published outside this repository; the guardian revokes it** |"; done >"$WORK/flood"
is "a flood of findings is still reported" "$(issue failure "$WORK/flood" 2>&1)" "commented on #7"
tail -1 "$WORK/comments" | jq -r .body | grep -q "and 700 more" && ok "with how many were left out" || bad "flood comment"
is "a watch cut off before it wrote a report is reported" "$(issue failure "$WORK/nosuch" 2>/dev/null)" "commented on #7"
is "and the first finding again" "$(issue failure "$WORK/report")" "commented on #7"
# Someone else's comment cannot stand in for the workflow's own.
jq -cn --arg b "<!-- $(printf 'x' | sha256sum | cut -c1-16) -->" '{user: {login: "someone"}, body: $b}' >>"$WORK/comments"
is "another account's comment changes nothing" "$(issue failure "$WORK/report")" "#7 already says so"
# The guardian revokes it: the watch passes, and the issue closes.
cast send --rpc-url "$RPC_URL" --private-key "$GUARD_KEY" "$REG" 'revoke(bytes32,string)' "$(cast call --json --rpc-url "$RPC_URL" "$REG" 'recordIdAt(uint256)(bytes32)' 2 | jq -r '.[0]')" stolen >/dev/null
TRIES=1 "$OPS/watch.sh" mainnet >"$WORK/report" 2>/dev/null && ok "clear once the guardian revokes it" || bad "after revoke: $(cat "$WORK/report")"
is "a pass closes the issue" "$(issue success "$WORK/report")" "closed #7"
is "a pass with no issue does nothing" "$(issue success "$WORK/report")" ""

exit $fail
