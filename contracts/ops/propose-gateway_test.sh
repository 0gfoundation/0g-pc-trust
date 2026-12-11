#!/usr/bin/env bash
# propose-gateway_test.sh — propose-gateway.sh against a scratch clone of a scratch
# repository, with a fake gh. CI runs it (contracts.yml); so can you: needs git and jq.
set -euo pipefail
OPS=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
check() {
	local what=$1
	shift
	if "$@"; then ok "$what"; else bad "$what"; fi
}

# The fake gh: `run download` copies $FAKE_ARTIFACT into --dir, `pr create` records
# its arguments and its body.
mkdir -p "$WORK/bin"
cat >"$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
"run download")
	dir=""
	while [ $# -gt 0 ]; do [ "$1" = --dir ] && dir=$2; shift; done
	mkdir -p "$dir/app-compose-staging"
	cp "$FAKE_ARTIFACT" "$dir/app-compose-staging/app-compose.json" ;;
"pr create")
	printf '%s\n' "$@" >"$FAKE_DIR/pr.args"
	while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cp "$2" "$FAKE_DIR/pr.body"; shift; done ;;
*) echo "fake gh: unexpected: $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$WORK/bin/gh"
export PATH=$WORK/bin:$PATH FAKE_DIR=$WORK
# Not the user's git config: only what the test sets.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t

MANIFEST_TEXT='{
  "records": [
    {"kind": "OS_IMAGE", "version": "dstack-0.6.5", "file": "os-image/dstack-0.6.5.json"},
    {"kind": "GATEWAY", "version": "release-1", "file": "gateway/release-1.json"},
    {"kind": "PROVIDER_COMPOSE", "version": "p-1", "file": "provider/p-1.json", "provider": "0x01"}
  ]
}'
compose() { printf '{"allowed_envs":["DOMAIN","%s"],"docker_compose_file":"services: {}\\n"}' "$1"; }

# fresh: an origin with main holding the manifest above, and a clone of it in $R.
fresh() {
	rm -rf "$WORK/origin" "$WORK/r"
	git init -q --bare -b main "$WORK/origin"
	git init -q -b main "$WORK/r"
	R=$WORK/r
	mkdir -p "$R/registry/staging/gateway" "$R/registry/staging/os-image" "$R/registry/staging/provider"
	printf '%s\n' "$MANIFEST_TEXT" >"$R/registry/staging/records.json"
	compose A >"$R/registry/staging/gateway/release-1.json"
	echo '{}' >"$R/registry/staging/os-image/dstack-0.6.5.json"
	echo '{}' >"$R/registry/staging/provider/p-1.json"
	git -C "$R" add -A
	git -C "$R" commit -qm init
	git -C "$R" remote add origin "$WORK/origin"
	git -C "$R" push -q origin main
	rm -f "$WORK/pr.args"
}
RC=0 OUT=""
propose() { RC=0; OUT=$(cd "$R" && "$OPS/propose-gateway.sh" "$@" 2>&1) || RC=$?; }
manifest() { cat "$R/registry/staging/records.json"; }

fresh
compose B >"$WORK/b.json"
B12=$(sha256sum "$WORK/b.json" | cut -c1-12)
propose --env staging --version release-2 --file "$WORK/b.json" --no-pr
check "--no-pr adds the file, named by the release and the hash" cmp -s "$WORK/b.json" "$R/registry/staging/gateway/release-2-$B12.json"
check "…and its line, after the last GATEWAY line" \
	[ "$(manifest | sed -n 5p)" = '    {"kind": "GATEWAY", "version": "release-2", "file": "gateway/release-2-'"$B12"'.json"},' ]
check "…as a one-line diff" [ "$(git -C "$R" diff --numstat -- registry/staging/records.json | cut -f1,2)" = $'1\t0' ]
check "…keeping the manifest valid" [ "$(jq '.records | length' "$R/registry/staging/records.json")" = 4 ]
check "…and says the compose hash" grep -q "compose hash $(sha256sum "$WORK/b.json" | cut -d' ' -f1)" <<<"$OUT"

git -C "$R" add -A && git -C "$R" commit -qm b
propose --env staging --version release-2 --file "$WORK/b.json" --no-pr
check "an app-compose already listed is nothing to do" grep -q "already a record in registry/staging/records.json: release-2" <<<"$OUT"
check "…and changes nothing" [ -z "$(git -C "$R" status --porcelain)" ]

compose C >"$WORK/c.json"
propose --env staging --version release-2 --file "$WORK/c.json" --no-pr
C12=$(sha256sum "$WORK/c.json" | cut -c1-12)
check "the same release with another compose gets its own file" \
	cmp -s "$WORK/c.json" "$R/registry/staging/gateway/release-2-$C12.json"
check "…beside the first" [ "$(jq '[.records[] | select(.version == "release-2")] | length' "$R/registry/staging/records.json")" = 2 ]
compose D >"$WORK/d.json"
printf 'other' >"$R/registry/staging/gateway/release-3-$(sha256sum "$WORK/d.json" | cut -c1-12).json"
propose --env staging --version release-3 --file "$WORK/d.json" --no-pr
check "refuses a file of that name with other content" grep -q "exists with other content" <<<"$OUT"

fresh
printf '{\n  "records": [\n    {"kind": "GATEWAY", "version": "release-1", "file": "gateway/release-1.json"}\n  ]\n}\n' \
	>"$R/registry/staging/records.json"
git -C "$R" commit -qam last
propose --env staging --version release-2 --file "$WORK/b.json" --no-pr
check "after a GATEWAY line that is the last, a comma goes on it" \
	[ "$(manifest | sed -n 3,4p)" = '    {"kind": "GATEWAY", "version": "release-1", "file": "gateway/release-1.json"},
    {"kind": "GATEWAY", "version": "release-2", "file": "gateway/release-2-'"$B12"'.json"}' ]

fresh
echo '{"x": 1}' >"$WORK/x.json"
propose --env staging --version release-2 --file "$WORK/x.json" --no-pr
check "refuses what is not an app-compose" [ "$RC" = 1 ] && grep -q "not an app-compose.json" <<<"$OUT"
propose --env devnet --version release-2 --file "$WORK/b.json" --no-pr
check "refuses an unknown environment" grep -q "staging or mainnet" <<<"$OUT"
propose --env staging --version 'release"2' --file "$WORK/b.json" --no-pr
check "refuses a version that is not a tag" grep -q "must be a release tag" <<<"$OUT"
propose --env staging --version release-2 --no-pr
check "needs --file or --from-run" grep -q "one of --file and --from-run" <<<"$OUT"
check "…and changed nothing" [ -z "$(git -C "$R" status --porcelain)" ]

# The pull request: a branch from main with the file and the line, pushed, opened.
fresh
git -C "$R" switch -q -c elsewhere
FAKE_ARTIFACT=$WORK/b.json propose --env staging --version release-2 \
	--from-run https://github.com/0gfoundation/0g-pc-e2ee/actions/runs/42/job/7 --assignee someone
BR=gateway-record/staging/release-2-$B12
check "--from-run opens a pull request" [ "$RC" = 0 ] && [ -f "$WORK/pr.args" ]
check "…from a branch pushed to origin" [ -n "$(git -C "$WORK/origin" rev-parse -q --verify "refs/heads/$BR")" ]
check "…holding the file and the line, on main" [ "$(git -C "$WORK/origin" diff --name-only main "$BR" | tr '\n' ' ')" = "registry/staging/gateway/release-2-$B12.json registry/staging/records.json " ]
check "…assigned" grep -qx someone "$WORK/pr.args"
check "…naming the run" grep -q "actions/runs/42" <<<"$(git -C "$WORK/origin" log -1 --format=%B "$BR")"
check "…its body naming the pre-launch scripts, none here" grep -qF '| pre-launch script | none (`gateway/release-1.json`: none) |' "$WORK/pr.body"
check "…and what differs from the newest GATEWAY record" grep -qF '   - `allowed_envs`: +`B` -`A`' "$WORK/pr.body"
propose --env staging --version release-2 --file "$WORK/b.json"
check "a branch that exists already is nothing to do" grep -q "already exists on origin" <<<"$OUT"

fresh
git -C "$R" switch -q -c elsewhere
compose A >"$WORK/a.json"
propose --env staging --version release-1 --file "$WORK/a.json"
check "a compose main already lists opens nothing" [ ! -f "$WORK/pr.args" ] && grep -q "already a record" <<<"$OUT"
check "…and returns to the branch it was on" [ "$(git -C "$R" branch --show-current)" = elsewhere ]
check "…deleting the one it made" [ -z "$(git -C "$R" branch --list 'gateway-record/*')" ]

# What the reviewer is shown besides the compose: the pre-launch script, and every
# other field that differs from the newest GATEWAY record.
fresh
jq -c '. + {pre_launch_script: "#!/bin/bash\necho Running Phala Cloud Pre-Launch Script v0.0.21\n", secure_time: false}' \
	"$R/registry/staging/gateway/release-1.json" >"$WORK/a1.json"
cp "$WORK/a1.json" "$R/registry/staging/gateway/release-1.json"
git -C "$R" commit -qam pre && git -C "$R" push -q origin main
jq -c '.pre_launch_script |= sub("v0.0.21"; "v0.0.22") | .secure_time = true | .allowed_envs = ["X", "DOMAIN"]' "$WORK/a1.json" >"$WORK/e.json"
propose --env staging --version release-2 --file "$WORK/e.json"
OLDSH=$(jq -j .pre_launch_script "$WORK/a1.json" | sha256sum | cut -d' ' -f1)
NEWSH=$(jq -j .pre_launch_script "$WORK/e.json" | sha256sum | cut -d' ' -f1)
check "the body names both pre-launch scripts by version and hash" \
	grep -qF "| pre-launch script | v0.0.22, sha256 $NEWSH (\`gateway/release-1.json\`: v0.0.21, sha256 $OLDSH) |" "$WORK/pr.body"
check "…lists the other script" grep -qF '   - `pre_launch_script`: another script (above)' "$WORK/pr.body"
check "…with the diff to read it" grep -qF 'diff <(jq -j .pre_launch_script registry/staging/gateway/release-1.json)' "$WORK/pr.body"
check "…any other field that changed" grep -qF '   - `secure_time`: `false` → `true`' "$WORK/pr.body"
check "…and the keys, moved in order" grep -qF '   - `allowed_envs`: +`X` -`A`' "$WORK/pr.body"
fresh
cp "$WORK/b.json" "$WORK/same.json"
jq -c '.allowed_envs = ["A", "DOMAIN"]' "$R/registry/staging/gateway/release-1.json" >"$WORK/moved.json"
propose --env staging --version release-2 --file "$WORK/moved.json"
check "keys only reordered are said to be" grep -qF '   - `allowed_envs`: the same keys in another order' "$WORK/pr.body"

fresh
echo dirty >"$R/stray"
propose --env staging --version release-2 --file "$WORK/b.json"
check "refuses a working tree that is not clean" grep -q "not clean" <<<"$OUT"

[ "$fail" = 0 ] && echo "all passed" || exit 1
