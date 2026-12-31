#!/usr/bin/env bash
# test.sh — runs deploy.sh, op.sh and sync.sh against a local anvil (chain id 16602) on a copy
# of deployments.json: every refusal, then a deployment, publications, a retirement,
# a deployment that fails after sending and its recovery, and a replacement. CI runs
# it; so can you, with Foundry and yq (github.com/mikefarah/yq) on PATH.
set -euo pipefail
OPS=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8595}
export RPC_URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
# anvil keeps state under $HOME/.foundry/anvil/tmp and leaves it when killed (about 2 GB
# a run here): give it this run's directory, which the trap removes.
HOME=$WORK anvil --chain-id 16602 --port "$PORT" --silent &
ANVIL=$!
trap 'kill $ANVIL; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC_URL" >/dev/null 2>&1 && break; sleep 0.2; done

export DEPLOYMENTS=$WORK/deployments.json
# The real file's environments, with no deployments: the test deploys its own, and
# must not depend on what has been deployed for real.
jq --indent 2 'map_values(.deployments = [])' "$OPS/../deployments.json" >"$DEPLOYMENTS"
# anvil's well-known development keys
export REGISTRY_PUBLISHER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
PUB=$(cast wallet address --private-key "$REGISTRY_PUBLISHER_KEY")
GUARD=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
DIGEST=0x$(printf 'ab%.0s' {1..32})

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
# refuses MSG CMD...: the command fails, saying MSG.
refuses() {
	local want=$1 out
	shift
	if out=$("$@" 2>&1); then bad "accepted: $* ($want)"; elif grep -qF -- "$want" <<<"$out"; then ok "refused: $want"; else bad "refused for another reason: $*: $out"; fi
}
nonce() { cast nonce --rpc-url "$RPC_URL" "$PUB"; }

refuses "serves chain 16602, but mainnet is on chain 16661" "$OPS/deploy.sh" mainnet "$GUARD"
refuses "unknown environment" "$OPS/deploy.sh" devnet "$GUARD"
refuses "unknown environment" "$OPS/deploy.sh" testnet "$GUARD"
refuses "is not an address" "$OPS/deploy.sh" staging 0x1234
refuses "must not be the publisher" "$OPS/deploy.sh" staging "$PUB"
refuses "has no deployment yet" "$OPS/op.sh" staging publish 0 "$DIGEST" 0x v u r
jq '.staging.chainId = 16661' "$DEPLOYMENTS" >"$WORK/wrong.json"
refuses "serves chain 16602, but staging is on chain 16661" env DEPLOYMENTS="$WORK/wrong.json" "$OPS/deploy.sh" staging "$GUARD"
refuses "REGISTRY_PUBLISHER_KEY is not set" env REGISTRY_PUBLISHER_KEY= "$OPS/deploy.sh" staging "$GUARD"

# Deploy, above block 10000 as on Galileo: cast prints such numbers as "23834 [2.383e4]".
cast rpc --rpc-url "$RPC_URL" anvil_mine 0x2710 >/dev/null
"$OPS/deploy.sh" staging "$GUARD" >/dev/null
REG=$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")
FROM=$(jq -r '.staging.deployments[-1].fromBlock' "$DEPLOYMENTS")
[ "$FROM" -gt 10000 ] && [ "$(cast call --json --rpc-url "$RPC_URL" "$REG" 'deployedAt()(uint64)' | jq -r '.[0]')" = "$FROM" ] &&
	ok "deployments.json records deployedAt ($FROM)" || bad "fromBlock $FROM"
[ "$(jq '.mainnet.deployments | length' "$DEPLOYMENTS")" = 0 ] && ok "other environments untouched" || bad "mainnet changed"
refuses "already has a deployment" "$OPS/deploy.sh" staging "$GUARD"

# Publish, then publish again: no second transaction.
refuses "is not 0-255" "$OPS/op.sh" staging publish 256 "$DIGEST" 0x v u r
refuses "is not 0x and 64 hex digits" "$OPS/op.sh" staging publish 0 0xabcd 0x v u r
refuses "is not 0x-prefixed hex" "$OPS/op.sh" staging publish 0 "$DIGEST" 0x1 v u r
refuses "must not contain a quote" "$OPS/op.sh" staging publish 0 "$DIGEST" 0x 'v"1' u r
out=$("$OPS/op.sh" staging publish 0 "$DIGEST" 0x "v1, with a comma" https://example.com/a https://example.com/r)
ID=$(grep -o '0x[0-9a-f]\{64\}' <<<"$out" | head -1)
WANT=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "$DIGEST" "$(cast keccak 0x)")")
[ "$ID" = "$WANT" ] && ok "record id is keccak256(abi.encode(kind, platform, digest, keccak256(scope)))" || bad "id $ID, want $WANT"
n=$(nonce)
out=$("$OPS/op.sh" staging publish 0 "$DIGEST" 0x v1 u r)
grep -q "already published" <<<"$out" && [ "$(nonce)" = "$n" ] && ok "republishing sends nothing" || bad "republish: $out"

# An RPC that says the sending failed although the transaction went out, then answers
# the receipt query with null (Galileo's public RPC, on a transaction it has just
# mined): the record is published, and the publish succeeds.
mkdir "$WORK/flaky"
cat >"$WORK/flaky/cast" <<EOF
#!/usr/bin/env bash
case "\$1" in
publish)
	"$(command -v cast)" "\$@" >/dev/null 2>&1
	echo "Error: server returned a null response when a non-null response was expected" >&2
	exit 1 ;;
receipt)
	if [ ! -e "$WORK/flaky/seen" ]; then
		touch "$WORK/flaky/seen"
		echo "Error: server returned a null response when a non-null response was expected" >&2
		exit 1
	fi ;;
esac
exec "$(command -v cast)" "\$@"
EOF
chmod +x "$WORK/flaky/cast"
FLAKY=0x$(printf 'cd%.0s' {1..32})
out=$(PATH="$WORK/flaky:$PATH" "$OPS/op.sh" staging publish 0 "$FLAKY" 0x flaky u r 2>&1) &&
	[ -e "$WORK/flaky/seen" ] && grep -q "waiting for it anyway" <<<"$out" &&
	cast call --rpc-url "$RPC_URL" "$REG" 'getRecord(bytes32)' "$(sed -n 's/^published record `\(0x[0-9a-f]\{64\}\)`.*/\1/p' <<<"$out")" >/dev/null 2>&1 &&
	ok "a transaction the RPC misreports is waited for by its hash" || bad "flaky RPC: $out"

# Retire.
refuses "is not in staging" "$OPS/op.sh" staging retire "0x$(printf '00%.0s' {1..32})"
"$OPS/op.sh" staging retire "$ID" >/dev/null
RET=$(cast call --json --rpc-url "$RPC_URL" "$REG" 'getRecord(bytes32)((uint8,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64))' "$ID" | jq '.[0][5]')
[ "$RET" != 0 ] && ok "retired at block $RET" || bad "not retired"
refuses "transaction failed" "$OPS/op.sh" staging retire "$ID"

# A deployment that fails after sending (here: the receipt cannot be read) records
# nothing, names the contract and says not to rerun; ADOPT then records it.
mkdir "$WORK/bin"
REAL_CAST=$(command -v cast)
printf '#!/bin/sh\n[ "$1" = receipt ] && exit 1\nexec %s "$@"\n' "$REAL_CAST" >"$WORK/bin/cast"
chmod +x "$WORK/bin/cast"
before=$(cat "$DEPLOYMENTS")
out=$(REPLACE=1 PATH="$WORK/bin:$PATH" "$OPS/deploy.sh" staging "$GUARD" 2>&1) && bad "a failed receipt read was accepted"
LOST=$(grep -o 'ADOPT=0x[0-9a-fA-F]\{40\}' <<<"$out" | cut -d= -f2)
grep -q "do not rerun" <<<"$out" && [ -n "$LOST" ] && [ "$(cast code --rpc-url "$RPC_URL" "$LOST")" != 0x ] &&
	ok "a failure after sending names the deployed contract ($LOST)" || bad "after a failed deployment: $out"
[ "$(cat "$DEPLOYMENTS")" = "$before" ] && ok "a failed deployment records nothing" || bad "deployments.json changed"
refuses "already has a deployment" env ADOPT="$LOST" "$OPS/deploy.sh" staging "$GUARD"
n=$(nonce)
REPLACE=1 ADOPT="$LOST" "$OPS/deploy.sh" staging "$GUARD" >/dev/null
[ "$(nonce)" = "$n" ] && ok "adopting sends nothing" || bad "adopt sent a transaction"
jq -e --arg a "$REG" --arg l "$LOST" '.staging.deployments | length == 2 and .[0].address == $a and .[1].address == $l and .[0].toBlock == .[1].fromBlock and .[1].toBlock == null' "$DEPLOYMENTS" >/dev/null &&
	ok "adopting replaces like a deployment" || bad "after adopt: $(jq -c .staging "$DEPLOYMENTS")"
refuses "is already recorded" env REPLACE=1 ADOPT="$LOST" "$OPS/deploy.sh" staging "$GUARD"

# Only a PCRegistry the signer created, with the given roles, can be adopted. Tried
# against a copy where staging has no deployment yet.
jq '.staging.deployments = []' "$DEPLOYMENTS" >"$WORK/empty.json"
# Each address is checked: an empty ADOPT would deploy instead.
addr() { [[ "$1" =~ ^0x[0-9a-fA-F]{40}$ ]] && echo "$1" || { echo "FAIL could not create a contract to adopt" >&2; exit 1; }; }
create() { addr "$(forge create --root "$OPS/.." --broadcast --json --rpc-url "$RPC_URL" --private-key "$1" src/PCRegistry.sol:PCRegistry --constructor-args "$2" "$3" | jq -r .deployedTo)"; }
OTHER_KEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d # anvil's second key
refuses "was not created by" env DEPLOYMENTS="$WORK/empty.json" ADOPT="$GUARD" "$OPS/deploy.sh" staging "$GUARD"
A=$(create "$OTHER_KEY" "$PUB" "$GUARD")
refuses "was not created by" env DEPLOYMENTS="$WORK/empty.json" ADOPT="$A" "$OPS/deploy.sh" staging "$GUARD"
A=$(create "$REGISTRY_PUBLISHER_KEY" "$PUB" "$PUB")
refuses "deployed guardian is" env DEPLOYMENTS="$WORK/empty.json" ADOPT="$A" "$OPS/deploy.sh" staging "$GUARD"
# PCRegistry's runtime code with its last byte changed, installed as is.
A=$(create "$REGISTRY_PUBLISHER_KEY" "$PUB" "$GUARD")
cast rpc --rpc-url "$RPC_URL" anvil_mine 1 >/dev/null
jq '.staging.deployments = [{address: "0x0000000000000000000000000000000000000001", fromBlock: 99999999, toBlock: null}]' "$DEPLOYMENTS" >"$WORK/later.json"
refuses "not after the current deployment" env DEPLOYMENTS="$WORK/later.json" REPLACE=1 ADOPT="$A" "$OPS/deploy.sh" staging "$GUARD"
RUNTIME=$(forge inspect --root "$OPS/.." PCRegistry deployedBytecode)
RUNTIME=${RUNTIME%??}$([ "${RUNTIME: -2}" = 00 ] && echo 01 || echo 00)
LEN=$(printf '%04x' $(((${#RUNTIME} - 2) / 2)))
ALTERED=$(addr "$(cast send --json --rpc-url "$RPC_URL" --private-key "$REGISTRY_PUBLISHER_KEY" --create "0x61${LEN}80600c6000396000f3${RUNTIME#0x}" | jq -r .contractAddress)")
refuses "is not this repository's PCRegistry" env DEPLOYMENTS="$WORK/empty.json" ADOPT="$ALTERED" "$OPS/deploy.sh" staging "$GUARD"
[ "$(jq '.staging.deployments | length' "$WORK/empty.json")" = 0 ] && ok "no refused adoption recorded anything" || bad "a refused adoption was recorded"

# Replace: the old deployment ends where the new one starts.
REPLACE=1 "$OPS/deploy.sh" staging "$GUARD" >/dev/null
jq -e --arg l "$LOST" '.staging.deployments | length == 3 and .[1].address == $l and .[1].toBlock == .[2].fromBlock and .[2].toBlock == null' "$DEPLOYMENTS" >/dev/null &&
	ok "replacement closes the previous deployment" || bad "after replace: $(jq -c .staging "$DEPLOYMENTS")"

# --- sync.sh: registry/ENV/records.json, against the staging deployment above.
REPO=$WORK/repo
SD=$REPO/registry/staging
mkdir -p "$SD/os-image" "$SD/gateway" "$WORK/gh"
git -C "$REPO" init -q -b main
git -C "$REPO" config user.email t@example.com
git -C "$REPO" config user.name test
git -C "$REPO" commit -q --allow-empty -m "initial"
export REGISTRY_DIR=$REPO/registry GITHUB_REPOSITORY=example/trust
# gh stands in for GitHub:
#   gh api repos/R/commits/SHA/pulls --jq FILTER   FILTER over the pull requests $WORK/prs
#                                                  maps SHA to, as GitHub returns them
#   gh api repos/R/compare/BRANCH...SHA            "behind" if SHA is in $WORK/onmain
#   gh attestation verify oci://NAME@DIGEST ...    $WORK/att/DIGEST.json, as gh prints
#                                                  a verified attestation, if there is one
touch "$WORK/prs" "$WORK/onmain"
mkdir "$WORK/att"
cat >"$WORK/gh/gh" <<GH
#!/bin/bash
case "\$1 \$2" in
"attestation verify")
	d=\${3##*@}
	[ -f "$WORK/att/\$d.json" ] || { echo "Error: no attestations found for \$d" >&2; exit 1; }
	cat "$WORK/att/\$d.json" ;;
api\ repos/*/compare/*)
	if grep -qx "\${2##*...}" "$WORK/onmain"; then echo behind; else echo diverged; fi ;;
*)
	sha=\$(echo "\$2" | cut -d/ -f5)
	jq -r -s --arg s "\$sha" "[.[] | select(.sha == \\\$s) | .pr] | \$4" "$WORK/prs" ;;
esac
GH
chmod +x "$WORK/gh/gh"
export PATH=$WORK/gh:$PATH
# commit MSG [PR_URL [LABELS]]: commits everything; with PR_URL, as if merged through
# that pull request, carrying LABELS (comma-separated).
commit() {
	git -C "$REPO" add -A && git -C "$REPO" commit -q -m "$1"
	[ -z "${2:-}" ] || jq -cn --arg s "$(git -C "$REPO" rev-parse HEAD)" --arg u "$2" --arg l "${3:-}" \
		'{sha: $s, pr: {html_url: $u, merged_at: "2026-12-01T00:00:00Z", base: {ref: "main"}, labels: ($l | split(",") | map(select(. != "") | {name: .}))}}' >>"$WORK/prs"
}
sync() { "$OPS/sync.sh" staging "$@"; }
manifest() { jq -n --argjson r "$1" '{records: $r}' >"$SD/records.json"; }
# The real build provenance policy. gw V [EXTRA]: an app-compose.json for gateway
# version V whose one image is a third party's (pinned, no provenance to check); EXTRA
# adds JSON members.
cp "$OPS/../../registry/provenance.json" "$REPO/registry/"
Z64=$(printf '0%.0s' {1..64})
gw() { printf '{"name":"gateway","v":%s%s,"docker_compose_file":"services:\\n  ingress:\\n    image: example.org/ingress@sha256:%s\\n"}' "$1" "${2:-}" "$Z64"; }
pub_events() { cast logs --json --rpc-url "$RPC_URL" --address "$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")" --from-block 0 'Published(bytes32 indexed,uint8 indexed,bytes32 indexed,bytes32,bytes,uint64,(string,string,string))'; }

# dstack-0.6.5 as staging runs it: its digest is known independently (e2ee's allowlist
# and the quote, SHA-256(MRTD || RTMR1 || RTMR2)).
cat >"$SD/os-image/dstack-0.6.5.json" <<'J'
{"mrtd": "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
 "rtmr1": "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
 "rtmr2": "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b"}
J
gw 1 >"$SD/gateway/v1.json"
GW1=0x$(sha256sum <"$SD/gateway/v1.json" | cut -c1-64)
manifest '[{"kind":"OS_IMAGE","version":"dstack-0.6.5","file":"os-image/dstack-0.6.5.json"},{"kind":"GATEWAY","version":"v1","file":"gateway/v1.json"}]'

out=$(sync check)
grep -q 0x8c79554388166a9b2484a13ea4ccce08a81854a0993dc27b5c3b6adcfacc9d34 <<<"$out" && grep -q "$GW1" <<<"$out" && [ "$(grep -c "to publish" <<<"$out")" = 2 ] &&
	ok "check: digests from the files, both to publish" || bad "check: $out"
refuses "REGISTRY_PUBLISHER_KEY is not set" env REGISTRY_PUBLISHER_KEY= "$OPS/sync.sh" staging apply
env REGISTRY_PUBLISHER_KEY= "$OPS/sync.sh" staging check >/dev/null && ok "check needs no key" || bad "check wanted a key"

# Committed outside a pull request: nothing is published.
commit "direct"
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "nothing published without a pull request" || bad "published without a pull request"

# The same files, added through a pull request instead.
git -C "$REPO" reset -q HEAD~1
commit "via PR 1" https://github.com/example/trust/pull/1
ADDED=$(git -C "$REPO" rev-parse HEAD)
# A publisher that cannot pay for both: nothing is sent, rather than one of the two.
balance() { cast rpc --rpc-url "$RPC_URL" anvil_setBalance "$PUB" "$1" >/dev/null; }
balance 0x5af3107a4000 # 0.0001
n=$(nonce)
refuses "holds 0.0001 0G; publishing 2 and retiring 0 record(s) at most" sync apply
[ "$(nonce)" = "$n" ] && ok "a publisher short of gas sends nothing" || bad "sent with too little to finish"
balance 0x21e19e0c9bab2400000 # 10000
out=$(sync apply 2>/dev/null)
grep -q "Publisher \`$PUB\`: 10000 0G; this run needs at most about" <<<"$out" && ok "apply states the balance and what it may need" || bad "no balance line: $out"
[ "$(grep -c "published now (review: https://github.com/example/trust/pull/1)" <<<"$out")" = 2 ] && ok "apply publishes both" || bad "apply: $out"
INFO=$(cast abi-decode 'f()(bytes32,bytes,uint64,(string,string,string))' "$(pub_events | jq -r '.[-1].data')" | tail -1)
[ "$INFO" = "(\"v1\", \"https://github.com/example/trust/blob/$ADDED/registry/staging/gateway/v1.json\", \"https://github.com/example/trust/pull/1\")" ] &&
	ok "Info: version, the file at the commit that added it, the pull request" || bad "Info: $INFO"
n=$(nonce)
out=$(sync apply 2>/dev/null)
[ "$(nonce)" = "$n" ] && [ "$(grep -c "published, effective from block" <<<"$out")" = 2 ] && ok "apply again sends nothing" || bad "second apply: $out"

# A line deleted on main directly retires nothing: a retired record is never approved
# again, and an OS image cannot even come back with other bytes.
manifest '[{"kind":"GATEWAY","version":"v1","file":"gateway/v1.json"}]'
commit "direct: delete the OS image's line"
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "a line deleted outside a pull request retires nothing" || bad "retired on a direct deletion"
git -C "$REPO" reset -q --hard HEAD~1

# A merged record's file is what was reviewed: changed in place, refused.
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
sbase() { BASE=$BASE_SHA sync check; }
printf '%s ' "$(gw 1)" >"$SD/gateway/v1.json"
refuses "changed; a merged record's file is what was reviewed" sbase
git -C "$REPO" checkout -q -- registry

V1=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "$GW1" "$(cast keccak 0x)")")
ret_of() { cast call --json --rpc-url "$RPC_URL" "$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")" 'getRecord(bytes32)((uint8,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64))' "$1" | jq -r '.[0][5]'; }

# Replacing a version in one pull request is refused: the fleet may not run the new
# one yet. The new version comes first; the old one is retired in a later pull request.
rm "$SD/gateway/v1.json"
gw 2 >"$SD/gateway/v2.json"
manifest '[{"kind":"OS_IMAGE","version":"dstack-0.6.5","file":"os-image/dstack-0.6.5.json"},{"kind":"GATEWAY","version":"v2","file":"gateway/v2.json"}]'
refuses "retired by the pull request that adds v2, of the same kind" env PR_LABELS=registry-retire BASE="$BASE_SHA" "$OPS/sync.sh" staging check
# Merged anyway (check bypassed): apply publishes v2 and holds v1.
commit "replace v1 by v2" https://github.com/example/trust/pull/20 registry-retire
n=$(nonce)
refuses "held beside its replacement (v2, published in this same run)" sync apply
[ "$(( $(nonce) - n ))" = 1 ] && [ "$(ret_of "$V1")" = 0 ] && ok "apply publishes the new version and holds the old one beside it" || bad "same-run replace"
git -C "$REPO" reset -q --hard HEAD~1

# First pull request: v2 alongside v1.
gw 2 >"$SD/gateway/v2.json"
manifest '[{"kind":"OS_IMAGE","version":"dstack-0.6.5","file":"os-image/dstack-0.6.5.json"},{"kind":"GATEWAY","version":"v1","file":"gateway/v1.json"},{"kind":"GATEWAY","version":"v2","file":"gateway/v2.json"}]'
# (v2 is already on chain: the held run above published it.)
out=$(sbase) && grep -q "| v2 |" <<<"$out" && ! grep -q "retire" <<<"$out" && ok "a new version beside the old needs no label" || bad "add v2: $out"
commit "add v2" https://github.com/example/trust/pull/2
sync apply >/dev/null 2>&1 || bad "apply add v2"
# Second pull request, after the rollback window: delete v1's line (and file).
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
rm "$SD/gateway/v1.json"
manifest '[{"kind":"OS_IMAGE","version":"dstack-0.6.5","file":"os-image/dstack-0.6.5.json"},{"kind":"GATEWAY","version":"v2","file":"gateway/v2.json"}]'
refuses "has no registry-retire label" sbase
out=$(PR_LABELS=other,registry-retire sbase)
grep -q '| v1 (gateway/v1.json) |.*| \*\*to retire\*\* |' <<<"$out" && grep -q "would retire 1 record(s) in force" <<<"$out" &&
	ok "check names what a deleted line retires, and passes with the label" || bad "retire v1: $out"
# Merged without the label: nothing is retired.
commit "retire v1" https://github.com/example/trust/pull/8
n=$(nonce)
refuses 'which has no `registry-retire` label: not retired' sync apply
[ "$(nonce)" = "$n" ] && [ "$(ret_of "$V1")" = 0 ] && ok "unlabelled: nothing retired" || bad "unlabelled retire"
# Meanwhile an unrelated pull request is not asked for the label: it deleted nothing.
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
echo notes >"$SD/NOTES.md"
out=$(sbase) && grep -q '| v1 (gateway/v1.json) |.*| awaiting apply: the line was deleted on main by' <<<"$out" && ! grep -q "would retire" <<<"$out" &&
	ok "an unrelated pull request passes while an earlier deletion awaits its label" || bad "unrelated PR: $out"
rm "$SD/NOTES.md"
# Labelling the merged pull request and rerunning retires it.
jq -c 'if .pr.html_url == "https://github.com/example/trust/pull/8" then .pr.labels = [{name: "registry-retire"}] else . end' "$WORK/prs" >"$WORK/prs.new" && mv "$WORK/prs.new" "$WORK/prs"
out=$(sync apply 2>/dev/null)
grep -q '| v1 (gateway/v1.json) |.*| retired now (line deleted by https://github.com/example/trust/pull/8) |' <<<"$out" && [ "$(ret_of "$V1")" != 0 ] &&
	ok "labelled: apply retires the deleted line's record" || bad "apply retire: $out"
n=$(nonce)
sync apply >/dev/null 2>&1 && [ "$(nonce)" = "$n" ] && ok "apply again retires nothing" || bad "second apply after retire"
# A retired record is never approved again: putting the line back is refused.
git -C "$REPO" show "HEAD~1:registry/staging/gateway/v1.json" >"$SD/gateway/v1.json"
jq '.records += [{"kind":"GATEWAY","version":"v1","file":"gateway/v1.json"}]' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
refuses "a record is never approved again; delete its line" sync check
rm "$SD/gateway/v1.json"
git -C "$REPO" checkout -q -- registry

# Malformed manifests.
cp "$SD/records.json" "$WORK/good.json"
for c in 'unknown kind|.records[0].kind = "OTHER"' \
	'only PROVIDER_COMPOSE records have a provider|.records[1].provider = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"' \
	'needs a provider address|.records[1].kind = "PROVIDER_COMPOSE"' \
	'is not a path inside|.records[0].file = "../staging/os-image/dstack-0.6.5.json"' \
	'no file|.records[0].file = "os-image/none.json"' \
	'the same record as record|.records += [.records[1] | .version = "again"]' \
	'a field other than|.records[0].note = "x"' \
	'a field other than|.records[0].retired = true'; do
	jq "${c#*|}" "$WORK/good.json" >"$SD/records.json"
	want=${c%%|*}
	[ "$want" = "unknown kind" ] && want="is not GATEWAY, OS_IMAGE, PROVIDER_COMPOSE, PROVIDER_OS_IMAGE, PROVIDER_TEETLS_COMPOSE or PROVIDER_TOOL_COMPOSE"
	refuses "$want" sync check
done
cp "$WORK/good.json" "$SD/records.json"
jq '.mrtd = "83BAF0"' "$SD/os-image/dstack-0.6.5.json" >"$WORK/os.json" && cp "$WORK/os.json" "$SD/os-image/dstack-0.6.5.json"
refuses "must each be 96 lowercase hex digits" sync check
git -C "$REPO" checkout -q -- registry

# A symlink keeps its own text while what it points to changes: refused.
ln -s v2.json "$SD/gateway/link.json"
jq '.records += [{"kind":"GATEWAY","version":"link","file":"gateway/link.json"}]' "$WORK/good.json" >"$SD/records.json"
refuses "must be a regular file, not a symlink" sync check
rm "$SD/gateway/link.json"
mkdir "$WORK/elsewhere" && cp "$SD/gateway/v2.json" "$WORK/elsewhere/" && ln -s "$WORK/elsewhere" "$SD/linked"
jq '.records += [{"kind":"GATEWAY","version":"link","file":"linked/v2.json"}]' "$WORK/good.json" >"$SD/records.json"
refuses "not a symlink or under one" sync check
rm "$SD/linked"
git -C "$REPO" checkout -q -- registry

# Pushed to main directly, a record that reuses a reviewed file under another kind is
# refused: what was reviewed is the record, not only the file.
jq --arg p "$GUARD" '.records += [{"kind":"PROVIDER_COMPOSE","version":"p","file":"gateway/v2.json","provider":$p}]' "$WORK/good.json" >"$SD/records.json"
commit "direct: reuse a reviewed file"
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "a reviewed file under a direct-pushed record is not published" || bad "published a direct-pushed record"
git -C "$REPO" reset -q --hard HEAD~1

# Pushed to main directly, a change to a merged file is refused, though its record is merged.
gw 2 ',"x":1' >"$SD/gateway/v2.json"
commit "direct: change a merged file"
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "a direct change to a merged file is not published, nor anything retired" || bad "acted on a direct file change"
git -C "$REPO" reset -q --hard HEAD~1

# Two records may share a file (one compose, two providers); later pull requests that
# add records, even in front of them, still pass check.
jq --arg a "$GUARD" --arg b "$PUB" '.records += [{"kind":"PROVIDER_COMPOSE","version":"p1","file":"gateway/v2.json","provider":$a},{"kind":"PROVIDER_COMPOSE","version":"p1","file":"gateway/v2.json","provider":$b}]' "$WORK/good.json" >"$SD/records.json"
commit "two providers, one compose" https://github.com/example/trust/pull/3
out=$(sync apply 2>/dev/null)
[ "$(grep -c "review: https://github.com/example/trust/pull/3" <<<"$out")" = 2 ] && ok "two records sharing a file are both published" || bad "shared file: $out"
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
cp "$SD/records.json" "$WORK/shared.json"
gw 3 >"$SD/gateway/v3.json"
jq '.records = [{"kind":"GATEWAY","version":"v3","file":"gateway/v3.json"}] + .records' "$WORK/shared.json" >"$SD/records.json"
out=$(sbase) && grep -q "| v3 |.*| to publish |" <<<"$out" && ! grep -q "to retire" <<<"$out" && ok "check passes beside records that share a file" || bad "shared file check: $out"
# Moving one of them to another provider retires that one only.
jq --arg c "$GUARD" --arg d 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC '(.records[] | select(.provider == $c)).provider = $d' "$WORK/shared.json" >"$SD/records.json"
out=$(PR_LABELS=registry-retire sbase) && [ "$(grep -c '| p1 (gateway/v2.json) |.*to retire' <<<"$out")" = 1 ] && [ "$(grep -c '| p1 |.*| to publish |' <<<"$out")" = 1 ] &&
	ok "a changed provider: one record retired, one published" || bad "changed provider: $out"
git -C "$REPO" checkout -q -- registry
rm -f "$SD/gateway/v3.json"

# A pull request whose second commit changes the file its first commit added: what is
# published is the final content, and contentURI is the commit that holds it.
jq '.records = [{"kind":"GATEWAY","version":"v3","file":"gateway/v3.json"}] + .records' "$WORK/shared.json" >"$SD/records.json"
gw 3 ',"draft":true' >"$SD/gateway/v3.json"
commit "v3, draft" https://github.com/example/trust/pull/4
gw 3 >"$SD/gateway/v3.json"
commit "v3, fixed" https://github.com/example/trust/pull/4
FIXED=$(git -C "$REPO" rev-parse HEAD)
GW3=0x$(sha256sum <"$SD/gateway/v3.json" | cut -c1-64)
out=$(sync apply 2>/dev/null)
INFO=$(cast abi-decode 'f()(bytes32,bytes,uint64,(string,string,string))' "$(pub_events | jq -r '.[-1].data')" | tail -1)
grep -q "| v3 | \`$GW3\` | published now" <<<"$out" &&
	[ "$INFO" = "(\"v3\", \"https://github.com/example/trust/blob/$FIXED/registry/staging/gateway/v3.json\", \"https://github.com/example/trust/pull/4\")" ] &&
	[ "0x$(git -C "$REPO" show "$FIXED:registry/staging/gateway/v3.json" | sha256sum | cut -c1-64)" = "$GW3" ] &&
	ok "a file fixed within its pull request: the final content, at the commit that holds it" || bad "fixed within PR: $out / $INFO"

# A file pushed to main directly, then a pull request adding only its line: the file's
# content was never reviewed, refused.
gw 4 >"$SD/gateway/v4.json"
commit "direct: a file with no line"
jq '.records += [{"kind":"GATEWAY","version":"v4","file":"gateway/v4.json"}]' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
commit "v4's line" https://github.com/example/trust/pull/7
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "a directly pushed file is not published by a later line" || bad "published a directly pushed file"
git -C "$REPO" reset -q --hard HEAD~2

# The same file changed later by another pull request: refused, its record was
# reviewed with other content.
gw 3 ',"later":true' >"$SD/gateway/v3.json"
commit "change v3 later" https://github.com/example/trust/pull/5
n=$(nonce)
refuses "after its record was added through https://github.com/example/trust/pull/4" sync apply
[ "$(nonce)" = "$n" ] && ok "a file changed by a later pull request is not published" || bad "published a later file change"
git -C "$REPO" reset -q --hard HEAD~1

# getRecord: no such record is not the same as cannot read.
REG=$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")
lib() { (export RPC=$RPC_URL && source "$OPS/lib.sh" && "$@"); }
lib get_record "$REG" "$DIGEST" >/dev/null 2>&1 && rc=0 || rc=$?
[ $rc = 1 ] && ok "get_record: an unknown record is 1" || bad "get_record unknown: $rc"
lib get_record 0x000000000000000000000000000000000000dEaD "$DIGEST" >/dev/null 2>&1 && rc=0 || rc=$?
[ $rc = 2 ] && ok "get_record: an unreadable registry is 2, not 'none'" || bad "get_record unreadable: $rc"

# A record in force that the manifest never listed (published by hand, or by a stolen
# key) is not CI's to retire: an error until the guardian revokes it.
GKEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
"$OPS/op.sh" staging publish 0 "$DIGEST" 0x hand https://example.com/c https://example.com/r >/dev/null 2>&1
HAND=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "$DIGEST" "$(cast keccak 0x)")")
refuses "in force, but never listed" sync check
n=$(nonce)
refuses "in force, but never listed" sync apply
[ "$(nonce)" = "$n" ] && [ "$(ret_of "$HAND")" = 0 ] && ok "a never-listed record is not retired" || bad "retired a never-listed record"
cast send -q --rpc-url "$RPC_URL" --private-key "$GKEY" "$REG" 'revoke(bytes32,string)' "$HAND" "not ours" >/dev/null
sync check >/dev/null 2>&1 && ok "clear once the guardian revokes it" || bad "still failing after the revoke"

# The guardian revokes v2. Until its line is deleted, check and apply refuse.
V2=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "0x$(sha256sum <"$SD/gateway/v2.json" | cut -c1-64)" "$(cast keccak 0x)")")
cast send -q --rpc-url "$RPC_URL" --private-key "$GKEY" "$REG" 'revoke(bytes32,string)' "$V2" "test" >/dev/null
refuses "but revoked at block" sync check
n=$(nonce)
refuses "but revoked at block" sync apply
[ "$(nonce)" = "$n" ] && ok "nothing sent while a revoked record is listed" || bad "sent with a revoked record listed"
jq '.records |= map(select(.version != "v2"))' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
out=$(sbase) && ! grep -q "to retire" <<<"$out" && ok "deleting a revoked record's line: nothing to retire" || bad "after revoke: $out"
commit "v2 revoked" https://github.com/example/trust/pull/6
sync apply >/dev/null 2>&1 && ok "apply passes once the line is deleted" || bad "apply after revoke"

# A replacement deployment gets exactly the listed records: v1 (retired) and v2
# (revoked) are not listed, so not published again.
OLD=$REG
REPLACE=1 "$OPS/deploy.sh" staging "$GUARD" >/dev/null 2>&1
n=$(nonce)
out=$(sync apply 2>/dev/null)
[ "$(( $(nonce) - n ))" = 4 ] && [ "$(grep -c "published now" <<<"$out")" = 4 ] && ! grep -q '| v[12] ' <<<"$out" &&
	ok "a replacement receives the records in service, and only those" || bad "after replace: $out"
# The revocation in the earlier deployment still counts.
git -C "$REPO" show "HEAD~1:registry/staging/records.json" >"$SD/records.json"
refuses "in \`$OLD\`: a record is never approved again" sync check
git -C "$REPO" checkout -q -- registry

# With a timelock, a retirement waits until its replacement is in force: no gap in
# which neither is approved.
REG=$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")
mine() { cast rpc --rpc-url "$RPC_URL" anvil_mine "$1" >/dev/null; }
cast send -q --rpc-url "$RPC_URL" --private-key "$REGISTRY_PUBLISHER_KEY" "$REG" 'setTimelock(uint8,uint64)' 0 20 >/dev/null
mine 0x14
gw 8 >"$SD/gateway/v8.json"
jq '.records += [{"kind":"GATEWAY","version":"v8","file":"gateway/v8.json"}]' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
commit "add v8" https://github.com/example/trust/pull/9
out=$(sync apply 2>/dev/null) && grep -q "| v8 |.*published now" <<<"$out" || bad "publish v8: $out"
jq '.records |= map(select(.version != "v3"))' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
commit "retire v3" https://github.com/example/trust/pull/10 registry-retire
V3=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "$GW3" "$(cast keccak 0x)")")
refuses "held beside its replacement (v8, not in force until block" sync apply
[ "$(ret_of "$V3")" = 0 ] && ok "a retirement waits while its replacement is in its timelock" || bad "retired during the timelock"
mine 0x14
out=$(sync apply 2>/dev/null) && grep -q "| v3 (gateway/v3.json) |.*| retired now" <<<"$out" && [ "$(ret_of "$V3")" != 0 ] &&
	ok "and goes ahead once it is in force" || bad "after the timelock: $out"

# --- Build provenance of the images in a GATEWAY record (registry/provenance.json).
OURS=ghcr.io/0gfoundation/0g-pc-e2ee-gateway
E2EE=0gfoundation/0g-pc-e2ee
C1=$(printf '1%.0s' {1..40}) C2=$(printf '2%.0s' {1..40})
echo "$C1" >>"$WORK/onmain"
dg() { echo "sha256:$(printf "$1%.0s" {1..64})"; }
# att DIGEST WORKFLOW COMMIT: DIGEST has a verified attestation, signed for WORKFLOW of
# e2ee at refs/heads/main, from COMMIT.
att() {
	jq -n --arg u "https://github.com/$E2EE/.github/workflows/$2@refs/heads/main" --arg c "$3" \
		'[{verificationResult: {signature: {certificate: {buildSignerURI: $u, sourceRepositoryDigest: $c, sourceRepositoryRef: "refs/heads/main", runnerEnvironment: "github-hosted"}}}}]' >"$WORK/att/$1.json"
}
# ours V IMAGE: an app-compose.json for gateway V running IMAGE beside a third party's.
ours() { jq -nc --argjson v "$1" --arg i "$2" --arg z "$Z64" '{name: "gateway", v: $v, docker_compose_file: ("services:\n  gateway:\n    image: " + $i + "\n  ingress:\n    image: example.org/ingress@sha256:" + $z + "\n")}'; }
# with9 CONTENT: gateway/v9.json holds CONTENT and is listed (not committed).
cp "$SD/records.json" "$WORK/before9.json"
with9() { printf '%s' "$1" >"$SD/gateway/v9.json" && jq '.records += [{"kind":"GATEWAY","version":"v9","file":"gateway/v9.json"}]' "$WORK/before9.json" >"$SD/records.json"; }
att "$(dg a)" docker.yml "$C1"
with9 "$(ours 9 "$OURS@$(dg a)")"
out=$(sync check) && grep -q '| v9 |.*| to publish |' <<<"$out" &&
	grep -qF "| v9 | \`$OURS@$(dg a)\` | built by \`.github/workflows/docker.yml@refs/heads/main\` from [\`$E2EE@1111111111\`]" <<<"$out" &&
	grep -q '| v9 | `example.org/ingress@sha256:0*` | a third party' <<<"$out" &&
	ok "check: an image of ours built from main by docker.yml, named with its commit" || bad "provenance: $out"
with9 "$(ours 9 "$OURS@$(dg b)")"
refuses "no build provenance from \`$E2EE\` that verifies" sync check
# exempt ENVIRONMENT RECORD_DIGEST IMAGE: the policy lets IMAGE through in that record.
POLICY=$REPO/registry/provenance.json
cp "$POLICY" "$WORK/policy.json"
exempt() { jq --arg e "$1" --arg d "$2" --arg i "$3" '.exempt = [{environment: $e, digest: $d, image: $i, why: "built before images were attested"}]' "$WORK/policy.json" >"$POLICY"; }
V9=0x$(sha256sum <"$SD/gateway/v9.json" | cut -c1-64)
NOPROOF="no build provenance from \`$E2EE\` that verifies"
exempt staging "$V9" "$OURS@$(dg b)"
out=$(sync check) && grep -q '| v9 |.*| to publish |' <<<"$out" && grep -qF "| v9 | \`$OURS@$(dg b)\` | **no build provenance, exempt:** built before" <<<"$out" &&
	ok "check: an exempt image passes in the record the policy names, and is shown as unproven" || bad "exempt: $out"
exempt mainnet "$V9" "$OURS@$(dg b)"
refuses "$NOPROOF" sync check
exempt staging "0x$Z64" "$OURS@$(dg b)"
refuses "$NOPROOF" sync check
exempt staging "$V9" "$OURS@$(dg e)"
refuses "$NOPROOF" sync check
# One signed by something else has provenance, and it is wrong: exempt or not.
att "$(dg b)" build.yml "$C1"
exempt staging "$V9" "$OURS@$(dg b)"
refuses "not by .github/workflows/docker.yml or .github/workflows/release.yml of" sync check
rm "$WORK/att/$(dg b).json"
exempt staging "$V9" "$OURS"
refuses "an exempt entry needs" sync check
cp "$WORK/policy.json" "$POLICY"
att "$(dg c)" build.yml "$C1"
with9 "$(ours 9 "$OURS@$(dg c)")"
refuses "not by .github/workflows/docker.yml or .github/workflows/release.yml of" sync check
att "$(dg d)" docker.yml "$C2"
with9 "$(ours 9 "$OURS@$(dg d)")"
refuses "which is not on main of" sync check
with9 "$(ours 9 "ghcr.io/0gfoundation/other@$(dg a)")"
refuses "ours, but no entry in provenance.json names it" sync check
with9 "$(ours 9 "$OURS:latest")"
refuses "not pinned by digest" sync check
with9 '{"name":"gateway","v":9}'
refuses "not an app-compose.json" sync check

# The compose is parsed, not grepped: an image in any YAML spelling is checked, and
# a service that runs something other than a named image is refused.
# compose9 TEXT: v9 runs the good gateway beside services TEXT (indented 2).
compose9() { with9 "$(jq -nc --arg i "$OURS@$(dg a)" --arg t "$1" '{name: "gateway", v: 9, docker_compose_file: ("services:\n  gateway:\n    image: " + $i + "\n" + $t)}')"; }
EVIL=ghcr.io/0gfoundation/evil:latest
compose9 "  gw: {image: $EVIL}"
refuses "| v9 | \`$EVIL\` | **not pinned by digest** |" sync check
compose9 "  gw:
    \"image\": $EVIL"
refuses "| v9 | \`$EVIL\` | **not pinned by digest** |" sync check
compose9 "  gw:
    image:
      $EVIL"
refuses "| v9 | \`$EVIL\` | **not pinned by digest** |" sync check
compose9 "  gw:
    image : $EVIL"
refuses "| v9 | \`$EVIL\` | **not pinned by digest** |" sync check
compose9 "  gw:
    build: https://github.com/attacker/x.git"
refuses "docker_compose_file refused: service gw has build" sync check
compose9 "  gw:
    extends: {file: base.yml, service: gw}"
refuses "docker_compose_file refused: service gw has extends" sync check
compose9 "  gw:
    restart: always"
refuses "docker_compose_file refused: service gw has no image string" sync check
compose9 "  gw:
    image: ghcr.io/x@\${DIGEST}"
refuses "docker_compose_file refused: service gw's image interpolates" sync check
compose9 "include:
  - https://github.com/attacker/x.git"
refuses "docker_compose_file refused: top-level include" sync check
compose9 "---
services:
  gw:
    image: $EVIL"
refuses "docker_compose_file refused: 2 YAML documents, not one" sync check
compose9 "  gw:
    image: $OURS@$(dg a)
    image: $EVIL"
refuses "docker_compose_file refused: a duplicate key" sync check
compose9 "  gw:
    build: https://github.com/attacker/x.git
  gw:
    image: $OURS@$(dg a)"
refuses "docker_compose_file refused: a duplicate key" sync check
compose9 "  gw:
    image: $OURS@$(dg a)
    command: |
      image: $EVIL"
refuses "docker_compose_file refused: the text names $EVIL where no service's image is" sync check
# A key beside a merge key wins over the anchor's (YAML spec): the anchor's image is
# not the service's, so the cross-check refuses it.
with9 "$(jq -nc --arg i "$OURS@$(dg a)" --arg e "$EVIL" '{name: "gateway", v: 9, docker_compose_file: ("x-evil: &evil\n  image: " + $e + "\nservices:\n  gateway:\n    image: " + $i + "\n    <<: *evil\n")}')"
refuses "docker_compose_file refused: the text names $EVIL where no service's image is" sync check
# Anchors are expanded: a service's image may come from one.
with9 "$(jq -nc --arg i "$OURS@$(dg a)" '{name: "gateway", v: 9, docker_compose_file: ("x-gw: &gw\n  image: " + $i + "\nservices:\n  gateway:\n    <<: *gw\n")}')"
out=$(sync check) && grep -qF "| v9 | \`$OURS@$(dg a)\` | built by" <<<"$out" && ok "an image from an anchor is checked" || bad "anchor: $out"

# Merged all the same (check bypassed), apply publishes nothing for it.
with9 "$(ours 9 "$OURS@$(dg b)")"
commit "add v9, unattested" https://github.com/example/trust/pull/11
n=$(nonce)
refuses "refused: the build provenance of its images" sync apply
[ "$(nonce)" = "$n" ] && ok "apply sends nothing for a record whose image has no provenance" || bad "apply published v9"
cp "$WORK/before9.json" "$SD/records.json" && rm "$SD/gateway/v9.json"
commit "drop v9" https://github.com/example/trust/pull/12
ours 10 "$OURS@$(dg a)" >"$SD/gateway/v10.json"
jq '.records += [{"kind":"GATEWAY","version":"v10","file":"gateway/v10.json"}]' "$WORK/before9.json" >"$SD/records.json"
commit "add v10" https://github.com/example/trust/pull/13
out=$(sync apply 2>/dev/null) && grep -q '| v10 |.*published now' <<<"$out" && ok "apply publishes one whose images pass" || bad "publish v10: $out"

# Approved once, a record's images are not checked again: not later, nor when a
# replacement deployment receives it (as staging's first gateway, built before images
# were attested).
rm "$WORK/att/$(dg a).json"
out=$(sync check) && grep -q '| v10 |.*| published' <<<"$out" && ok "a published record's images are not checked again" || bad "rechecked: $out"
REPLACE=1 "$OPS/deploy.sh" staging "$GUARD" >/dev/null 2>&1
out=$(sync apply 2>/dev/null) && grep -q '| v10 |.*published now' <<<"$out" && ok "nor when a replacement deployment receives it" || bad "replacement: $out"

# A provider's OS image (PROVIDER_OS_IMAGE, kind 3): OS_IMAGE's digest rule, but its
# own record. The same image approved for providers is not approved for the gateway.
mkdir -p "$SD/provider-os-image"
cp "$SD/os-image/dstack-0.6.5.json" "$SD/provider-os-image/dstack-0.6.5.json"
cp "$SD/records.json" "$WORK/before-pos.json"
jq '.records += [{"kind":"PROVIDER_OS_IMAGE","version":"dstack-0.6.5","file":"provider-os-image/dstack-0.6.5.json"}]' "$WORK/before-pos.json" >"$SD/records.json"
D065=0x8c79554388166a9b2484a13ea4ccce08a81854a0993dc27b5c3b6adcfacc9d34
POS_ID=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 3 "$(cast format-bytes32-string dstack)" "$D065" "$(cast keccak 0x)")")
OS_ID=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 1 "$(cast format-bytes32-string dstack)" "$D065" "$(cast keccak 0x)")")
out=$(sync check) && grep -qF "| \`${POS_ID:0:10}…\` | 3 | dstack-0.6.5 | \`$D065\` | to publish |" <<<"$out" && [ "$POS_ID" != "$OS_ID" ] &&
	ok "check: a provider OS image has the OS image's digest and its own id" || bad "provider OS image check: $out"
jq '.records[-1].provider = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"' "$SD/records.json" >"$WORK/r.json" && cp "$WORK/r.json" "$SD/records.json"
refuses "only PROVIDER_COMPOSE records have a provider" sync check
jq '.records += [{"kind":"PROVIDER_OS_IMAGE","version":"dstack-0.6.5","file":"provider-os-image/dstack-0.6.5.json"}]' "$WORK/before-pos.json" >"$SD/records.json"
jq '.rtmr2 = "3d99"' "$SD/provider-os-image/dstack-0.6.5.json" >"$WORK/os.json" && cp "$WORK/os.json" "$SD/provider-os-image/dstack-0.6.5.json"
refuses "must each be 96 lowercase hex digits" sync check
cp "$SD/os-image/dstack-0.6.5.json" "$SD/provider-os-image/dstack-0.6.5.json"
commit "add a provider OS image" https://github.com/example/trust/pull/14
out=$(sync apply 2>/dev/null) && grep -qF "| \`${POS_ID:0:10}…\` | 3 | dstack-0.6.5 | \`$D065\` | published now" <<<"$out" &&
	[ "$(pub_events | jq -r '.[-1].topics[2]')" = "$(cast to-uint256 3)" ] &&
	ok "apply publishes it as kind 3" || bad "publish provider OS image: $out"

# A TeeTLS line's compose (PROVIDER_TEETLS_COMPOSE, kind 4): the compose digest rule, an
# empty scope, and its own record. The same compose approved as a provider's is not
# approved as a TeeTLS line's, nor the other way round.
mkdir -p "$SD/provider-teetls"
gw teetls >"$SD/provider-teetls/line-a.json"
cp "$SD/records.json" "$WORK/before-tls.json"
jq '.records += [{"kind":"PROVIDER_TEETLS_COMPOSE","version":"line-a","file":"provider-teetls/line-a.json"}]' "$WORK/before-tls.json" >"$SD/records.json"
TLS=0x$(sha256sum <"$SD/provider-teetls/line-a.json" | cut -c1-64)
TLS_ID=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 4 "$(cast format-bytes32-string dstack)" "$TLS" "$(cast keccak 0x)")")
out=$(sync check) && grep -qF "| \`${TLS_ID:0:10}…\` | 4 | line-a | \`$TLS\` | to publish |" <<<"$out" &&
	ok "check: a TeeTLS compose has the compose's digest, an empty scope and its own id" || bad "TeeTLS check: $out"
jq --arg p "$GUARD" '.records += [{"kind":"PROVIDER_COMPOSE","version":"line-a","file":"provider-teetls/line-a.json","provider":$p}]' "$SD/records.json" >"$WORK/r.json"
cp "$SD/records.json" "$WORK/tls.json" && cp "$WORK/r.json" "$SD/records.json"
out=$(sync check) && [ "$(grep -c "| line-a | \`$TLS\` | to publish |" <<<"$out")" = 2 ] && ok "one compose under both kinds is two records" || bad "TeeTLS and provider: $out"
jq '.records[-1].provider = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"' "$WORK/tls.json" >"$SD/records.json"
refuses "only PROVIDER_COMPOSE records have a provider" sync check
cp "$WORK/tls.json" "$SD/records.json"
commit "add a TeeTLS line" https://github.com/example/trust/pull/15
out=$(sync apply 2>/dev/null) && grep -qF "| \`${TLS_ID:0:10}…\` | 4 | line-a | \`$TLS\` | published now" <<<"$out" &&
	[ "$(pub_events | jq -r '.[-1].topics[2]')" = "$(cast to-uint256 4)" ] &&
	ok "apply publishes it as kind 4" || bad "publish TeeTLS: $out"

# A tool machine's compose (PROVIDER_TOOL_COMPOSE, kind 5): the compose digest rule, an
# empty scope, and its own record. One compose approved as a provider's, a TeeTLS line's
# and a tool machine's is three records: none of them stands in for another.
mkdir -p "$SD/provider-tool"
gw tool >"$SD/provider-tool/tool-a.json"
cp "$SD/records.json" "$WORK/before-tool.json"
jq '.records += [{"kind":"PROVIDER_TOOL_COMPOSE","version":"tool-a","file":"provider-tool/tool-a.json"}]' "$WORK/before-tool.json" >"$SD/records.json"
cp "$SD/records.json" "$WORK/tool.json"
TOOL=0x$(sha256sum <"$SD/provider-tool/tool-a.json" | cut -c1-64)
# id_of KIND SCOPE: the id of TOOL's record.
id_of() { cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' "$1" "$(cast format-bytes32-string dstack)" "$TOOL" "$(cast keccak "$2")")"; }
TOOL_ID=$(id_of 5 0x)
out=$(sync check) && grep -qF "| \`${TOOL_ID:0:10}…\` | 5 | tool-a | \`$TOOL\` | to publish |" <<<"$out" &&
	ok "check: a tool compose has the compose's digest, an empty scope and its own id" || bad "tool check: $out"
jq --arg p "$GUARD" '.records += [{"kind":"PROVIDER_COMPOSE","version":"tool-a","file":"provider-tool/tool-a.json","provider":$p},
	{"kind":"PROVIDER_TEETLS_COMPOSE","version":"tool-a","file":"provider-tool/tool-a.json"}]' "$WORK/tool.json" >"$SD/records.json"
AS_PROVIDER=$(id_of 2 "$(cast abi-encode 'f(address)' "$GUARD")") AS_TLS=$(id_of 4 0x)
out=$(sync check) && [ "$(grep -c "| tool-a | \`$TOOL\` | to publish |" <<<"$out")" = 3 ] &&
	grep -qF "| \`${AS_PROVIDER:0:10}…\` | 2 | tool-a |" <<<"$out" && grep -qF "| \`${AS_TLS:0:10}…\` | 4 | tool-a |" <<<"$out" &&
	grep -qF "| \`${TOOL_ID:0:10}…\` | 5 | tool-a |" <<<"$out" &&
	ok "one compose under kinds 2, 4 and 5 is three records" || bad "tool, TeeTLS and provider: $out"
jq --arg p "$GUARD" '.records[-1].provider = $p' "$WORK/tool.json" >"$SD/records.json"
refuses "only PROVIDER_COMPOSE records have a provider" sync check
cp "$WORK/tool.json" "$SD/records.json"
commit "add a tool machine" https://github.com/example/trust/pull/16
out=$(sync apply 2>/dev/null) && grep -qF "| \`${TOOL_ID:0:10}…\` | 5 | tool-a | \`$TOOL\` | published now" <<<"$out" &&
	[ "$(pub_events | jq -r '.[-1].topics[1]')" = "$TOOL_ID" ] && [ "$(pub_events | jq -r '.[-1].topics[2]')" = "$(cast to-uint256 5)" ] &&
	ok "apply publishes it as kind 5" || bad "publish tool: $out"

exit $fail
