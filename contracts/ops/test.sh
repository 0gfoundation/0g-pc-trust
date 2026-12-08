#!/usr/bin/env bash
# test.sh — runs deploy.sh, op.sh and sync.sh against a local anvil (chain id 16602) on a copy
# of deployments.json: every refusal, then a deployment, publications, a retirement,
# a deployment that fails after sending and its recovery, and a replacement. CI runs
# it; so can you, with Foundry on PATH.
set -euo pipefail
OPS=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8595}
export RPC_URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
anvil --chain-id 16602 --port "$PORT" --silent &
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

refuses "mainnet is not operated" "$OPS/deploy.sh" mainnet "$GUARD"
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
# gh stands in for the GitHub API: commit SHA -> merged pull request, from $WORK/prs.
touch "$WORK/prs"
printf '#!/bin/sh\nsha=$(echo "$2" | cut -d/ -f5)\ngrep "^$sha " "%s" | cut -d" " -f2\n' "$WORK/prs" >"$WORK/gh/gh"
chmod +x "$WORK/gh/gh"
export PATH=$WORK/gh:$PATH
# commit MSG [PR_URL]: commits everything; with PR_URL, as if merged through it.
commit() {
	git -C "$REPO" add -A && git -C "$REPO" commit -q -m "$1"
	[ -z "${2:-}" ] || echo "$(git -C "$REPO" rev-parse HEAD) $2" >>"$WORK/prs"
}
sync() { "$OPS/sync.sh" staging "$@"; }
manifest() { jq -n --argjson r "$1" '{records: $r}' >"$SD/records.json"; }
pub_events() { cast logs --json --rpc-url "$RPC_URL" --address "$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")" --from-block 0 'Published(bytes32 indexed,uint8 indexed,bytes32 indexed,bytes32,bytes,uint64,(string,string,string))'; }

# dstack-0.6.5 as staging runs it: its digest is known independently (e2ee's allowlist
# and the quote, SHA-256(MRTD || RTMR1 || RTMR2)).
cat >"$SD/os-image/dstack-0.6.5.json" <<'J'
{"mrtd": "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
 "rtmr1": "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
 "rtmr2": "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b"}
J
printf '{"name":"gateway","v":1}' >"$SD/gateway/v1.json"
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
out=$(sync apply 2>/dev/null)
[ "$(grep -c "published now (review: https://github.com/example/trust/pull/1)" <<<"$out")" = 2 ] && ok "apply publishes both" || bad "apply: $out"
INFO=$(cast abi-decode 'f()(bytes32,bytes,uint64,(string,string,string))' "$(pub_events | jq -r '.[-1].data')" | tail -1)
[ "$INFO" = "(\"v1\", \"https://github.com/example/trust/blob/$ADDED/registry/staging/gateway/v1.json\", \"https://github.com/example/trust/pull/1\")" ] &&
	ok "Info: version, the file at the commit that added it, the pull request" || bad "Info: $INFO"
n=$(nonce)
out=$(sync apply 2>/dev/null)
[ "$(nonce)" = "$n" ] && [ "$(grep -c "published, effective from block" <<<"$out")" = 2 ] && ok "apply again sends nothing" || bad "second apply: $out"

# What a pull request may change in merged records.
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
sbase() { BASE=$BASE_SHA sync check; }
cp "$SD/records.json" "$WORK/records.json"
printf '{"name":"gateway","v":1} ' >"$SD/gateway/v1.json"
refuses "changed; a merged record's file is what was reviewed" sbase
git -C "$REPO" checkout -q -- registry
jq '.records[1].version = "v1.0"' "$WORK/records.json" >"$SD/records.json"
refuses "a merged record can only gain" sbase
jq 'del(.records[1])' "$WORK/records.json" >"$SD/records.json"
refuses "was removed" sbase
jq '.records[1].retired = true' "$WORK/records.json" >"$SD/records.json"
printf '{"name":"gateway","v":2}' >"$SD/gateway/v2.json"
jq '.records += [{"kind":"GATEWAY","version":"v2","file":"gateway/v2.json"}]' "$SD/records.json" >"$WORK/r2.json" && mv "$WORK/r2.json" "$SD/records.json"
out=$(sbase)
grep -q "| v1 |.*| to retire |" <<<"$out" && grep -q "| v2 |.*| to publish |" <<<"$out" && ok "a pull request can retire one record and add another" || bad "retire and add: $out"
commit "retire v1, add v2" https://github.com/example/trust/pull/2
out=$(sync apply 2>/dev/null)
grep -q "| v1 |.*| retired now |" <<<"$out" && grep -q "| v2 |.*review: https://github.com/example/trust/pull/2" <<<"$out" && ok "apply retires and publishes" || bad "apply retire: $out"
jq '.records[1].retired = false' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
refuses "a merged record can only gain" env BASE=HEAD "$OPS/sync.sh" staging check
refuses 'but not marked "retired" in the manifest' sync check
git -C "$REPO" checkout -q -- registry

# Malformed manifests.
cp "$SD/records.json" "$WORK/good.json"
for c in 'unknown kind|.records[0].kind = "OTHER"' \
	'only PROVIDER_COMPOSE records have a provider|.records[1].provider = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"' \
	'needs a provider address|.records[1].kind = "PROVIDER_COMPOSE"' \
	'is not a path inside|.records[0].file = "../staging/os-image/dstack-0.6.5.json"' \
	'no file|.records[0].file = "os-image/none.json"' \
	'the same record as record|.records += [.records[2] | .version = "again"]' \
	'a field other than|.records[0].note = "x"'; do
	jq "${c#*|}" "$WORK/good.json" >"$SD/records.json"
	want=${c%%|*}
	[ "$want" = "unknown kind" ] && want="is not GATEWAY, OS_IMAGE or PROVIDER_COMPOSE"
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
printf '{"name":"gateway","v":2,"x":1}' >"$SD/gateway/v2.json"
commit "direct: change a merged file"
n=$(nonce)
refuses "came through no pull request" sync apply
[ "$(nonce)" = "$n" ] && ok "a direct change to a merged file is not published" || bad "published a direct file change"
git -C "$REPO" reset -q --hard HEAD~1

# Two records may share a file (one compose, two providers); later pull requests that
# add records, even in front of them, still pass check.
jq --arg a "$GUARD" --arg b "$PUB" '.records += [{"kind":"PROVIDER_COMPOSE","version":"p1","file":"gateway/v2.json","provider":$a},{"kind":"PROVIDER_COMPOSE","version":"p1","file":"gateway/v2.json","provider":$b}]' "$WORK/good.json" >"$SD/records.json"
commit "two providers, one compose" https://github.com/example/trust/pull/3
out=$(sync apply 2>/dev/null)
[ "$(grep -c "review: https://github.com/example/trust/pull/3" <<<"$out")" = 2 ] && ok "two records sharing a file are both published" || bad "shared file: $out"
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
cp "$SD/records.json" "$WORK/shared.json"
printf '{"name":"gateway","v":3}' >"$SD/gateway/v3.json"
jq '.records = [{"kind":"GATEWAY","version":"v3","file":"gateway/v3.json"}] + .records' "$WORK/shared.json" >"$SD/records.json"
out=$(sbase) && grep -q "| v3 |.*| to publish |" <<<"$out" && ok "check passes beside records that share a file" || bad "shared file check: $out"
jq --arg c "$GUARD" '(.records[] | select(.provider == $c)).version = "p2"' "$WORK/shared.json" >"$SD/records.json"
refuses "was removed or changed" sbase

# A pull request whose second commit changes the file its first commit added: what is
# published is the final content, and contentURI is the commit that holds it.
jq '.records = [{"kind":"GATEWAY","version":"v3","file":"gateway/v3.json"}] + .records' "$WORK/shared.json" >"$SD/records.json"
printf '{"name":"gateway","v":3,"draft":true}' >"$SD/gateway/v3.json"
commit "v3, draft" https://github.com/example/trust/pull/4
printf '{"name":"gateway","v":3}' >"$SD/gateway/v3.json"
commit "v3, fixed" https://github.com/example/trust/pull/4
FIXED=$(git -C "$REPO" rev-parse HEAD)
GW3=0x$(sha256sum <"$SD/gateway/v3.json" | cut -c1-64)
out=$(sync apply 2>/dev/null)
INFO=$(cast abi-decode 'f()(bytes32,bytes,uint64,(string,string,string))' "$(pub_events | jq -r '.[-1].data')" | tail -1)
grep -q "| v3 | \`$GW3\` | published now" <<<"$out" &&
	[ "$INFO" = "(\"v3\", \"https://github.com/example/trust/blob/$FIXED/registry/staging/gateway/v3.json\", \"https://github.com/example/trust/pull/4\")" ] &&
	[ "0x$(git -C "$REPO" show "$FIXED:registry/staging/gateway/v3.json" | sha256sum | cut -c1-64)" = "$GW3" ] &&
	ok "a file fixed within its pull request: the final content, at the commit that holds it" || bad "fixed within PR: $out / $INFO"

# The same file changed later by another pull request: refused, its record was
# reviewed with other content.
printf '{"name":"gateway","v":3,"later":true}' >"$SD/gateway/v3.json"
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

# The guardian revokes v2. Until the manifest says so, check and apply refuse.
GKEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
V2=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' 0 "$(cast format-bytes32-string dstack)" "0x$(sha256sum <"$SD/gateway/v2.json" | cut -c1-64)" "$(cast keccak 0x)")")
cast send -q --rpc-url "$RPC_URL" --private-key "$GKEY" "$REG" 'revoke(bytes32,string)' "$V2" "test" >/dev/null
refuses 'but not marked "revoked" in the manifest' sync check
refuses 'but not marked "revoked" in the manifest' sync apply
# A pull request marks it; once merged it can not be unmarked.
cp "$SD/records.json" "$WORK/before-revoke.json"
jq '(.records[] | select(.version == "v2")).revoked = true' "$WORK/before-revoke.json" >"$SD/records.json"
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
out=$(sbase) && grep -q "| v2 |.*| revoked at block" <<<"$out" && ok "a pull request marks a revoked record" || bad "mark revoked: $out"
commit "v2 revoked" https://github.com/example/trust/pull/6
BASE_SHA=$(git -C "$REPO" rev-parse HEAD)
jq '(.records[] | select(.version == "v2")) |= del(.revoked)' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
refuses "is revoked; a merged record can only gain" sbase
git -C "$REPO" checkout -q -- registry
# Marked revoked while still trusted: the guardian has not acted, so it is an error.
jq '(.records[] | select(.version == "dstack-0.6.5")).revoked = true' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
refuses "marked revoked, but still trusted on chain" sync check
git -C "$REPO" checkout -q -- registry

# A replacement deployment gets only what is still in service: not v1 (retired) and not
# v2 (revoked), and a retired record missing from it is not an error.
OLD=$REG
REPLACE=1 "$OPS/deploy.sh" staging "$GUARD" >/dev/null 2>&1
n=$(nonce)
out=$(sync apply 2>/dev/null)
[ "$(( $(nonce) - n ))" = 4 ] && [ "$(grep -c "published now" <<<"$out")" = 4 ] &&
	grep -q "| v1 |.*| not in this deployment (retired" <<<"$out" && grep -q "| v2 |.*| not in this deployment (revoked" <<<"$out" &&
	ok "a replacement receives the records in service, not the retired or revoked ones" || bad "after replace: $out"
# The revocation in the earlier deployment still counts.
jq '(.records[] | select(.version == "v2")) |= del(.revoked)' "$SD/records.json" >"$WORK/r.json" && mv "$WORK/r.json" "$SD/records.json"
refuses "revoked on chain (in \`$OLD\`)" sync check
git -C "$REPO" checkout -q -- registry

exit $fail
