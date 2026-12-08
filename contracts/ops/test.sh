#!/usr/bin/env bash
# test.sh — runs deploy.sh and op.sh against a local anvil (chain id 16602) on a copy
# of deployments.json: every refusal, then a deployment, publications, a retirement
# and a replacement. CI runs it; so can you, with Foundry on PATH.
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
cp "$OPS/../deployments.json" "$DEPLOYMENTS"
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
refuses "is not an address" "$OPS/deploy.sh" staging 0x1234
refuses "must not be the publisher" "$OPS/deploy.sh" staging "$PUB"
refuses "has no deployment yet" "$OPS/op.sh" staging publish 0 "$DIGEST" 0x v u r
jq '.staging.chainId = 16661' "$DEPLOYMENTS" >"$WORK/wrong.json"
refuses "serves chain 16602, but staging is on chain 16661" env DEPLOYMENTS="$WORK/wrong.json" "$OPS/deploy.sh" staging "$GUARD"
refuses "REGISTRY_PUBLISHER_KEY is not set" env REGISTRY_PUBLISHER_KEY= "$OPS/deploy.sh" staging "$GUARD"

# Deploy.
"$OPS/deploy.sh" staging "$GUARD" >/dev/null
REG=$(jq -r '.staging.deployments[-1].address' "$DEPLOYMENTS")
FROM=$(jq -r '.staging.deployments[-1].fromBlock' "$DEPLOYMENTS")
[ "$(cast call --rpc-url "$RPC_URL" "$REG" 'deployedAt()(uint64)')" = "$FROM" ] && ok "deployments.json records deployedAt" || bad "fromBlock $FROM"
[ "$(jq '.testnet.deployments | length' "$DEPLOYMENTS")" = 0 ] && ok "other environments untouched" || bad "testnet changed"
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

# Replace: the old deployment ends where the new one starts.
REPLACE=1 "$OPS/deploy.sh" staging "$GUARD" >/dev/null
jq -e --arg a "$REG" '.staging.deployments | length == 2 and .[0].address == $a and .[0].toBlock == .[1].fromBlock and .[1].toBlock == null' "$DEPLOYMENTS" >/dev/null &&
	ok "replacement closes the previous deployment" || bad "after replace: $(jq -c .staging "$DEPLOYMENTS")"

exit $fail
