#!/usr/bin/env bash
# test.sh — runs deploy.sh and op.sh against a local anvil (chain id 16602) on a copy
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

exit $fail
