#!/usr/bin/env bash
# deploy.sh ENV GUARDIAN — deploy PCRegistry for one environment and record it in
# deployments.json.
#
# The signing key (REGISTRY_PUBLISHER_KEY) becomes the publisher and pays for the
# transaction; GUARDIAN is a different party's address (see README, Permissions).
# Where roles.json names an environment's roles, both must be the ones it names: only
# the guardian can move the guardian role, so a mistyped GUARDIAN leaves a contract
# that nobody but its publisher can revoke in.
# An environment that already has a deployment is refused unless REPLACE=1, which
# ends the current deployment where the new one starts (README, Not upgradeable).
#
# ADOPT=ADDRESS records a contract that is already deployed instead of deploying one:
# for a run that deployed but failed before recording. It sends nothing, and records
# the address only if its code is this repository's PCRegistry and its roles are the
# signer and GUARDIAN.
#
# The file is only edited here; committing it is the caller's job (the workflow
# opens a pull request).
# shellcheck source=contracts/ops/lib.sh
source "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "usage: deploy.sh ENV GUARDIAN"
ENV=$1 GUARDIAN=$2 ADOPT=${ADOPT:-}
is_address "$GUARDIAN" || die "guardian '$GUARDIAN' is not an address"
[ -z "$ADOPT" ] || is_address "$ADOPT" || die "ADOPT '$ADOPT' is not an address"
setup "$ENV"
[ "${GUARDIAN,,}" != "${SIGNER,,}" ] || die "the guardian must not be the publisher: it exists to revoke what a stolen publisher key publishes"
# role NAME: the address roles.json gives ENV's role, or empty.
role() { jq -r --arg e "$ENV" --arg r "$1" '.[$e][$r] // empty' "$ROLES"; }
WANT_PUB=$(role publisher) WANT_GUA=$(role guardian)
[ -z "$WANT_PUB" ] || [ "${WANT_PUB,,}" = "${SIGNER,,}" ] || die "$ENV's publisher must be $WANT_PUB (roles.json), but the signing key is $SIGNER's"
[ -z "$WANT_GUA" ] || [ "${WANT_GUA,,}" = "${GUARDIAN,,}" ] || die "$ENV's guardian must be $WANT_GUA (roles.json), not $GUARDIAN"

PREV=$(current "$ENV")
if [ -n "$PREV" ] && [ "${REPLACE:-}" != 1 ]; then
	die "$ENV already has a deployment ($PREV); set REPLACE=1 to replace it"
fi
if [ -n "$ADOPT" ] && jq -e --arg e "$ENV" --arg a "${ADOPT,,}" 'any(.[$e].deployments[]; (.address | ascii_downcase) == $a)' "$DEPLOYMENTS" >/dev/null; then
	die "$ADOPT is already recorded for $ENV"
fi

# retry CMD...: an RPC read, tried 5 times 3 seconds apart: a node behind the one that
# took the transaction can briefly not know it.
retry() {
	local i
	for i in 1 2 3 4 5; do
		"$@" && return 0
		[ $i = 5 ] || sleep 3
	done
	return 1
}
# Numbers are read as JSON: cast's plain output adds "[1e4]" from 10000 up.
call_json() { cast call --json --rpc-url "$RPC" "$ADDR" "$1" | jq -er '.[0]'; }

cd "$CONTRACTS_DIR" || die "cannot enter $CONTRACTS_DIR"
TX=
if [ -n "$ADOPT" ]; then
	ADDR=$ADOPT
	info "adopting $ADDR for $ENV on chain $CHAIN: publisher $SIGNER, guardian $GUARDIAN"
	# Created by the signer: matching runtime code says nothing about the constructor,
	# which is what set deployedAt and the roles. The signer only ever runs ours.
	NONCE=$(cast nonce --rpc-url "$RPC" "$SIGNER")
	by=
	for ((k = NONCE - 1; k >= 0; k--)); do
		a=$(cast compute-address --nonce "$k" "$SIGNER" | grep -o '0x[0-9a-fA-F]\{40\}')
		if [ "${a,,}" = "${ADDR,,}" ]; then by=$k && break; fi
	done
	[ -n "$by" ] || die "$ADDR was not created by $SIGNER"
else
	# The address is known before anything is sent (CREATE from the signer's next
	# nonce), so it is in the job summary even if what follows fails.
	NONCE=$(cast nonce --rpc-url "$RPC" "$SIGNER")
	ADDR=$(cast compute-address --nonce "$NONCE" "$SIGNER" | grep -o '0x[0-9a-fA-F]\{40\}')
	info "deploying PCRegistry for $ENV on chain $CHAIN: publisher $SIGNER, guardian $GUARDIAN"
	summary "deploying PCRegistry for **$ENV** (chain $CHAIN) at \`$ADDR\` (nonce $NONCE of \`$SIGNER\`)"
	summary ""
	# From here a failure may leave a deployed contract unrecorded: say where it is,
	# and that a rerun would deploy a second one.
	unrecorded() {
		# shellcheck disable=SC2317 # run by the trap
		[ "$1" = 0 ] || summary "**Not recorded.** If a contract is at \`$ADDR\`${TX:+ (transaction \`$TX\`)}, do not rerun: that deploys another. Record it with ADOPT=$ADDR (workflow input adopt)."
	}
	trap 'unrecorded $?' EXIT
	RUN="broadcast/Deploy.s.sol/$CHAIN/run-latest.json"
	rm -f "$RUN"
	PUBLISHER=$SIGNER GUARDIAN=$GUARDIAN forge script script/Deploy.s.sol:Deploy \
		--rpc-url "$RPC" --private-key "$REGISTRY_PUBLISHER_KEY" --broadcast >&2 ||
		die "forge script failed"
	TX=$(jq -r '[.receipts[] | select(.contractAddress != null)][0].transactionHash' "$RUN")
	GOT=$(jq -r '[.receipts[] | select(.contractAddress != null)][0].contractAddress' "$RUN")
	summary "- transaction: \`$TX\`"
	[ "${GOT,,}" = "${ADDR,,}" ] || die "the contract is at $GOT, not the expected $ADDR"
fi

# Read everything back from the chain rather than trusting the script's output.
CODE=$(retry cast code --rpc-url "$RPC" "$ADDR") || die "cannot read the code at $ADDR"
[ "$CODE" != 0x ] || die "no contract at $ADDR"
FROM=$(retry call_json 'deployedAt()(uint64)') || die "cannot read deployedAt() of $ADDR"
[[ "$FROM" =~ ^[0-9]+$ ]] || die "deployedAt() of $ADDR is '$FROM'"
# The code is this repository's PCRegistry: the build's runtime code, with the one
# immutable (deployedAt) filled in. The build sets no metadata hash, so the rest is
# byte for byte.
WANT=$(forge inspect PCRegistry deployedBytecode)
WORD=$(printf '%064x' "$FROM")
[ "${CODE//$WORD/$(printf '0%.0s' {1..64})}" = "${WANT,,}" ] ||
	die "the code at $ADDR is not this repository's PCRegistry"
GOT_PUB=$(retry call_json 'publisher()(address)') || die "cannot read publisher() of $ADDR"
GOT_GUA=$(retry call_json 'guardian()(address)') || die "cannot read guardian() of $ADDR"
[ "${GOT_PUB,,}" = "${SIGNER,,}" ] || die "deployed publisher is $GOT_PUB, not $SIGNER"
[ "${GOT_GUA,,}" = "${GUARDIAN,,}" ] || die "deployed guardian is $GOT_GUA, not $GUARDIAN"
if [ -n "$TX" ]; then
	RCPT=$(retry cast receipt --json --rpc-url "$RPC" "$TX") || die "cannot read the receipt of $TX"
	RCPT_BLOCK=$(cast to-dec "$(jq -r .blockNumber <<<"$RCPT")")
	[ "$FROM" = "$RCPT_BLOCK" ] || die "deployedAt $FROM is not the deployment's block $RCPT_BLOCK"
fi
if [ -n "$PREV" ]; then
	PREV_FROM=$(jq -r --arg e "$ENV" '.[$e].deployments[-1].fromBlock' "$DEPLOYMENTS")
	[ "$FROM" -gt "$PREV_FROM" ] || die "$ADDR was deployed at block $FROM, not after the current deployment ($PREV, block $PREV_FROM)"
fi

tmp=$(mktemp)
jq --indent 2 --arg e "$ENV" --arg a "$ADDR" --argjson f "$FROM" '
	.[$e].deployments |= (
		(if length > 0 then .[-1].toBlock = $f else . end)
		+ [{address: $a, fromBlock: $f, toBlock: null}])' "$DEPLOYMENTS" >"$tmp"
mv "$tmp" "$DEPLOYMENTS"
trap - EXIT

summary "recorded PCRegistry for **$ENV** (chain $CHAIN)${ADOPT:+, adopted}"
summary ""
summary "- address: \`$ADDR\`"
summary "- fromBlock (deployedAt): $FROM"
summary "- publisher: \`$SIGNER\`, guardian: \`$GUARDIAN\`"
[ -z "$PREV" ] || summary "- replaces \`$PREV\`, which now ends at block $FROM"
echo "address=$ADDR" >>"${GITHUB_OUTPUT:-/dev/null}"
echo "from_block=$FROM" >>"${GITHUB_OUTPUT:-/dev/null}"
