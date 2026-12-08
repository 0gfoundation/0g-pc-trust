#!/usr/bin/env bash
# deploy.sh ENV GUARDIAN — deploy PCRegistry for one environment and record it in
# deployments.json.
#
# The signing key (REGISTRY_PUBLISHER_KEY) becomes the publisher and pays for the
# transaction; GUARDIAN is a different party's address (see README, Permissions).
# An environment that already has a deployment is refused unless REPLACE=1, which
# ends the current deployment where the new one starts (README, Not upgradeable).
#
# The file is only edited here; committing it is the caller's job (the workflow
# opens a pull request).
# shellcheck source=contracts/ops/lib.sh
source "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "usage: deploy.sh ENV GUARDIAN"
ENV=$1 GUARDIAN=$2
is_address "$GUARDIAN" || die "guardian '$GUARDIAN' is not an address"
setup "$ENV"
[ "${GUARDIAN,,}" != "${SIGNER,,}" ] || die "the guardian must not be the publisher: it exists to revoke what a stolen publisher key publishes"

PREV=$(current "$ENV")
if [ -n "$PREV" ] && [ "${REPLACE:-}" != 1 ]; then
	die "$ENV already has a deployment ($PREV); set REPLACE=1 to replace it"
fi

info "deploying PCRegistry for $ENV on chain $CHAIN: publisher $SIGNER, guardian $GUARDIAN"
cd "$CONTRACTS_DIR" || die "cannot enter $CONTRACTS_DIR"
PUBLISHER=$SIGNER GUARDIAN=$GUARDIAN forge script script/Deploy.s.sol:Deploy \
	--rpc-url "$RPC" --private-key "$REGISTRY_PUBLISHER_KEY" --broadcast >&2
RUN="broadcast/Deploy.s.sol/$CHAIN/run-latest.json"
ADDR=$(jq -r '[.receipts[] | select(.contractAddress != null)][0].contractAddress' "$RUN")
TX=$(jq -r '[.receipts[] | select(.contractAddress != null)][0].transactionHash' "$RUN")
is_address "$ADDR" || die "no contract address in $RUN"

# Read everything back from the chain rather than trusting the script's output.
FROM=$(cast call --rpc-url "$RPC" "$ADDR" 'deployedAt()(uint64)')
GOT_PUB=$(cast call --rpc-url "$RPC" "$ADDR" 'publisher()(address)')
GOT_GUA=$(cast call --rpc-url "$RPC" "$ADDR" 'guardian()(address)')
[ "${GOT_PUB,,}" = "${SIGNER,,}" ] || die "deployed publisher is $GOT_PUB, not $SIGNER"
[ "${GOT_GUA,,}" = "${GUARDIAN,,}" ] || die "deployed guardian is $GOT_GUA, not $GUARDIAN"
RCPT_BLOCK=$(cast receipt --rpc-url "$RPC" "$TX" blockNumber)
[ "$FROM" = "$RCPT_BLOCK" ] || die "deployedAt $FROM is not the deployment's block $RCPT_BLOCK"

tmp=$(mktemp)
jq --indent 2 --arg e "$ENV" --arg a "$ADDR" --argjson f "$FROM" '
	.[$e].deployments |= (
		(if length > 0 then .[-1].toBlock = $f else . end)
		+ [{address: $a, fromBlock: $f, toBlock: null}])' "$DEPLOYMENTS" >"$tmp"
mv "$tmp" "$DEPLOYMENTS"

summary "deployed PCRegistry for **$ENV** (chain $CHAIN)"
summary ""
summary "- address: \`$ADDR\`"
summary "- fromBlock (deployedAt): $FROM"
summary "- transaction: \`$TX\`"
summary "- publisher: \`$SIGNER\`, guardian: \`$GUARDIAN\`"
[ -z "$PREV" ] || summary "- replaces \`$PREV\`, which now ends at block $FROM"
echo "address=$ADDR" >>"${GITHUB_OUTPUT:-/dev/null}"
echo "from_block=$FROM" >>"${GITHUB_OUTPUT:-/dev/null}"
