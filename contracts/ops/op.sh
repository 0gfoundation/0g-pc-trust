#!/usr/bin/env bash
# op.sh ENV ACTION ARGS... — publish or retire a record in one environment's registry,
# signed by its publisher (REGISTRY_PUBLISHER_KEY), against the deployment in use.
#
#   op.sh ENV publish KIND DIGEST SCOPE VERSION CONTENT_URI REVIEW_URI
#   op.sh ENV retire RECORD_ID
#
# KIND is a number (README, Records); DIGEST a 0x-prefixed bytes32; SCOPE 0x-prefixed
# hex, `0x` (empty) for gateway and OS image records. Publishing a record that already
# exists succeeds without a transaction, so a rerun of a deployment is harmless.
#
# Revocation is not here: it is for the guardian, who acts directly (README,
# Permissions).
# shellcheck source=contracts/ops/lib.sh
source "$(dirname "$0")/lib.sh"

[ $# -ge 2 ] || die "usage: op.sh ENV publish|retire ARGS..."
ENV=$1 ACTION=$2
shift 2
setup "$ENV"
REG=$(current "$ENV")
[ -n "$REG" ] || die "$ENV has no deployment yet"
DSTACK=$(cast format-bytes32-string dstack)

# record ID: the record as JSON [kind, platform, digest, scopeHash, eff, ret, rev,
# compromisedFrom]; fails when there is none.
record() {
	cast call --json --rpc-url "$RPC" "$REG" 'getRecord(bytes32)((uint8,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64))' "$1" 2>/dev/null | jq -c '.[0]'
}

# Info strings go into a cast tuple literal: no quote, backslash or line break.
plain() { [[ "$1" != *[\"\\]* && "$1" != *$'\n'* ]] || die "$2 must not contain a quote, backslash or line break"; }

case "$ACTION" in
publish)
	[ $# -eq 6 ] || die "usage: op.sh ENV publish KIND DIGEST SCOPE VERSION CONTENT_URI REVIEW_URI"
	KIND=$1 DIGEST=$2 SCOPE=$3 VERSION=$4 CONTENT=$5 REVIEW=$6
	[[ "$KIND" =~ ^[0-9]+$ ]] && [ "$KIND" -le 255 ] || die "kind '$KIND' is not 0-255"
	is_bytes32 "$DIGEST" || die "digest '$DIGEST' is not 0x and 64 hex digits"
	is_hex "$SCOPE" || die "scope '$SCOPE' is not 0x-prefixed hex"
	plain "$VERSION" version
	plain "$CONTENT" "content URI"
	plain "$REVIEW" "review URI"
	ID=$(cast call --rpc-url "$RPC" "$REG" 'recordId(uint8,bytes32,bytes32,bytes)(bytes32)' "$KIND" "$DSTACK" "$DIGEST" "$SCOPE")
	if R=$(record "$ID"); then
		summary "record \`$ID\` is already published in $ENV ($REG): $R"
	else
		info "publishing kind $KIND digest $DIGEST in $ENV ($REG)"
		TX=$(send "$REG" 'publish(uint8,bytes32,bytes32,bytes,(string,string,string))' \
			"$KIND" "$DSTACK" "$DIGEST" "$SCOPE" "(\"$VERSION\",\"$CONTENT\",\"$REVIEW\")" | jq -r .transactionHash)
		R=$(record "$ID") || die "published, but getRecord($ID) fails"
		summary "published record \`$ID\` in **$ENV** ($REG), transaction \`$TX\`"
	fi
	EFF=$(jq -r '.[4]' <<<"$R")
	NOW=$(cast block-number --rpc-url "$RPC")
	if [ "$EFF" -gt "$NOW" ]; then
		summary "- effective from block $EFF (timelock: $((EFF - NOW)) blocks from now)"
	else
		summary "- effective from block $EFF"
	fi
	echo "record_id=$ID" >>"${GITHUB_OUTPUT:-/dev/null}"
	echo "eff=$EFF" >>"${GITHUB_OUTPUT:-/dev/null}"
	;;
retire)
	[ $# -eq 1 ] || die "usage: op.sh ENV retire RECORD_ID"
	ID=$1
	is_bytes32 "$ID" || die "record id '$ID' is not 0x and 64 hex digits"
	record "$ID" >/dev/null || die "record $ID is not in $ENV ($REG)"
	TX=$(send "$REG" 'retire(bytes32)' "$ID" | jq -r .transactionHash)
	summary "retired record \`$ID\` in **$ENV** ($REG), transaction \`$TX\`"
	;;
*) die "unknown action '$ACTION' (publish or retire)" ;;
esac
