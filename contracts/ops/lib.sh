# shellcheck shell=bash
# Shared by deploy.sh, op.sh and sync.sh. Sourced, not run.
#
# Environment:
#   REGISTRY_PUBLISHER_KEY   private key that signs (the environment's publisher; it also pays gas)
#   RPC_URL        JSON-RPC endpoint; default: the public endpoint of the environment's chain
#   DEPLOYMENTS    deployments.json to read and update; default: the one beside this directory

set -euo pipefail

OPS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CONTRACTS_DIR=$(dirname "$OPS_DIR")
DEPLOYMENTS=${DEPLOYMENTS:-$CONTRACTS_DIR/deployments.json}

die() { echo "error: $*" >&2; exit 1; }
info() { echo "$*" >&2; }

# Only these environments can be operated from here. mainnet is left out on purpose:
# whether its publisher is a multisig is not decided, and until it is, nothing here
# holds a mainnet key.
check_env() {
	case "$1" in
	staging) ;;
	mainnet) die "mainnet is not operated by these scripts (its publisher is not decided)" ;;
	*) die "unknown environment '$1' (only staging)" ;;
	esac
	jq -e --arg e "$1" 'has($e)' "$DEPLOYMENTS" >/dev/null || die "$DEPLOYMENTS has no environment '$1'"
}

chain_of() { jq -r --arg e "$1" '.[$e].chainId' "$DEPLOYMENTS"; }

default_rpc() {
	case "$1" in
	16661) echo https://evmrpc.0g.ai ;;
	16602) echo https://evmrpc-testnet.0g.ai ;;
	*) die "no default RPC for chain $1: set RPC_URL" ;;
	esac
}

# setup_read ENV: sets CHAIN and RPC, and checks the endpoint serves that chain. No
# key: for reading only.
# shellcheck disable=SC2034 # the globals are read by the scripts that source this
setup_read() {
	check_env "$1"
	CHAIN=$(chain_of "$1")
	RPC=${RPC_URL:-$(default_rpc "$CHAIN")}
	local got
	got=$(cast chain-id --rpc-url "$RPC") || die "cannot reach $RPC"
	[ "$got" = "$CHAIN" ] || die "$RPC serves chain $got, but $1 is on chain $CHAIN"
}

# setup ENV: setup_read, and sets SIGNER from REGISTRY_PUBLISHER_KEY.
# shellcheck disable=SC2034
setup() {
	setup_read "$1"
	[ -n "${REGISTRY_PUBLISHER_KEY:-}" ] || die "REGISTRY_PUBLISHER_KEY is not set"
	SIGNER=$(cast wallet address --private-key "$REGISTRY_PUBLISHER_KEY")
}

# get_record ADDRESS ID: the record as JSON [kind, platform, digest, scopeHash, eff,
# ret, rev, compromisedFrom]. Returns 1 when the registry has no such record (getRecord
# reverts with UnknownRecord(id), selector 0xb21a3f05), and 2, saying why, when it
# cannot be read: an RPC failure must not pass for "not published".
get_record() {
	local out err
	err=$(mktemp)
	if out=$(cast call --json --rpc-url "$RPC" "$1" 'getRecord(bytes32)((uint8,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64))' "$2" 2>"$err") &&
		jq -ec '.[0] | arrays' <<<"$out"; then
		rm -f "$err"
		return 0
	fi
	out=$(cat "$err") && rm -f "$err"
	local id=${2,,}
	[[ "${out,,}" != *"0xb21a3f05${id#0x}"* ]] || return 1
	echo "error: cannot read record $2 from $1: $out" >&2
	return 2
}

# current ENV: the address of the deployment in use, or empty.
current() {
	jq -r --arg e "$1" '.[$e].deployments | if length == 0 then "" else .[-1].address end' "$DEPLOYMENTS"
}

is_address() { [[ "$1" =~ ^0x[0-9a-fA-F]{40}$ ]]; }
is_bytes32() { [[ "$1" =~ ^0x[0-9a-fA-F]{64}$ ]]; }
is_hex() { [[ "$1" =~ ^0x([0-9a-fA-F]{2})*$ ]]; }

# send ADDRESS SIG ARGS...: sends, waits for the receipt, fails on revert, prints the
# receipt as JSON.
#
# Not `cast send`: it exits as soon as the RPC answers a receipt query with null, and
# Galileo's public RPC does that for a transaction it has just mined, so a published
# record was reported as a failure. The transaction is signed here (a revert shows
# up now, in gas estimation), so its hash is known before it is sent, and the receipt
# is polled by that hash, whatever the RPC said about the sending.
send() {
	local to=$1
	shift
	local raw hash err r='' i
	raw=$(cast mktx --rpc-url "$RPC" --private-key "$REGISTRY_PUBLISHER_KEY" "$to" "$@") || die "transaction failed: $1"
	hash=$(cast keccak "$raw")
	err=$(cast publish --async --rpc-url "$RPC" "$raw" 2>&1 >/dev/null) || echo "sending $hash: $err; waiting for it anyway" >&2
	for ((i = 0; i < ${SEND_WAIT:-90}; i++)); do
		r=$(cast receipt --async --json --rpc-url "$RPC" "$hash" 2>/dev/null) && [ -n "$r" ] && [ "$r" != null ] && break
		r=''
		sleep 2
	done
	[ -n "$r" ] || die "transaction failed: $1: $hash was not mined${err:+ ($err)}"
	[ "$(jq -r .status <<<"$r")" = "0x1" ] || die "transaction reverted: $hash"
	echo "$r"
}

# summary LINE: to stdout, and to the GitHub job summary when there is one.
summary() {
	echo "$*"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$*" >>"$GITHUB_STEP_SUMMARY"; fi
}
