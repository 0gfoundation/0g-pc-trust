# shellcheck shell=bash
# Shared by deploy.sh and op.sh. Sourced, not run.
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
	staging | testnet) ;;
	mainnet) die "mainnet is not operated by these scripts (its publisher is not decided)" ;;
	*) die "unknown environment '$1' (staging or testnet)" ;;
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

# setup ENV: sets CHAIN, RPC and SIGNER, and checks the endpoint serves that chain.
# shellcheck disable=SC2034 # the globals are read by the scripts that source this
setup() {
	check_env "$1"
	CHAIN=$(chain_of "$1")
	RPC=${RPC_URL:-$(default_rpc "$CHAIN")}
	local got
	got=$(cast chain-id --rpc-url "$RPC") || die "cannot reach $RPC"
	[ "$got" = "$CHAIN" ] || die "$RPC serves chain $got, but $1 is on chain $CHAIN"
	[ -n "${REGISTRY_PUBLISHER_KEY:-}" ] || die "REGISTRY_PUBLISHER_KEY is not set"
	SIGNER=$(cast wallet address --private-key "$REGISTRY_PUBLISHER_KEY")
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
send() {
	local to=$1
	shift
	local r
	r=$(cast send --json --rpc-url "$RPC" --private-key "$REGISTRY_PUBLISHER_KEY" "$to" "$@") || die "transaction failed: $1"
	[ "$(jq -r .status <<<"$r")" = "0x1" ] || die "transaction reverted: $(jq -r .transactionHash <<<"$r")"
	echo "$r"
}

# summary LINE: to stdout, and to the GitHub job summary when there is one.
summary() {
	echo "$*"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$*" >>"$GITHUB_STEP_SUMMARY"; fi
}
