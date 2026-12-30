#!/usr/bin/env bash
# watch.sh ENV — whether an environment's registry holds what main's manifest lists,
# and nothing else: sync.sh ENV check, on main as it is now. Reads only, needs no key.
#
# What it is for: a record in force that no manifest ever listed was not published by
# the workflow, so the publisher's key is in someone else's hands. sync.sh says so on
# every run, but nothing runs it while no pull request is open.
#
# Tried TRIES times (default 3), WAIT seconds apart (default 60), each time on main
# fetched anew: a public RPC that fails once, or a pull request merged and applied
# while this was reading, is not a finding. Prints the last attempt's report.
#
# An environment with neither a deployment nor a manifest has nothing to watch.
# shellcheck source=contracts/ops/lib.sh
source "$(dirname "$0")/lib.sh"

[ $# -eq 1 ] || die "usage: watch.sh ENV"
ENV=$1
check_env "$ENV"
REGISTRY_DIR=${REGISTRY_DIR:-$(dirname "$CONTRACTS_DIR")/registry}
BRANCH=${REGISTRY_BRANCH:-main}
TRIES=${TRIES:-3}

if [ -z "$(current "$ENV")" ] && [ ! -e "$REGISTRY_DIR/$ENV/records.json" ]; then
	echo "$ENV has no registry deployment and no manifest: nothing to watch"
	exit 0
fi
for ((i = 1; i <= TRIES; i++)); do
	[ "$i" = 1 ] || sleep "${WAIT:-60}"
	git -C "$REGISTRY_DIR" pull -q --ff-only origin "$BRANCH" >&2 || info "cannot fetch $BRANCH; checking what is here"
	# sync.sh writes the job summary as it goes: here only the last attempt is shown.
	if out=$(GITHUB_STEP_SUMMARY='' "$OPS_DIR/sync.sh" "$ENV" check 2>&1); then
		echo "$out"
		exit 0
	fi
	info "attempt $i of $TRIES failed"
done
echo "$out"
exit 1
