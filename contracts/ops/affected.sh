#!/usr/bin/env bash
# affected.sh [BASE] — prints, as a JSON array, the environments that have a manifest
# (registry/ENV/records.json at HEAD); with BASE, only those the change from BASE to
# HEAD concerns: a change to the environment's own directory, or to a file they share.
#
# The workflow runs apply for these and no others: an environment whose apply waits for
# someone's approval must not ask for one each time another's records change.
#
# A BASE that is not a commit here (a new branch's is all zeros) prints them all.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1
[ -z "${REPO_DIR:-}" ] || cd "$REPO_DIR"

SHARED='registry/provenance\.json|contracts/deployments\.json|\.github/workflows/registry-records\.yml'
changed=
if [ -n "${1:-}" ] && git cat-file -e "$1^{commit}" 2>/dev/null; then
	changed=$(git diff --name-only --no-renames "$1" HEAD)
	all=
else
	all=1
fi
for m in registry/*/records.json; do
	[ -f "$m" ] || continue
	e=$(basename "$(dirname "$m")")
	if [ -n "$all" ] || grep -qE "^(registry/$e/|($SHARED)\$)" <<<"$changed"; then echo "$e"; fi
done | jq -Rnc '[inputs]'
