#!/usr/bin/env bash
# superseded.sh ENV — prints whether main has moved past what this checkout would apply
# to ENV: true if main's tip, a descendant of HEAD, holds other files for it.
#
# An apply can wait days for its approval. Meanwhile a line it would publish may have
# been deleted on main; the push that did so has a run of its own, which applies main as
# it is now. A run from another branch is not compared: false.
set -euo pipefail
OPS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ $# -eq 1 ] || { echo "usage: superseded.sh ENV" >&2; exit 1; }
cd "${REPO_DIR:-$OPS_DIR/../..}"
BRANCH=${REGISTRY_BRANCH:-main}
git fetch -q origin "$BRANCH" || { echo "error: cannot fetch $BRANCH" >&2; exit 1; }
if git merge-base --is-ancestor HEAD FETCH_HEAD &&
	! git diff --quiet HEAD FETCH_HEAD -- "registry/$1" registry/provenance.json contracts/deployments.json; then
	echo true
else
	echo false
fi
