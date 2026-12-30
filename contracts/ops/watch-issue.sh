#!/usr/bin/env bash
# watch-issue.sh ENV success|failure REPORT RUN_URL — keeps one open issue per
# environment while watch.sh fails for it: opens it, comments when what the report
# finds changes (not every hour it stays the same), and closes it on a pass.
#
# Needs gh, GH_TOKEN and GITHUB_REPOSITORY.
set -euo pipefail

[ $# -eq 4 ] || { echo "usage: watch-issue.sh ENV success|failure REPORT RUN_URL" >&2; exit 1; }
ENV=$1 OUTCOME=$2 REPORT=$3 RUN=$4
TITLE="registry watch: $ENV's registry does not match its manifest"
REPO=repos/$GITHUB_REPOSITORY

# By the workflow's own account: anyone can open an issue with this title.
n=$(gh api "$REPO/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" |
	jq -r --arg t "$TITLE" '[.[] | select(.pull_request == null and .title == $t)][0].number // empty')

if [ "$OUTCOME" = success ]; then
	[ -n "$n" ] || exit 0
	gh api "$REPO/issues/$n/comments" -f body="The registry matches the manifest again; closing. Run: $RUN" >/dev/null
	gh api -X PATCH "$REPO/issues/$n" -f state=closed >/dev/null
	echo "closed #$n"
	exit 0
fi

# What the report finds: its bold cells and its errors. The rest lists records in order.
# None if the check was cut off before it wrote a report.
found=$(grep -sE '\*\*|^error:' "$REPORT" | grep -v '^registry records for' || true)
mark="<!-- $(sha256sum <<<"$found" | cut -c1-16) -->"
# GitHub refuses a body over 65,536 characters, and whoever holds a stolen key decides
# how many records there are to name: the first hundred, and how many more.
MAX=100
shown=$(head -n "$MAX" <<<"$found")
shown=${shown:0:40000}
total=$(wc -l <<<"$found")
[ "$total" -le "$MAX" ] || shown+="

… and $((total - MAX)) more: see the run."
body="$mark
The $ENV registry and \`registry/$ENV/records.json\` disagree, or one of them could not be read. Run: $RUN

${shown:-The report names no finding, or the check did not finish: see the run.}

**A record \"in force, but never listed\" was not published by this repository's workflow.** Treat the publisher's key as stolen: the guardian revokes the record, and the key is replaced (contracts/README.md, Permissions). Any other finding says what clears it."

# said: what the workflow has written on the issue so far, oldest first.
said() {
	gh api "$REPO/issues/$n" | jq -r '.body // ""'
	gh api --paginate "$REPO/issues/$n/comments?per_page=100" | jq -r '.[] | select(.user.login == "github-actions[bot]") | .body'
}
if [ -z "$n" ]; then
	gh api "$REPO/issues" -f title="$TITLE" -f body="$body" | jq -r '"opened #\(.number)"'
elif [ "$(said | grep -F -- '<!-- ' | tail -1)" = "$mark" ]; then
	echo "#$n already says so"
else
	gh api "$REPO/issues/$n/comments" -f body="$body" >/dev/null
	echo "commented on #$n"
fi
