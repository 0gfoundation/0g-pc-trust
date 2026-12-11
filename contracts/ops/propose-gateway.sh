#!/usr/bin/env bash
# propose-gateway.sh — open the pull request that adds a GATEWAY record: a gateway
# CVM's app-compose.json, byte for byte, as registry/<env>/gateway/<file>.json, and its
# line in registry/<env>/records.json (registry/README.md, Gateway).
#
# The file is gateway/<version>-<first 12 hex of the compose hash>.json: one release
# can have more than one app-compose (other env keys, or the same in another order, give another hash), and the
# name says which, so it is known before the pull request exists.
#
# The file comes from the 0g-pc-e2ee Phala deploy workflow: a dry run asks the platform
# for the app-compose the CVM would boot with (POST /cvms/provision, which creates
# nothing) and uploads it as an artifact. A real deploy is refused until this record is
# in force, so the order is: dry run, this pull request, merge (registry-records then
# publishes it), the real deploy.
#
#   ops/propose-gateway.sh --env staging --version release-2026.12.03.1 --from-run <run url or id>
#   ops/propose-gateway.sh --env staging --version release-2026.12.03.1 --file app-compose.json
#
# Run from a clone of this repository with a clean working tree; `gh` must be logged in
# as someone who can push a branch here (it downloads the artifact and opens the pull
# request). The workflow can run it too, with an App token, when one is configured.
#
# Flags:
#   --env ENV        staging or mainnet (required)
#   --version TAG    the gateway release the compose is from (required): the record's
#                    version, and its file's name
#   --file PATH      the app-compose.json
#   --from-run RUN   or: the deploy run whose artifact holds it (a run id or its URL)
#   --run-url URL    the run to name in the pull request (default: --from-run's)
#   --assignee LOGIN assign the pull request
#   --no-pr          only write the file and the line into the working tree
#
# It changes nothing when the app-compose is already a record's file (same digest) or a
# pull request branch for it already exists, and refuses a file that is not an
# app-compose.json.
set -euo pipefail

E2EE_REPO=${E2EE_REPO:-0gfoundation/0g-pc-e2ee}

die() {
	echo "propose-gateway: $*" >&2
	exit 1
}
info() { echo "propose-gateway: $*" >&2; }

ENV="" VERSION="" FILE="" RUN="" RUN_URL="" ASSIGNEE="" NO_PR=0
while [ $# -gt 0 ]; do
	case "$1" in
	--env) ENV=${2:?}; shift ;;
	--version) VERSION=${2:?}; shift ;;
	--file) FILE=${2:?}; shift ;;
	--from-run) RUN=${2:?}; shift ;;
	--run-url) RUN_URL=${2:?}; shift ;;
	--assignee) ASSIGNEE=${2:?}; shift ;;
	--no-pr) NO_PR=1 ;;
	-h | --help)
		sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown argument: $1 (try --help)" ;;
	esac
	shift
done
case "$ENV" in staging | mainnet) ;; *) die "--env must be staging or mainnet" ;; esac
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "--version must be a release tag such as release-2026.12.03.1"
if { [ -n "$FILE" ] && [ -n "$RUN" ]; } || { [ -z "$FILE" ] && [ -z "$RUN" ]; }; then
	die "give one of --file and --from-run"
fi
command -v jq >/dev/null || die "needs jq"

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || die "run it inside a clone of this repository"
cd "$ROOT"
ENV_DIR=registry/$ENV
MANIFEST=$ENV_DIR/records.json
[ -f "$MANIFEST" ] || die "no $MANIFEST"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [ -n "$RUN" ]; then
	command -v gh >/dev/null || die "--from-run needs gh"
	id=${RUN%%\?*}
	id=${id%/}
	id=${id##*/runs/}
	id=${id%%/*}
	[[ "$id" =~ ^[0-9]+$ ]] || die "--from-run: '$RUN' is not a run id or a run URL"
	[ -n "$RUN_URL" ] || RUN_URL=https://github.com/$E2EE_REPO/actions/runs/$id
	gh run download "$id" -R "$E2EE_REPO" --pattern 'app-compose-*' --dir "$TMP/run" >&2 ||
		die "could not download an app-compose-* artifact of run $id in $E2EE_REPO"
	mapfile -t found < <(find "$TMP/run" -type f -name '*.json')
	[ "${#found[@]}" = 1 ] || die "run $id has ${#found[@]} app-compose files, want exactly one"
	FILE=${found[0]}
fi
[ -f "$FILE" ] || die "no file $FILE"

# The record's file is the app-compose byte for byte: what it is is checked, nothing
# in it is rewritten.
jq -e 'type == "object" and (.docker_compose_file | type == "string") and (.allowed_envs | type == "array")' "$FILE" >/dev/null 2>&1 ||
	die "$FILE is not an app-compose.json (an object with docker_compose_file and allowed_envs)"
DIGEST=$(sha256sum "$FILE" | cut -d' ' -f1)
info "app-compose $FILE: compose hash $DIGEST"
BRANCH=gateway-record/$ENV/$VERSION-${DIGEST:0:12}

# The pull request is cut from main, and what main already holds is what decides.
ORIG=""
nothing() {
	info "$*; nothing to do"
	if [ -n "$ORIG" ]; then
		git switch -q "$ORIG"
		git branch -q -D "$BRANCH"
	fi
	exit 0
}
if [ "$NO_PR" = 0 ]; then
	command -v gh >/dev/null || die "needs gh to open the pull request (or pass --no-pr)"
	[ -z "$(git status --porcelain)" ] || die "the working tree is not clean"
	if git ls-remote --exit-code --heads origin "$BRANCH" >/dev/null 2>&1; then
		info "branch $BRANCH already exists on origin: its pull request is open or was merged; nothing to do"
		exit 0
	fi
	git fetch -q origin main
	ORIG=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)
	git switch -q -c "$BRANCH" origin/main
	[ -f "$MANIFEST" ] || nothing "no $MANIFEST on main"
fi

# Already a record's file? Then there is nothing to propose.
while IFS=$'\t' read -r version file; do
	[ -f "$ENV_DIR/$file" ] || continue
	if [ "$(sha256sum "$ENV_DIR/$file" | cut -d' ' -f1)" = "$DIGEST" ]; then
		nothing "already a record in $MANIFEST: $version ($file)"
	fi
done < <(jq -r '.records[] | select(.kind == "GATEWAY") | [.version, .file] | @tsv' "$MANIFEST")

NAME=gateway/$VERSION-${DIGEST:0:12}.json
if [ -e "$ENV_DIR/$NAME" ] && ! cmp -s "$ENV_DIR/$NAME" "$FILE"; then
	die "$ENV_DIR/$NAME exists with other content"
fi
# The line, in the manifest's one-record-per-line layout: after the last GATEWAY line
# (or the last record), so the diff is that one line (and a comma).
LINE=$(jq -cn --arg v "$VERSION" --arg f "$NAME" '{kind: "GATEWAY", version: $v, file: $f}' |
	sed 's/":/": /g; s/,"/, "/g')
cp "$MANIFEST" "$TMP/before.json"
awk -v line="$LINE" '
	{ lines[NR] = $0 }
	/^[[:space:]]*\{"kind": *"/ { last = NR; if ($0 ~ /"kind": *"GATEWAY"/) gw = NR }
	/^[[:space:]]*\][[:space:]]*$/ && !endl { endl = NR }
	END {
		at = gw ? gw : last
		if (!endl) exit 2
		for (i = 1; i <= NR; i++) {
			if (!at && i == endl) print "    " line
			out = lines[i]
			if (i == at && out !~ /,[[:space:]]*$/) out = out ","
			print out
			if (i == at) print "    " line (at == last ? "" : ",")
		}
	}' "$TMP/before.json" >"$MANIFEST" || die "$MANIFEST: not in the one-record-per-line layout; add the line by hand"
# The edit must be exactly the old records plus this one.
jq -e --slurpfile old "$TMP/before.json" --argjson new "$(jq -cn --arg v "$VERSION" --arg f "$NAME" '{kind: "GATEWAY", version: $v, file: $f}')" \
	'(.records | sort_by(.file, .kind)) == ($old[0].records + [$new] | sort_by(.file, .kind)) and (del(.records) == ($old[0] | del(.records)))' \
	"$MANIFEST" >/dev/null || {
	cp "$TMP/before.json" "$MANIFEST"
	die "$MANIFEST: adding the line did not give the old records plus the new one; add it by hand"
}
mkdir -p "$ENV_DIR/gateway"
cp "$FILE" "$ENV_DIR/$NAME"
info "added $ENV_DIR/$NAME and its line in $MANIFEST"
[ "$NO_PR" = 0 ] || exit 0

ENVS=$(jq -r '.allowed_envs[]' "$FILE")
# For the reviewer: the platform's pre-launch script (root code the CVM runs before the
# compose, which the platform fills in), and everything but the compose that differs
# from the newest GATEWAY record already here.
script_line() { # FILE → "vX.Y.Z, sha256 …" or "none"
	if [ "$(jq -r '.pre_launch_script // "" | length' "$1")" = 0 ]; then
		echo none
		return
	fi
	local v
	v=$(jq -j .pre_launch_script "$1" | grep -o 'Pre-Launch Script v[0-9][0-9.]*' | head -n1 | sed 's/.* //' || true)
	echo "${v:-no version line}, sha256 $(jq -j .pre_launch_script "$1" | sha256sum | cut -d' ' -f1)"
}
PRE=$(script_line "$FILE")
PREV=$(jq -r '[.records[] | select(.kind == "GATEWAY") | .file] | last // empty' "$TMP/before.json")
DIFF=""
if [ -n "$PREV" ] && [ -f "$ENV_DIR/$PREV" ]; then
	DIFF=$(jq -r --slurpfile old "$ENV_DIR/$PREV" '
		. as $new | $old[0] as $old
		| ([$new, $old] | map(keys) | add | unique) - ["docker_compose_file"]
		| map(select($new[.] != $old[.]))
		| .[]
		| if . == "pre_launch_script" then "- `pre_launch_script`: another script (above)"
		  elif . == "allowed_envs" then
		    "- `allowed_envs`: "
		    + ([($new.allowed_envs // []) - ($old.allowed_envs // []) | .[] | "+`\(.)`"]
		       + [($old.allowed_envs // []) - ($new.allowed_envs // []) | .[] | "-`\(.)`"]
		       | if length == 0 then "the same keys in another order" else join(" ") end)
		  else "- `\(.)`: `\($old[.] | tojson)` → `\($new[.] | tojson)`" end' "$FILE")
fi
TITLE="feat(registry): $ENV gateway $VERSION"
git add -- "$MANIFEST" "$ENV_DIR/$NAME"
git commit -q -m "$TITLE" -m "The app-compose a CVM of gateway $VERSION boots with on $ENV, compose hash $DIGEST.${RUN_URL:+

From $RUN_URL.}"
git push -q -u origin "$BRANCH"

{
	echo "Adds the GATEWAY record for gateway \`$VERSION\` on **$ENV**: \`$ENV_DIR/$NAME\`, the CVM's \`app-compose.json\` byte for byte."
	echo
	echo "| | |"
	echo "|---|---|"
	echo "| compose hash | \`$DIGEST\` |"
	[ -z "$RUN_URL" ] || echo "| from | $RUN_URL (the platform's provision answer, before any CVM exists) |"
	if [ -n "$PREV" ]; then
		echo "| pre-launch script | $PRE (\`$PREV\`: $(script_line "$ENV_DIR/$PREV")) |"
	else
		echo "| pre-launch script | $PRE |"
	fi
	echo
	echo "The real deploy of this release is refused until this record is in force: merge, let **registry records** publish it, then deploy."
	echo
	echo "### Checked before merging (registry/README.md, Gateway)"
	echo
	echo "1. **The file is what will run.** Its SHA-256 is the \`compose_hash\` the platform returned for this compose and these env keys; the deploy checks the CVM it creates against this record, and \`pcverify\` against the live domain afterwards."
	echo "2. **It is a release.** \`docker_compose_file\` is byte-equal to \`docker-compose.release.yml\` of [\`$VERSION\`](https://github.com/$E2EE_REPO/releases/tag/$VERSION)."
	echo "3. **Its images are ours or reviewed.** \`registry-check\` below."
	echo "4. **\`allowed_envs\` is accounted for.** Say what each one changes:"
	echo
	while read -r k; do [ -z "$k" ] || echo "   - \`$k\`: "; done <<<"$ENVS"
	if [ -n "$PREV" ]; then
		echo "5. **Nothing else changed unexplained.** Besides \`docker_compose_file\`, what differs from the newest GATEWAY record here, \`$PREV\`:"
		echo
		if [ -n "$DIFF" ]; then
			while IFS= read -r l; do echo "   $l"; done <<<"$DIFF"
		else
			echo "   nothing."
		fi
		case "$DIFF" in *pre_launch_script*)
			echo
			echo "   The pre-launch script runs as root before the compose. Read what changed:"
			echo
			echo "   \`\`\`sh"
			echo "   diff <(jq -j .pre_launch_script $ENV_DIR/$PREV) <(jq -j .pre_launch_script $ENV_DIR/$NAME)"
			echo "   \`\`\`"
			;;
		esac
	fi
} >"$TMP/body.md"
args=(--base main --head "$BRANCH" --title "$TITLE" --body-file "$TMP/body.md")
[ -z "$ASSIGNEE" ] || args+=(--assignee "$ASSIGNEE")
gh pr create "${args[@]}"
