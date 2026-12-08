#!/usr/bin/env bash
# sync.sh ENV check|apply — keep an environment's registry in step with
# registry/ENV/records.json (README, Publishing records).
#
#   check   reads only, needs no key. Validates the manifest, works out each record's
#           digest and id from its file, and says what apply would do. With BASE set
#           (a git ref, the pull request's base), also refuses changes to records
#           already merged: they can only gain "retired": true or "revoked": true.
#   apply   publishes the records not yet in the registry and retires the ones marked
#           retired. Digests come from the committed files, not the working tree. A
#           record is published only if the commit that added it to the manifest came
#           through a merged pull request, and its file's content too (the same pull
#           request, or an earlier one): reviewURI is that pull request, contentURI
#           the file at a commit of it that holds the content published. Signed by
#           REGISTRY_PUBLISHER_KEY.
#
# Both read every deployment of the environment, not only the current one. A record
# revoked in any of them must be marked "revoked" in the manifest, and one retired in
# any of them "retired" (or "revoked"); records so marked are never published again,
# so a replacement deployment receives only what is still in service. Revocation
# itself is the guardian's, outside CI: a record marked revoked but still trusted
# on chain is an error until the guardian revokes it.
#
# Environment, besides lib.sh's:
#   REGISTRY_DIR       the registry/ directory (default: beside contracts/)
#   BASE               check: the ref to compare with
#   GITHUB_REPOSITORY  apply: owner/name, for the pull request lookup and the URIs
#   GITHUB_SERVER_URL  default https://github.com
#   REGISTRY_BRANCH    the branch records are merged into (default main)
# shellcheck source=contracts/ops/lib.sh
source "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "usage: sync.sh ENV check|apply"
ENV=$1 MODE=$2
case "$MODE" in check | apply) ;; *) die "unknown mode '$MODE' (check or apply)" ;; esac
REGISTRY_DIR=${REGISTRY_DIR:-$(dirname "$CONTRACTS_DIR")/registry}
ENV_DIR=$REGISTRY_DIR/$ENV
MANIFEST=$ENV_DIR/records.json
[ -f "$MANIFEST" ] || die "no manifest at $MANIFEST"
GIT=(git -C "$ENV_DIR")
PREFIX=$("${GIT[@]}" rev-parse --show-prefix) || die "$ENV_DIR is not in a git repository"
SERVER=${GITHUB_SERVER_URL:-https://github.com}
BRANCH=${REGISTRY_BRANCH:-main}

if [ "$MODE" = apply ]; then setup "$ENV"; else setup_read "$ENV"; fi
REG=$(current "$ENV")
DSTACK=$(cast format-bytes32-string dstack)

jq -e '.records | type == "array"' "$MANIFEST" >/dev/null || die "$MANIFEST: .records is not a list"
jq -e '.records | all(type == "object" and (keys - ["kind", "version", "file", "provider", "retired", "revoked"] | length == 0))' "$MANIFEST" >/dev/null ||
	die "$MANIFEST: a record has a field other than kind, version, file, provider, retired, revoked"

sha256_hex() { printf '%b' "$(sed 's/../\\x&/g' <<<"$1")" | sha256sum | cut -c1-64; }

# content FILE [REV]: the bytes a record's digest is computed from. check reads the
# working tree (the pull request as it would merge); apply reads the file committed at
# REV (default HEAD), so what is published is what git holds.
content() {
	if [ "$MODE" = apply ]; then "${GIT[@]}" cat-file blob "${2:-HEAD}:./$1"; else cat -- "$ENV_DIR/$1"; fi
}

# regular FILE [REV]: FILE is a regular file, not a symlink and not under one: a link
# could keep its own text while what it points to changes. In apply, at REV.
regular() {
	if [ "$MODE" = apply ]; then
		[[ "$("${GIT[@]}" ls-tree "${2:-HEAD}" -- "./$1" | cut -c1-6)" =~ ^100(644|755)$ ]]
	else
		[ -f "$ENV_DIR/$1" ] && [ "$(realpath -- "$ENV_DIR/$1")" = "$(realpath -- "$ENV_DIR")/$1" ]
	fi
}

# digest_of KIND FILE: the record's digest, from the file (README, Records).
digest_of() {
	local h
	case "$1" in
	0 | 2)
		h=$(content "$2" | sha256sum) || die "cannot read $2"
		echo "0x${h:0:64}"
		;;
	1)
		local c m r1 r2
		c=$(content "$2") || die "cannot read $2"
		m=$(jq -r '.mrtd // empty' <<<"$c") r1=$(jq -r '.rtmr1 // empty' <<<"$c") r2=$(jq -r '.rtmr2 // empty' <<<"$c")
		for v in "$m" "$r1" "$r2"; do [[ "$v" =~ ^[0-9a-f]{96}$ ]] || die "$2: mrtd, rtmr1 and rtmr2 must each be 96 lowercase hex digits"; done
		echo "0x$(sha256_hex "$m$r1$r2")"
		;;
	esac
}

# The manifest, worked out: one line per record, tab-separated:
#   index kind digest scope id retired revoked version file
N=$(jq '.records | length' "$MANIFEST")
ROWS=()
declare -A SEEN
for ((i = 0; i < N; i++)); do
	e=$(jq -c ".records[$i]" "$MANIFEST")
	where="$MANIFEST record $i"
	case "$(jq -r .kind <<<"$e")" in
	GATEWAY) kind=0 ;;
	OS_IMAGE) kind=1 ;;
	PROVIDER_COMPOSE) kind=2 ;;
	*) die "$where: kind '$(jq -r .kind <<<"$e")' is not GATEWAY, OS_IMAGE or PROVIDER_COMPOSE" ;;
	esac
	version=$(jq -r '.version // empty' <<<"$e")
	file=$(jq -r '.file // empty' <<<"$e")
	retired=$(jq -r '.retired // false' <<<"$e")
	revoked=$(jq -r '.revoked // false' <<<"$e")
	provider=$(jq -r '.provider // empty' <<<"$e")
	[ -n "$version" ] || die "$where: no version"
	[[ "$version" != *[\"\\]* ]] || die "$where: the version must not contain a quote or backslash"
	[[ "$file" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "/$file/" != */../* && "/$file/" != */./* ]] || die "$where: file '$file' is not a path inside $ENV_DIR"
	[ -e "$ENV_DIR/$file" ] || die "$where: no file $ENV_DIR/$file"
	regular "$file" || die "$where: $file must be a regular file$([ "$MODE" = apply ] && echo " committed at HEAD"), not a symlink or under one"
	[[ "$retired" = true || "$retired" = false ]] || die "$where: retired must be true or false"
	[[ "$revoked" = true || "$revoked" = false ]] || die "$where: revoked must be true or false"
	if [ "$kind" = 2 ]; then
		is_address "$provider" || die "$where: a PROVIDER_COMPOSE record needs a provider address"
		scope=$(cast abi-encode 'f(address)' "$provider")
	else
		[ -z "$provider" ] || die "$where: only PROVIDER_COMPOSE records have a provider"
		scope=0x
	fi
	digest=$(digest_of "$kind" "$file")
	id=$(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' "$kind" "$DSTACK" "$digest" "$(cast keccak "$scope")")")
	[ -z "${SEEN[$id]:-}" ] || die "$where: the same record as record ${SEEN[$id]}"
	SEEN[$id]=$i
	ROWS+=("$i	$kind	$digest	$scope	$id	$retired	$revoked	$version	$file")
done

# Records already merged can only be retired or marked revoked: their file, kind, version and provider
# are what was reviewed, and may already be on chain. A record is matched by all of
# these, not by its file alone: two records may share a file (one compose, two
# providers), and entries may be reordered.
if [ "$MODE" = check ] && [ -n "${BASE:-}" ]; then
	if old=$("${GIT[@]}" show "$BASE:./records.json" 2>/dev/null); then
		M=$(jq '.records | length' <<<"$old")
		for ((j = 0; j < M; j++)); do
			o=$(jq -c ".records[$j]" <<<"$old")
			f=$(jq -r .file <<<"$o")
			what="the merged record $(jq -r '"\(.kind) \(.version) (\(.file)\(if .provider then ", provider \(.provider)" else "" end))"' <<<"$o")"
			jq -e --argjson o "$o" 'any(.records[]; del(.retired, .revoked) == ($o | del(.retired, .revoked)))' "$MANIFEST" >/dev/null ||
				die "$what was removed or changed; a merged record can only gain \"retired\": true or \"revoked\": true (add a new record instead)"
			for flag in retired revoked; do
				jq -e --argjson o "$o" --arg f "$flag" '($o[$f] // false | not) or any(.records[]; del(.retired, .revoked) == ($o | del(.retired, .revoked)) and .[$f] == true)' "$MANIFEST" >/dev/null ||
					die "$what is $flag; a merged record can only gain \"$flag\": true, not lose it"
			done
			"${GIT[@]}" diff --quiet "$BASE" -- "./$f" || die "$f changed; a merged record's file is what was reviewed: add a new file and record"
		done
	fi
fi

# pr_of COMMIT: the merged pull request COMMIT came through; fails if there is none.
# Works for rebase merges: GitHub maps each replayed commit to its pull request.
pr_of() {
	local url
	url=$(gh api "repos/$GITHUB_REPOSITORY/commits/$1/pulls" --jq "[.[] | select(.merged_at != null and .base.ref == \"$BRANCH\")][0].html_url // empty") ||
		die "cannot look up the pull request of $1"
	[ -n "$url" ] || die "$1 came through no pull request merged into $BRANCH: not publishing what it added"
	echo "$url"
}

# has REV ENTRY: the manifest at REV holds ENTRY (a record without "retired" and "revoked").
has() {
	"${GIT[@]}" show "$1:./records.json" 2>/dev/null | jq -e --argjson e "$2" 'any(.records[]?; del(.retired, .revoked) == $e)' >/dev/null 2>&1
}

# reviewed ENTRY FILE: prints "COMMIT PR_URL". PR_URL is the merged pull request whose
# commit added ENTRY to the manifest; COMMIT is where FILE got the content it has at
# HEAD, if that is later and in the same pull request, else that adding commit. Fails
# if the record, or FILE's current content, reached the branch any other way.
reviewed() {
	local c='' r f x u url
	# The newest commit, on the first-parent line, at which the manifest gained ENTRY.
	for r in $("${GIT[@]}" log --first-parent --format=%H -- ./records.json); do
		has "$r^" "$1" || { c=$r && break; }
	done
	[ -n "$c" ] || die "the record for $2 is not committed"
	url=$(pr_of "$c") || exit 1
	f=$("${GIT[@]}" log --first-parent -1 --format=%H -- "./$2")
	[ -n "$f" ] || die "$2 is not committed"
	x=$c
	if [ "$f" != "$c" ] && ! "${GIT[@]}" merge-base --is-ancestor "$f" "$c"; then
		u=$(pr_of "$f") || exit 1
		[ "$u" = "$url" ] || die "$2 was changed by $f ($u), after its record was added through $url: a published file is what its record's pull request reviewed"
		x=$f
	fi
	regular "$2" "$x" || die "$2 is not a regular file at $x"
	[ "$("${GIT[@]}" rev-parse "$x:./$2")" = "$("${GIT[@]}" rev-parse "HEAD:./$2")" ] || die "$2 at $x is not $2 at HEAD"
	echo "$x $url"
}

summary "registry records for **$ENV** ($MODE${REG:+, contract \`$REG\` on chain $CHAIN})"
summary ""
summary "| record | kind | version | digest | state |"
summary "| --- | --- | --- | --- | --- |"
# Every deployment of the environment, oldest first; the last is the current one.
mapfile -t DEPS < <(jq -r --arg e "$ENV" '.[$e].deployments[].address' "$DEPLOYMENTS")

# lookup ADDRESS ID: sets R to the record and returns 0, or returns 1 when there is
# none; stops when the registry cannot be read.
lookup() {
	R=$(get_record "$1" "$2") && return 0
	[ $? = 1 ] || exit 1
	return 1
}

fail=0
for row in "${ROWS[@]}"; do
	IFS=$'\t' read -r i kind digest scope id retired revoked version file <<<"$row"
	state=
	# Where the chain says this record was revoked or retired, in any deployment.
	was_rev='' was_ret=''
	for a in "${DEPS[@]}"; do
		lookup "$a" "$id" || continue
		[ "$(jq -r '.[6]' <<<"$R")" = 0 ] || was_rev+=" \`$a\`"
		[ "$(jq -r '.[5]' <<<"$R")" = 0 ] || was_ret+=" \`$a\`"
	done
	cur=false
	[ -z "$REG" ] || ! lookup "$REG" "$id" || cur=true
	if [ -n "$was_rev" ] && [ "$revoked" != true ]; then
		state="**revoked on chain (in$was_rev), but not marked \"revoked\" in the manifest**" fail=1
	elif [ -n "$was_ret" ] && [ "$retired" != true ] && [ "$revoked" != true ]; then
		state="**retired on chain (in$was_ret), but not marked \"retired\" in the manifest**" fail=1
	elif [ "$revoked" = true ] && [ $cur = true ] && [ "$(jq -r '.[6]' <<<"$R")" = 0 ]; then
		state="**marked revoked, but still trusted on chain: the guardian revokes it (README, Revocation)**" fail=1
	elif [ -z "$REG" ]; then
		state="no deployment yet"
	elif [ $cur = true ]; then
		ret=$(jq -r '.[5]' <<<"$R") rev=$(jq -r '.[6]' <<<"$R") comp=$(jq -r '.[7]' <<<"$R")
		if [ "$rev" != 0 ]; then
			state="revoked at block $rev"
			[ "$comp" = 0 ] || state+=", compromised from block $comp"
		elif [ "$ret" != 0 ]; then
			state="retired at block $ret"
		elif [ "$retired" = true ]; then
			if [ "$MODE" = apply ]; then
				"$OPS_DIR/op.sh" "$ENV" retire "$id" >&2
				state="retired now"
			else
				state="to retire"
			fi
		else
			state="published, effective from block $(jq -r '.[4]' <<<"$R")"
		fi
	elif [ "$revoked" = true ] || [ "$retired" = true ]; then
		# Not in this deployment, and no longer in service: never published again.
		state="not in this deployment ($([ "$revoked" = true ] && echo revoked || echo retired); not published again)"
	elif [ "$MODE" = apply ]; then
		entry=$(jq -c ".records[$i] | del(.retired, .revoked)" "$MANIFEST")
		read -r sha url < <(reviewed "$entry" "$file") || exit 1
		uri="$SERVER/$GITHUB_REPOSITORY/blob/$sha/$PREFIX$file"
		"$OPS_DIR/op.sh" "$ENV" publish "$kind" "$digest" "$scope" "$version" "$uri" "$url" >&2
		state="published now (review: $url)"
	else
		state="to publish"
	fi
	summary "| \`${id:0:10}…\` | $kind | $version | \`$digest\` | $state |"
done
[ $fail = 0 ] || die "the manifest and the registry disagree (above)"
