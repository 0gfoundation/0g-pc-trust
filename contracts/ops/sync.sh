#!/usr/bin/env bash
# sync.sh ENV check|apply — make an environment's registry trust what
# registry/ENV/records.json lists (README, Publishing records).
#
# The manifest lists the records in service now, and nothing else: a record is retired
# by deleting its line. The history is on chain (Published, Retired, Revoked) and in git.
#
#   check   reads only, needs no key. Validates the manifest, works out each record's
#           digest and id from its file, and says what apply would do: what it
#           publishes and what it retires. With BASE set (the pull request's base), also
#           refuses changes to a file a merged record points to: a changed compose is
#           a new file and a new record.
#   apply   publishes the listed records not in the registry yet, and retires the
#           effective records it no longer lists. Both are traced to a pull request
#           merged into main, whatever branch apply runs on. Digests come from the committed
#           files, not the working tree. A record is published only if the commit that
#           added it to the manifest came through a merged pull request, and its file's
#           content too (the same pull request, or an earlier one): reviewURI is that
#           pull request, contentURI the file at a commit of it that holds the content
#           published. A record is retired only if the commit that deleted its line
#           came through a merged pull request labelled registry-retire: a retired
#           record is never approved again (an OS image cannot even be re-approved
#           with other bytes), so deleting a line must be meant. A record in force
#           that the manifest never listed is an error, for the guardian.
#
# Both check the build provenance of the images in a GATEWAY record that no deployment
# has approved yet (registry/provenance.json; README, Build provenance): each image
# pinned by digest, and each of ours built by the workflow the policy names, from a
# commit on its branch, on a GitHub-hosted runner. apply does not publish one that fails.
# The policy's `exempt` names the images let through without it, each in one record.
#
# Both read every deployment of the environment. A listed record that was retired or
# revoked in any of them is an error: it is never approved again. After a guardian
# revocation (outside CI), the pull request deleting its line is what clears that.
# So a replacement deployment receives exactly the records in service.
#
# Environment, besides lib.sh's:
#   REGISTRY_DIR       the registry/ directory (default: beside contracts/)
#   BASE               check: the pull request's base, to compare with
#   PR_LABELS          check: the pull request's labels, comma-separated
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

if [ "$MODE" = apply ]; then
	setup "$ENV"
	# apply acts on what main holds: the manifest and the files as committed.
	"${GIT[@]}" diff --quiet HEAD -- . || die "$ENV_DIR has uncommitted changes; apply acts on what is committed"
else
	setup_read "$ENV"
fi
REG=$(current "$ENV")
DSTACK=$(cast format-bytes32-string dstack)

jq -e '.records | type == "array"' "$MANIFEST" >/dev/null || die "$MANIFEST: .records is not a list"
jq -e '.records | all(type == "object" and (keys - ["kind", "version", "file", "provider"] | length == 0))' "$MANIFEST" >/dev/null ||
	die "$MANIFEST: a record has a field other than kind, version, file and provider"

sha256_hex() { printf '%b' "$(sed 's/../\\x&/g' <<<"$1")" | sha256sum | cut -c1-64; }

# content FILE [REV]: the bytes a record's digest is computed from: the file committed
# at REV if given; else in apply at HEAD, so what is published is what git holds, and
# in check the working tree (the pull request as it would merge).
content() {
	if [ -n "${2:-}" ]; then
		"${GIT[@]}" cat-file blob "$2:./$1"
	elif [ "$MODE" = apply ]; then
		"${GIT[@]}" cat-file blob "HEAD:./$1"
	else
		cat -- "$ENV_DIR/$1"
	fi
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

# digest_of KIND FILE [REV]: the record's digest, from the file (README, Records).
digest_of() {
	local h
	case "$1" in
	0 | 2 | 4 | 5)
		h=$(content "$2" "${3:-}" | sha256sum) || die "cannot read $2"
		echo "0x${h:0:64}"
		;;
	1 | 3)
		local c m r1 r2
		c=$(content "$2" "${3:-}") || die "cannot read $2"
		m=$(jq -r '.mrtd // empty' <<<"$c") r1=$(jq -r '.rtmr1 // empty' <<<"$c") r2=$(jq -r '.rtmr2 // empty' <<<"$c")
		for v in "$m" "$r1" "$r2"; do [[ "$v" =~ ^[0-9a-f]{96}$ ]] || die "$2: mrtd, rtmr1 and rtmr2 must each be 96 lowercase hex digits"; done
		echo "0x$(sha256_hex "$m$r1$r2")"
		;;
	esac
}

# record_id KIND DIGEST PROVIDER: the record's scope (README, Records) and id, on one line.
record_id() {
	local scope=0x
	[ -z "$3" ] || scope=$(cast abi-encode 'f(address)' "$3")
	echo "$scope $(cast keccak "$(cast abi-encode 'f(uint8,bytes32,bytes32,bytes32)' "$1" "$DSTACK" "$2" "$(cast keccak "$scope")")")"
}
kind_of() {
	case "$1" in GATEWAY) echo 0 ;; OS_IMAGE) echo 1 ;; PROVIDER_COMPOSE) echo 2 ;; PROVIDER_OS_IMAGE) echo 3 ;; PROVIDER_TEETLS_COMPOSE) echo 4 ;; PROVIDER_TOOL_COMPOSE) echo 5 ;; *) return 1 ;; esac
}

# The manifest, worked out: one line per record, tab-separated:
#   index kind digest scope id version file
N=$(jq '.records | length' "$MANIFEST")
ROWS=()
declare -A SEEN
for ((i = 0; i < N; i++)); do
	e=$(jq -c ".records[$i]" "$MANIFEST")
	where="$MANIFEST record $i"
	kind=$(kind_of "$(jq -r .kind <<<"$e")") || die "$where: kind '$(jq -r .kind <<<"$e")' is not GATEWAY, OS_IMAGE, PROVIDER_COMPOSE, PROVIDER_OS_IMAGE, PROVIDER_TEETLS_COMPOSE or PROVIDER_TOOL_COMPOSE"
	version=$(jq -r '.version // empty' <<<"$e")
	file=$(jq -r '.file // empty' <<<"$e")
	provider=$(jq -r '.provider // empty' <<<"$e")
	[ -n "$version" ] || die "$where: no version"
	[[ "$version" != *[\"\\]* ]] || die "$where: the version must not contain a quote or backslash"
	[[ "$file" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "/$file/" != */../* && "/$file/" != */./* ]] || die "$where: file '$file' is not a path inside $ENV_DIR"
	[ -e "$ENV_DIR/$file" ] || die "$where: no file $ENV_DIR/$file"
	regular "$file" || die "$where: $file must be a regular file$([ "$MODE" = apply ] && echo " committed at HEAD"), not a symlink or under one"
	if [ "$kind" = 2 ]; then
		is_address "$provider" || die "$where: a PROVIDER_COMPOSE record needs a provider address"
	else
		[ -z "$provider" ] || die "$where: only PROVIDER_COMPOSE records have a provider"
	fi
	digest=$(digest_of "$kind" "$file")
	read -r scope id < <(record_id "$kind" "$digest" "$provider")
	[ -z "${SEEN[$id]:-}" ] || die "$where: the same record as record ${SEEN[$id]}"
	SEEN[$id]=$i
	ROWS+=("$i	$kind	$digest	$scope	$id	$version	$file")
done

OLD=
[ -z "${BASE:-}" ] || OLD=$("${GIT[@]}" show "$BASE:./records.json" 2>/dev/null) || OLD=

# A file a merged record points to is what was reviewed: it may be deleted (with its
# record's line), never changed. A changed compose is a new file and a new record.
if [ "$MODE" = check ] && [ -n "$OLD" ]; then
	while read -r f; do
		[ -e "$ENV_DIR/$f" ] || [ -L "$ENV_DIR/$f" ] || continue
		"${GIT[@]}" diff --quiet "$BASE" -- "./$f" || die "$f changed; a merged record's file is what was reviewed: add a new file and record, and delete the old line to retire the old one"
	done < <(jq -r '.records[]?.file' <<<"$OLD" | sort -u)
fi

RETIRE_LABEL=registry-retire

# pr_info COMMIT: "URL LABELS" (labels comma-separated) of the merged pull request
# COMMIT came through; fails if there is none. Works for rebase merges: GitHub maps
# each replayed commit to its pull request.
pr_info() {
	local pr
	pr=$(gh api "repos/$GITHUB_REPOSITORY/commits/$1/pulls" --jq "[.[] | select(.merged_at != null and .base.ref == \"$BRANCH\")][0] // empty | \"\\(.html_url) \\([.labels[].name] | join(\",\"))\"") ||
		die "cannot look up the pull request of $1"
	[ -n "$pr" ] || die "$1 came through no pull request merged into $BRANCH: not acting on it"
	echo "$pr"
}
pr_of() { local pr; pr=$(pr_info "$1") || exit 1; echo "${pr%% *}"; }

# ids_at REV: fills AT with the records the manifest at REV lists, id -> "version
# (file)". Ids are cached by kind, file blob and provider: walking history computes
# each once.
declare -A IDCACHE AT
ids_at() {
	local m k v f p b key d
	AT=()
	m=$("${GIT[@]}" show "$1:./records.json" 2>/dev/null) || return 0
	while IFS=$'\t' read -r k v f p; do
		k=$(kind_of "$k") || continue
		b=$("${GIT[@]}" rev-parse -q --verify "$1:./$f" 2>/dev/null) || continue
		key="$k:$b:$p"
		if [ -z "${IDCACHE[$key]:-}" ]; then
			d=$(digest_of "$k" "$f" "$1" 2>/dev/null) || continue
			read -r _ "IDCACHE[$key]" < <(record_id "$k" "$d" "$p")
		fi
		AT[${IDCACHE[$key]}]="$v ($f)"
	done < <(jq -r '.records[]? | [.kind, .version, .file, .provider // ""] | @tsv' <<<"$m" 2>/dev/null)
}

# removed_by ID: sets GONE to the newest commit, on the first-parent line, at which the
# manifest stopped listing ID, and NAME to what it listed it as; fails if no commit
# ever listed it. In check, a line HEAD still lists is deleted by the change checked.
removed_by() {
	local r
	ids_at HEAD
	if [ -n "${AT[$1]:-}" ]; then
		GONE=worktree NAME=${AT[$1]}
		return 0
	fi
	for r in $("${GIT[@]}" log --first-parent --format=%H -- .); do
		ids_at "$r^"
		[ -n "${AT[$1]:-}" ] || continue
		GONE=$r NAME=${AT[$1]}
		return 0
	done
	return 1
}

# has REV ENTRY: the manifest at REV lists ENTRY.
has() {
	"${GIT[@]}" show "$1:./records.json" 2>/dev/null | jq -e --argjson e "$2" 'any(.records[]?; . == $e)' >/dev/null 2>&1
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
	if [ "$f" != "$c" ]; then
		# The content came in another commit: it too came through a merged pull
		# request, before the record's, or within it.
		u=$(pr_of "$f") || exit 1
		if ! "${GIT[@]}" merge-base --is-ancestor "$f" "$c"; then
			[ "$u" = "$url" ] || die "$2 was changed by $f ($u), after its record was added through $url: a published file is what its record's pull request reviewed"
			x=$f
		fi
	fi
	regular "$2" "$x" || die "$2 is not a regular file at $x"
	[ "$("${GIT[@]}" rev-parse "$x:./$2")" = "$("${GIT[@]}" rev-parse "HEAD:./$2")" ] || die "$2 at $x is not $2 at HEAD"
	echo "$x $url"
}

# --- Build provenance (README, Build provenance).
# The policy as committed (apply) or in the working tree (check), read once.
POLICY=
policy() {
	[ -z "$POLICY" ] || return 0
	if [ "$MODE" = apply ]; then
		POLICY=$(git -C "$REGISTRY_DIR" show HEAD:./provenance.json 2>/dev/null) || die "no build provenance policy committed at $REGISTRY_DIR/provenance.json"
	else
		POLICY=$(cat -- "$REGISTRY_DIR/provenance.json" 2>/dev/null) || die "no build provenance policy at $REGISTRY_DIR/provenance.json"
	fi
	jq -e '(.owned | type == "string" and length > 0) and (.images | type == "array")
		and (.images | all(type == "object" and (.name | type == "string") and (.repo | type == "string")
			and (.branch | type == "string") and (.workflows | type == "array" and length > 0 and all(type == "string"))))' <<<"$POLICY" >/dev/null ||
		die "$REGISTRY_DIR/provenance.json: needs owned, and images of name, repo, workflows and branch"
	# Exact values only, so that an entry can never cover more than one image of one record.
	jq -e '.exempt // [] | type == "array" and all(type == "object" and (.environment | type == "string" and test("^[a-z]+$"))
			and (.digest | type == "string" and test("^0x[0-9a-f]{64}$"))
			and (.image | type == "string" and test("^[^@[:space:]]+@sha256:[0-9a-f]{64}$"))
			and (.why | type == "string" and length > 0))' <<<"$POLICY" >/dev/null ||
		die "$REGISTRY_DIR/provenance.json: an exempt entry needs environment, digest (0x…), image (name@sha256:…) and why"
}

# image_provenance IMAGE RECORD_DIGEST: prints what IMAGE (NAME@sha256:DIGEST) is, in
# the record of RECORD_DIGEST; fails, printing why, if it is refused.
image_provenance() {
	local name digest last p repo branch re out cert commit st why
	[[ "$1" =~ ^([^@[:space:]]+)@(sha256:[0-9a-f]{64})$ ]] || { echo "**not pinned by digest**"; return 1; }
	name=${BASH_REMATCH[1]} digest=${BASH_REMATCH[2]}
	last=${name##*/}
	[[ "$last" != *:* ]] || name=${name%:*}
	p=$(jq -c --arg n "$name" '[.images[] | select(.name == $n)][0] // empty' <<<"$POLICY")
	if [ -z "$p" ]; then
		[[ "$name" == "$(jq -r .owned <<<"$POLICY")"* ]] && { echo "**ours, but no entry in provenance.json names it**"; return 1; }
		echo "a third party's: pinned by digest, provenance not checked"
		return 0
	fi
	repo=$(jq -r .repo <<<"$p") branch=$(jq -r .branch <<<"$p")
	if ! out=$(gh attestation verify "oci://$name@$digest" --repo "$repo" --deny-self-hosted-runners --format json 2>/dev/null); then
		why=$(jq -r --arg e "$ENV" --arg d "$2" --arg i "$name@$digest" \
			'[.exempt // [] | .[] | select(.environment == $e and .digest == $d and .image == $i)][0].why // empty' <<<"$POLICY")
		[ -z "$why" ] || { echo "**no build provenance, exempt:** ${why//|/\\|}"; return 0; }
		echo "**no build provenance from \`$repo\` that verifies:** $(gh attestation verify "oci://$name@$digest" --repo "$repo" --deny-self-hosted-runners 2>&1 >/dev/null | grep . | tail -1)"
		return 1
	fi
	# The signer, exactly: one of the policy's workflows of repo, at any ref.
	re=$(jq -r '"^https://github\\.com/" + (.repo | gsub("\\."; "\\.")) + "/(" + ([.workflows[] | gsub("\\."; "\\.")] | join("|")) + ")@refs/"' <<<"$p")
	cert=$(jq -c --arg re "$re" '[.[].verificationResult.signature.certificate | select(.buildSignerURI | test($re))][0] // empty' <<<"$out" 2>/dev/null)
	if [ -z "$cert" ]; then
		echo "**signed by $(jq -r '[.[].verificationResult.signature.certificate.buildSignerURI] | unique | join(", ")' <<<"$out" 2>/dev/null), not by $(jq -r '.workflows | join(" or ")' <<<"$p") of \`$repo\`**"
		return 1
	fi
	commit=$(jq -r .sourceRepositoryDigest <<<"$cert")
	[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "**its provenance names no commit**"; return 1; }
	# On the branch: the branch is the commit or ahead of it.
	st=$(gh api "repos/$repo/compare/$branch...$commit" --jq .status 2>/dev/null) || { echo "**cannot tell whether $commit is on $branch of \`$repo\`**"; return 1; }
	case "$st" in
	identical | behind) ;;
	*) echo "**built from [\`${commit:0:10}\`]($SERVER/$repo/commit/$commit), which is not on $branch of \`$repo\` ($st)**"; return 1 ;;
	esac
	echo "built by \`$(jq -r .buildSignerURI <<<"$cert" | sed "s#^https://github.com/$repo/##")\` from [\`$repo@${commit:0:10}\`]($SERVER/$repo/commit/$commit), on $branch"
}

# compose_images COMPOSE: prints the image of each of COMPOSE's services, one per line
# (sorted, unique); fails, printing why, unless every service plainly names one. The
# file is parsed (yq), not grepped: a flow mapping, a quoted key, a value on the next
# line, `image :` and anchors are all YAML a line match misses, and an image missed
# would be one approved. Anything that brings in a container some other way is
# refused: `build`, `extends`, `provider`, a service with no image string, an image
# that interpolates (`$`), a top-level key compose may read beyond services,
# volumes, networks, configs, secrets, name, version and x-* (`include`, `models`, …),
# a duplicate key, and more than one document. As a cross-check, an image a line match finds in the
# text (comments aside) that is no service's image refuses it too, should YAML be
# read one way here and another by the deployment (or sit in an anchor or a string).
compose_images() {
	local json n why imgs
	# Merge keys as the YAML spec (and compose) has them: a key written beside `<<` wins.
	json=$(yq -p=yaml -o=json -I=0 --yaml-fix-merge-anchor-to-spec=true 'explode(.)' 2>/dev/null <<<"$1") || { echo "not YAML"; return 1; }
	n=$(grep -c . <<<"$json")
	[ "$n" = 1 ] || { echo "$n YAML documents, not one"; return 1; }
	# A duplicate key is read as one value here and may be another there.
	[ "$(yq -p=yaml '[.. | select(tag == "!!map") | (keys | length) != (keys | unique | length)] | any' 2>/dev/null <<<"$1")" = false ] ||
		{ echo "a duplicate key"; return 1; }
	why=$(jq -r 'if type != "object" then "not a mapping"
		else ([keys[] | select(test("^(services|volumes|networks|configs|secrets|name|version|x-.*)$") | not)]) as $k
		| if $k != [] then "top-level \($k | join(", "))"
		elif (.services | type) != "object" or (.services | length) == 0 then "no services"
		else [.services | to_entries[] | .key as $s | .value
			| if type != "object" then "service \($s) is not a mapping"
			elif ([keys[] | select(. == "build" or . == "extends" or . == "provider")] | length) > 0 then
				"service \($s) has \([keys[] | select(. == "build" or . == "extends" or . == "provider")] | join(", "))"
			elif (.image | type) != "string" then "service \($s) has no image string"
			elif (.image | test("[$[:space:]]")) then "service \($s)'"'"'s image interpolates" else empty end]
			| join("; ") end end' <<<"$json")
	[ -z "$why" ] || { echo "$why"; return 1; }
	imgs=$(jq -r '.services[].image' <<<"$json" | sort -u)
	why=$(sed -E 's/(^|[[:space:]])#.*$//' <<<"$1" |
		grep -oE "(^|[[:space:]{,-])[\"']?image[\"']?[[:space:]]*:[[:space:]]*[\"']?[^\"'[:space:],}#]+" |
		sed -E "s/.*image[\"']?[[:space:]]*:[[:space:]]*[\"']?//" | sort -u | comm -23 - <(echo "$imgs") | paste -sd, -)
	[ -z "$why" ] || { echo "the text names $why where no service's image is"; return 1; }
	echo "$imgs"
}

# gateway_images VERSION FILE RECORD_DIGEST: checks the images of FILE's
# docker_compose_file, adding a row per image to IMAGES; fails if any is refused, or the
# compose is.
IMAGES=()
gateway_images() {
	local compose img v bad=0 out imgs
	policy
	yq --version 2>/dev/null | grep -q mikefarah || die "needs yq (github.com/mikefarah/yq) on PATH"
	compose=$(content "$2" | jq -er '.docker_compose_file | strings' 2>/dev/null) || {
		IMAGES+=("| $1 | (none) | **not an app-compose.json: no docker_compose_file** |")
		return 1
	}
	out=$(compose_images "$compose") || {
		IMAGES+=("| $1 | (none) | **docker_compose_file refused: ${out//|/\\|}** |")
		return 1
	}
	mapfile -t imgs <<<"$out"
	for img in "${imgs[@]}"; do
		v=$(image_provenance "$img" "$3") || bad=1
		IMAGES+=("| $1 | \`$img\` | $v |")
	done
	[ "$bad" = 0 ]
}

# Every deployment of the environment, oldest first; the last is the current one.
mapfile -t DEPS < <(jq -r --arg e "$ENV" '.[$e].deployments[].address' "$DEPLOYMENTS")

# lookup ADDRESS ID: sets R to the record and returns 0, or returns 1 when there is
# none; stops when the registry cannot be read.
lookup() {
	R=$(get_record "$1" "$2") && return 0
	[ $? = 1 ] || exit 1
	return 1
}
# call_json ADDRESS SIG ARGS...: one value, read as JSON (cast's plain output adds
# "[1e4]" to numbers from 10000 up).
call_json() { cast call --json --rpc-url "$RPC" "$@" | jq -er '.[0]'; }

summary "registry records for **$ENV** ($MODE${REG:+, contract \`$REG\` on chain $CHAIN})"
summary ""

# apply: before the first transaction, the publisher must hold enough for every one this
# run could send. Each record is a transaction of its own, so a publisher that runs dry
# part-way leaves the registry holding some of the manifest's records and not the
# rest, and whatever depends on the missing ones fails until a rerun.
#
# Counted generously: every listed record the registry does not have yet (some may then
# be refused) and every record in force that is not listed (some may then be held), at
# PUBLISH_GAS and RETIRE_GAS each, at the gas price now. Measured on Galileo
# (2026-12): publish 196k-235k gas, retire about 65k. A price that rises during the run
# can still leave it short: this catches running short, it does not rule it out.
PUBLISH_GAS=300000 RETIRE_GAS=100000
# gwei WEI: the whole gwei in a wei amount, rounded down (bash arithmetic stops at 2^63
# wei, about 9.2 0G; balances and costs pass that).
gwei() { local w=${1##*[!0-9]*}; [ ${#w} -gt 9 ] && echo "${w:0:${#w}-9}" || echo 0; }
og() { cast from-wei "${1}000000000" | sed -E 's/\.?0+$//'; }
if [ "$MODE" = apply ] && [ -n "$REG" ]; then
	publishes=0 retires=0
	for row in "${ROWS[@]}"; do
		IFS=$'\t' read -r _ _ _ _ id _ _ <<<"$row"
		lookup "$REG" "$id" || publishes=$((publishes + 1))
	done
	n=$(call_json "$REG" 'recordCount()(uint256)') || die "cannot read recordCount() of $REG"
	for ((k = 0; k < n; k++)); do
		id=$(call_json "$REG" 'recordIdAt(uint256)(bytes32)' "$k") || die "cannot read recordIdAt($k) of $REG"
		[ -z "${SEEN[$id]:-}" ] || continue
		lookup "$REG" "$id" || die "$REG lists $id, but has no such record"
		[ "$(jq -r '.[5]' <<<"$R")" != 0 ] || [ "$(jq -r '.[6]' <<<"$R")" != 0 ] || retires=$((retires + 1))
	done
	gas=$((publishes * PUBLISH_GAS + retires * RETIRE_GAS))
	if [ "$gas" -gt 0 ]; then
		price=$(cast gas-price --rpc-url "$RPC") || die "cannot read the gas price"
		balance=$(cast balance --rpc-url "$RPC" "$SIGNER") || die "cannot read the balance of $SIGNER"
		price=$(($(gwei "$price") + 1)) # rounded up
		need=$((gas * price)) have=$(gwei "$balance")
		plan="publishing $publishes and retiring $retires record(s) at most, about $gas gas at $price gwei: $(og "$need") 0G"
		if [ "$have" -lt "$need" ]; then
			summary "**Nothing sent: the publisher \`$SIGNER\` holds $(og "$have") 0G, and this run may need $(og "$need") 0G ($plan).** Top it up and rerun: running dry part-way would leave the registry with only some of the records."
			die "the publisher $SIGNER holds $(og "$have") 0G; $plan"
		fi
		summary "Publisher \`$SIGNER\`: $(og "$have") 0G; this run needs at most about $(og "$need") 0G ($plan)."
		summary ""
	fi
fi

summary "| record | kind | version | digest | state |"
summary "| --- | --- | --- | --- | --- |"
fail=0
NOW=0
[ -z "$REG" ] || NOW=$(cast block-number --rpc-url "$RPC") || die "cannot read the block number"
# Per scope (kind, and provider for PROVIDER_COMPOSE; "KIND:keccak(scope)"), the
# listed records this change adds (check) or that are not in force yet (apply): an old
# record of the same scope is not retired beside them.
declare -A ADDED HELD
for row in "${ROWS[@]}"; do
	IFS=$'\t' read -r i kind digest scope id version file <<<"$row"
	key="$kind:$(cast keccak "$scope")"
	# Retired or revoked in any deployment: not approved again. Approved in any
	# (before): its images were checked when it was, or predate the check.
	ended='' before=''
	for a in "${DEPS[@]}"; do
		lookup "$a" "$id" || continue
		before=1
		rev=$(jq -r '.[6]' <<<"$R") ret=$(jq -r '.[5]' <<<"$R")
		if [ "$rev" != 0 ]; then ended+=" revoked at block $rev in \`$a\`"; elif [ "$ret" != 0 ]; then ended+=" retired at block $ret in \`$a\`"; fi
	done
	if [ -n "$ended" ]; then
		state="**listed, but$ended: a record is never approved again; delete its line**" fail=1
	elif [ -n "$REG" ] && lookup "$REG" "$id"; then
		eff=$(jq -r '.[4]' <<<"$R")
		if [ "$eff" -gt "$NOW" ]; then
			state="published, effective at block $eff (timelock)"
			HELD[$key]="$version, not in force until block $eff"
		else
			state="published, effective from block $eff"
		fi
	elif [ "$kind" = 0 ] && [ -z "$before" ] && ! gateway_images "$version" "$file" "$digest"; then
		state="**refused: the build provenance of its images (below)**" fail=1
	elif [ -z "$REG" ]; then
		state="no deployment yet"
	elif [ "$MODE" = apply ]; then
		entry=$(jq -c ".records[$i]" "$MANIFEST")
		read -r sha url < <(reviewed "$entry" "$file") || exit 1
		uri="$SERVER/$GITHUB_REPOSITORY/blob/$sha/$PREFIX$file"
		"$OPS_DIR/op.sh" "$ENV" publish "$kind" "$digest" "$scope" "$version" "$uri" "$url" >&2
		state="published now (review: $url)"
		lookup "$REG" "$id" || die "published $id, but cannot find it"
		HELD[$key]="$version, published in this same run"
	else
		state="to publish"
		ADDED[$key]=$version
	fi
	summary "| \`${id:0:10}…\` | $kind | $version | \`$digest\` | $state |"
done

# The registry's records still in force that the manifest no longer lists: retired, if
# deleting the line was reviewed and meant (the label), and not beside its replacement.
retiring=0
if [ -n "$REG" ]; then
	n=$(call_json "$REG" 'recordCount()(uint256)') || die "cannot read recordCount() of $REG"
	for ((k = 0; k < n; k++)); do
		id=$(call_json "$REG" 'recordIdAt(uint256)(bytes32)' "$k") || die "cannot read recordIdAt($k) of $REG"
		[ -z "${SEEN[$id]:-}" ] || continue
		lookup "$REG" "$id" || die "$REG lists $id, but has no such record"
		[ "$(jq -r '.[5]' <<<"$R")" = 0 ] && [ "$(jq -r '.[6]' <<<"$R")" = 0 ] || continue
		kind=$(jq -r '.[0]' <<<"$R") digest=$(jq -r '.[2]' <<<"$R") eff=$(jq -r '.[4]' <<<"$R")
		key="$kind:$(jq -r '.[3]' <<<"$R")"
		if ! removed_by "$id"; then
			summary "| \`${id:0:10}…\` | $kind | (never listed) | \`$digest\` | **in force, but never listed: published outside this repository; the guardian revokes it** |"
			fail=1
			continue
		fi
		if [ "$eff" -gt "$NOW" ]; then
			state="**not listed, but not effective until block $eff: retire it from then on, or the guardian revokes it to cancel**" fail=1
		elif [ "$MODE" = check ] && [ "$GONE" != worktree ] && [ -n "${BASE:-}" ] && "${GIT[@]}" merge-base --is-ancestor "$GONE" "$BASE"; then
			# Deleted before this pull request: not its to label.
			state="awaiting apply: the line was deleted on $BRANCH by \`${GONE:0:10}\`, whose pull request needs the \`$RETIRE_LABEL\` label"
		elif [ "$MODE" = check ] && [ -n "${ADDED[$key]:-}" ]; then
			state="**retired by the pull request that adds ${ADDED[$key]}, of the same kind: add the new version first, and retire this one in a later pull request (after any rollback window)**" fail=1
		elif [ "$MODE" = check ]; then
			state="**to retire**"
			retiring=$((retiring + 1))
		elif [ -n "${HELD[$key]:-}" ]; then
			state="**held beside its replacement (${HELD[$key]}): rerun apply once that is in force and the fleet runs it; if the fleet still runs this version, put its line back**" fail=1
		else
			pr=$(pr_info "$GONE") || exit 1
			if [[ ",${pr#* }," == *",$RETIRE_LABEL,"* ]]; then
				"$OPS_DIR/op.sh" "$ENV" retire "$id" >&2
				state="retired now (line deleted by ${pr%% *})"
				retiring=$((retiring + 1))
			else
				state="**line deleted by ${pr%% *}, which has no \`$RETIRE_LABEL\` label: not retired. Label it and rerun, or put the line back**" fail=1
			fi
		fi
		summary "| \`${id:0:10}…\` | $kind | $NAME | \`$digest\` | $state |"
	done
fi
if [ "${#IMAGES[@]}" -gt 0 ]; then
	summary ""
	summary "Images of the GATEWAY records not approved yet (\`registry/provenance.json\`):"
	summary ""
	summary "| record | image | provenance |"
	summary "| --- | --- | --- |"
	for r in "${IMAGES[@]}"; do summary "$r"; done
fi
if [ "$retiring" -gt 0 ]; then
	summary ""
	summary "**This $([ "$MODE" = apply ] && echo retired || echo would retire) $retiring record(s) in force.** A retired record is never approved again, and certificates issued after it are not approved by it. The pull request deleting the line needs the \`$RETIRE_LABEL\` label."
	if [ "$MODE" = check ] && [ -n "${BASE:-}" ] && [[ ",${PR_LABELS:-}," != *",$RETIRE_LABEL,"* ]]; then
		summary ""
		summary "**Refused: this pull request retires records but has no \`$RETIRE_LABEL\` label.**"
		die "this pull request retires $retiring record(s) and has no $RETIRE_LABEL label: add it if that is meant"
	fi
fi
[ $fail = 0 ] || die "the manifest and the registry disagree (above)"
