#!/usr/bin/env bash
# Writes `pcverify cert -all -json` for a domain, for the site to show.
#
#   pcverify-report.sh <pcverify> <domain> <archive> <last.json> <out.json>
#
# last.json is /check/data.json as the site publishes it now. It is the site's memory of
# what a CA's revocation list (CRL) no longer says, or could not be read to say:
#
# - CAs drop expired certificates from their lists. A revocation the site has published
#   is put back into the report (`recorded`), or a certificate would read as verified
#   again once expired, and a compromised key's alert would end.
# - A list that cannot be read leaves a certificate that verifies "incomplete". Rather
#   than publish that over a verified result, pcverify is run again a few times, and
#   then this fails, and with it the build: the last deployment stays up. Not for ever:
#   once that deployment is MAX_AGE old, what is known is published. A certificate not
#   published as verified never holds a build up, so one whose revocation can never be
#   determined delays it at most once.
#
# pcverify exits 1 (a certificate failed or is revoked) and 3 (one is incomplete) with a
# report the site shows; anything else is a broken run.
#
# ATTEMPTS, RETRY_DELAY and MAX_AGE (seconds) are for the tests.
set -euo pipefail

pcverify=$1 domain=$2 archive=$3 last=$4 out=$5
attempts=${ATTEMPTS:-4} delay=${RETRY_DELAY:-20} max_age=${MAX_AGE:-21600}

age=$(jq -r 'now - (.generated_at | fromdateiso8601) | floor' "$last")

for ((i = 1; ; i++)); do
  rc=0
  "$pcverify" cert -domain "$domain" -archive "$archive" -all -json > "$out" || rc=$?
  echo "$domain: pcverify exit $rc, $(jq -r .status "$out" 2>/dev/null || echo 'no report')"
  case $rc in 0 | 1 | 3) ;; *) exit 1 ;; esac

  # A record passes and the certificate is revoked: `revoked` (GATEWAY-EVIDENCE.md §6.3).
  jq --slurpfile last "$last" '
    ($last[0].certs | map(select(.revocationReason)) | map({key: .sha, value: .}) | from_entries) as $revoked
    | .certificates |= ((. // []) | map(
        $revoked[.cert_sha256] as $was
        | if $was and (.revocation.state | IN("expired", "unknown", "not_checked")) then
            .revocation = {
              state: "revoked", revoked_at: $was.revokedAt, reason: $was.revocationReason, recorded: true,
              detail: "recorded by this site while the CA'\''s list still said so; now: \(.revocation.detail)"
            }
            | if any(.records[]?; .outcome == "pass") then .status = "revoked" else . end
          else . end))' "$out" > "$out.tmp"
  mv "$out.tmp" "$out"

  unread=$(jq -r --slurpfile last "$last" '
    ($last[0].certs | map(select(.status == "attested") | {key: .sha, value: true}) | from_entries) as $verified
    | .certificates[] | select(.revocation.state == "unknown")
    | "\(if $verified[.cert_sha256] then "verified" else "other" end) \(.cert_sha256[:16])… \(.revocation.url // "no CRL URL"): \(.revocation.detail)"' "$out")
  [ -z "$unread" ] || printf '%s: revocation not determined (attempt %s of %s), by how the site shows it now:\n%s\n' "$domain" "$i" "$attempts" "$unread"
  grep -q '^verified ' <<< "$unread" || exit 0
  [ "$i" -lt "$attempts" ] || break
  sleep "$delay"
done

if [ "$age" -ge "$max_age" ]; then
  echo "::warning::$domain: a CA's revocation list could not be read or used in $attempts attempts, and the last deployment is $((age / 3600)) hours old, so the certificates above are published as incomplete."
  exit 0
fi
echo "::error::$domain: a CA's revocation list could not be read or used in $attempts attempts, so this build stops and the site keeps its last deployment, until that is $((max_age / 3600)) hours old. The log above names the certificates and the reasons."
exit 1
