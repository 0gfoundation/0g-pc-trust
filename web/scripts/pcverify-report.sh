#!/usr/bin/env bash
# Writes `pcverify cert -all -json` for a domain, for the site to show.
#
#   pcverify-report.sh <pcverify> <domain> <archive> <last.json> <out.json>
#
# last.json is /check/data.json as the site publishes it now. It is the site's memory of
# what earlier builds read off a CA's revocation list (CRL). What the report takes from
# it is marked `recorded`:
#
# - A revocation is final, so one the site has published stays, whatever is read now: CAs
#   drop expired certificates from their lists, and a list from before the revocation is
#   valid until its next update. So does the reason keyCompromise, which a CA can give
#   later to a certificate it has revoked for another.
# - A list that cannot be read leaves a certificate that verifies "incomplete". pcverify
#   is run again a few times if the site shows it as verified. Then what the list said
#   last stands for MAX_AGE from when it was read, and no longer than the list itself. It
#   is put into the report whatever the evidence says, or the next build would not have it.
#
# Runs are put together certificate by certificate the same way: what one found, a later
# one that reads less, or an older list, does not undo.
#
# None of this touches what the evidence says, and an unread list never fails the build: a
# certificate that stopped verifying, or an alert about another, must not wait for it.
#
# pcverify exits 1 (a certificate failed or is revoked) and 3 (one is incomplete) with a
# report the site shows; anything else is a broken run.
#
# ATTEMPTS, RETRY_DELAY and MAX_AGE (seconds) are for the tests.
set -euo pipefail

pcverify=$1 domain=$2 archive=$3 last=$4 out=$5
attempts=${ATTEMPTS:-4} delay=${RETRY_DELAY:-20} max_age=${MAX_AGE:-21600}

# Shared by the filters below. A certificate with a passing record is `revoked`,
# `attested` or, only for want of the CA's word, incomplete (GATEWAY-EVIDENCE.md §6.3).
# shellcheck disable=SC2016 # jq's variables, not the shell's
defs='
  def last: $last[0].certs | map({key: .sha, value: .}) | from_entries;
  def passes: any(.records[]?; .outcome == "pass");
  def unread: .status == "attestation_incomplete" and passes and .revocation.state == "unknown";
  # What a run read last, but a revocation is final (above), and unread is no reading.
  def reading($old; $new):
    if $old.state == "revoked" and ($new.state != "revoked" or ($old.reason == "keyCompromise" and $new.reason != "keyCompromise")) then $old
    elif ($new.state | IN("revoked", "not_revoked", "expired") | not) and $old.state then $old
    else $new end;
  # A certificate in two runs: the evidence of the first that checked it to the end.
  def merge($old; $new):
    (if ($old | passes) or ($old.status | IN("attestation_failed", "no_record")) then $old else $new end)
    + {revocation: reading($old.revocation; $new.revocation)}
    | if .revocation == null then del(.revocation)
      elif passes then .status = ({revoked: "revoked", not_revoked: "attested", expired: "attested"}[.revocation.state] // "attestation_incomplete")
      else . end;
  def time: sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601;
'

echo '{"certificates": []}' > "$out"
jq -e '.certs | type == "array"' "$last" > /dev/null || { echo "::error::$last is not what the site publishes"; exit 1; }

for ((i = 1; ; i++)); do
  rc=0
  "$pcverify" cert -domain "$domain" -archive "$archive" -all -json > "$out.new" || rc=$?
  echo "$domain: pcverify exit $rc, $(jq -r .status "$out.new" 2>/dev/null || echo 'no report')"
  case $rc in
    0 | 1 | 3) ;;
    # The report of the runs before is whole, but for the list.
    *) [ "$i" -gt 1 ] && break || exit 1 ;;
  esac

  # What the runs before found stays: another may read less, or an older list.
  jq --slurpfile last "$last" --slurpfile runs "$out" "$defs"'
    last as $was
    | ($runs[0].certificates | map({key: .cert_sha256, value: .}) | from_entries) as $before
    | .generated_at = ($runs[0].generated_at // .generated_at)
    | .certificates |= ((. // []) | map(
      . as $new | (if $before[.cert_sha256] then merge($before[$new.cert_sha256]; $new) else . end)
      | $was[.cert_sha256] as $c
      | if $c.revocationReason and (.revocation.state != "revoked" or
          ($c.revocationReason == "keyCompromise" and .revocation.reason != "keyCompromise")) then
          .revocation = {
            state: "revoked", revoked_at: $c.revokedAt, reason: $c.revocationReason, recorded: true,
            detail: "published by an earlier build of this site; this one: \(.revocation.detail // "not checked")"
          }
          | if passes then .status = "revoked" else . end
        else . end))' "$out.new" > "$out.merged"
  mv "$out.merged" "$out"

  unread=$(jq -r --slurpfile last "$last" "$defs"'
    last as $was | .certificates[] | select(unread)
    | "\(if $was[.cert_sha256].status == "attested" then "verified" else "other" end) \(.cert_sha256[:16])… \(.revocation.url // "no CRL URL"): \(.revocation.detail)"' "$out")
  [ -z "$unread" ] || printf '%s: revocation not determined (attempt %s of %s), by how the site shows it now:\n%s\n' "$domain" "$i" "$attempts" "$unread"
  grep -q '^verified ' <<< "$unread" || break
  [ "$i" -lt "$attempts" ] || break
  sleep "$delay"
done

jq --slurpfile last "$last" --argjson max "$max_age" "$defs"'
  last as $was | .certificates |= map(
    $was[.cert_sha256].notRevoked as $n
    | if (.revocation.state // "unknown") == "unknown" and $n.next_update
        and now - ($n.read_at | time) < $max and now < ($n.next_update | time) then
        (if unread then .status = "attested" else . end)
        | .revocation = ($n + {
            state: "not_revoked", recorded: true,
            detail: "read off the CA'\''s list by an earlier build of this site; this one: \(.revocation.detail // "not checked")"
          })
      else . end)' "$out" > "$out.new"
mv "$out.new" "$out"

left=$(jq -r "$defs"'.certificates[] | select(unread) | .cert_sha256[:16]' "$out" | paste -sd' ' -)
[ -z "$left" ] || echo "::warning::$domain: whether the CA has revoked these could not be determined, so they are published as incomplete: $left"
