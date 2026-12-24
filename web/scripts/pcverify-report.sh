#!/usr/bin/env bash
# Writes `pcverify cert -all -json` for a domain, for the site to show.
#
#   pcverify-report.sh <pcverify> <domain> <archive> <out.json>
#
# pcverify exits 1 (a certificate failed or is revoked) and 3 (one is incomplete) with a
# report the site shows; anything else is a broken run. A CA's revocation list (CRL)
# that could not be read leaves a certificate that verifies "incomplete", so the report
# is made again a few times. If it is still unread this fails, and with it the build: the
# last deployment stays up, as when Cert Spotter cannot be reached. The site then stays
# at that deployment for as long as the list cannot be read, so the log says which one
# and why.
#
# ATTEMPTS (default 4) and RETRY_DELAY (seconds, default 20) are for the tests.
set -euo pipefail

pcverify=$1 domain=$2 archive=$3 out=$4
attempts=${ATTEMPTS:-4} delay=${RETRY_DELAY:-20}

for ((i = 1; ; i++)); do
  rc=0
  "$pcverify" cert -domain "$domain" -archive "$archive" -all -json > "$out" || rc=$?
  echo "$domain: pcverify exit $rc, $(jq -r .status "$out" 2>/dev/null || echo 'no report')"
  case $rc in 0 | 1 | 3) ;; *) exit 1 ;; esac
  unread=$(jq -r '(.certificates // [])[] | select(.revocation.state == "unknown")
    | "  \(.cert_sha256[:16])… \(.revocation.url // "no CRL URL"): \(.revocation.detail)"' "$out")
  [ -n "$unread" ] || exit 0
  echo "$domain: revocation not determined (attempt $i of $attempts):"
  echo "$unread"
  [ "$i" -lt "$attempts" ] || break
  sleep "$delay"
done
echo "::error::$domain: a CA's revocation list could not be read or used in $attempts attempts, so this build stops and the site keeps its last deployment. The log above names the certificates and the reasons."
exit 1
