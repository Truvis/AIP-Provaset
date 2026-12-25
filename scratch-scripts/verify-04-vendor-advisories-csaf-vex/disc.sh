#!/bin/bash
UA="Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0"
out=$1; shift
for dom in "$@"; do
  safe=$(echo "$dom" | tr '/:' '__')
  a=$(curl -sS -L -m 25 -A "$UA" -o "$out/$safe.pm" -w "%{http_code}|%{content_type}" "https://$dom/.well-known/csaf/provider-metadata.json" 2>/dev/null)
  isjson=no; grep -q '"canonical_url"' "$out/$safe.pm" 2>/dev/null && isjson=yes
  b=$(curl -sS -L -m 25 -A "$UA" -o "$out/$safe.sec" -w "%{http_code}" "https://$dom/.well-known/security.txt" 2>/dev/null)
  csaf=$(grep -i -a '^CSAF:' "$out/$safe.sec" 2>/dev/null | head -2 | tr '\n' ' ')
  bare=${dom#www.}
  c=$(curl -sS -m 15 -A "$UA" -o "$out/$safe.dns" -w "%{http_code}" "https://csaf.data.security.$bare/provider-metadata.json" 2>/dev/null)
  dnsjson=no; grep -q '"canonical_url"' "$out/$safe.dns" 2>/dev/null && dnsjson=yes
  echo "$dom | wk=$a pm_json=$isjson | sec.txt=$b CSAF:[$csaf] | dns=$c dns_json=$dnsjson"
done
