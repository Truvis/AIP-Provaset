# shellcheck shell=bash disable=SC2034 # inside.sh uses STATUS and NEXT
# The console over HTTPS, for inside.sh. The certificate is checked.
# The pages are read as they are, by web.py.
BASE=https://localhost:8443
JAR=$WORK/cookies
BODY=$WORK/body

ca() { printf '%s' "$DATA/console/data/tls/self-signed.crt"; }
# page <path> opens a page with the session, and send <page> <action> [name=value
# ...] sends a form that stands on a page. The status is in $STATUS then, the
# answer in $BODY and the address it leads to in $NEXT.
web() {
    BASE=$BASE CA=$(ca) JAR=$JAR BODY=$BODY python3 lab/console_kit/web.py "$@" >"$WORK/status" || STATUS=none
    read -r STATUS NEXT <"$WORK/status" || true
}
page() { web get "$1"; }
send() { web send "$@"; }
# shown <pattern> prints what the page shows, the first group of the pattern.
shown() {
    python3 -c '
import html, re, sys
text = html.unescape(re.sub(r"<[^>]*>", "", open(sys.argv[2], encoding="utf-8").read()))
found = re.search(sys.argv[1], text) or sys.exit("the page does not show " + sys.argv[1])
print(found.group(1))' "$1" "$BODY"
}
# api <method> <path> [body] uses the token. Prints the answer.
api() {
    curl --silent --show-error --noproxy '*' --max-time 120 --cacert "$(ca)" -H "Authorization: Bearer $(cat "$WORK/token")" -H 'Content-Type: application/json' \
        -X "$1" ${3:+--data "$3"} "$BASE$2"
}
# get <path like items.0.id> reads a value of the JSON on standard input.
get() {
    python3 -c '
import json, sys
v = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    v = (v[int(part)] if int(part) < len(v) else None) if isinstance(v, list) else (v or {}).get(part)
print("" if v is None else v if isinstance(v, str) else json.dumps(v))' "$1"
}
# scanned <machine id> starts a scan, waits for its end and prints the scan.
scanned() {
    local id state='' n=0
    id=$(api POST /api/v1/scans "{\"machine_ids\":[\"$1\"]}" | get id)
    while [ "$n" -lt 300 ]; do
        api GET "/api/v1/scans/$id" >"$WORK/scan.json"
        state=$(get state <"$WORK/scan.json")
        case $state in queued | running) sleep 1 ;; *) break ;; esac
        n=$((n + 1))
    done
    cat "$WORK/scan.json"
}
