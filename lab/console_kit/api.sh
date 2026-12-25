# shellcheck shell=bash disable=SC2034 # inside.sh uses STATUS and NEXT
# The console over HTTPS with curl, for inside.sh. The certificate is checked.
# The pages give their data as JSON to somebody who asks for it with the media
# type of docs/CONSOLE_API.md section 12.1.
BASE=https://localhost:8443
JAR=$WORK/cookies
BODY=$WORK/body

ca() { printf '%s' "$DATA/console/data/tls/self-signed.crt"; }
# page GET|POST <path> [curl options] uses the session. Prints the status, the
# answer is in $BODY and the address it leads to in $NEXT.
page() {
    local method=$1 path=$2
    shift 2
    curl --silent --show-error --noproxy '*' --max-time 120 --cacert "$(ca)" -b "$JAR" -c "$JAR" -H 'Accept: application/vnd.provaset.page+json' \
        -X "$method" -o "$BODY" -w '%{http_code} %{redirect_url}' "$@" "$BASE$path" >"$WORK/status" || true
    read -r STATUS NEXT <"$WORK/status" || true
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
