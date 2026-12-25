#!/bin/sh
# Looks at a web server from outside.
#
#   scripts/scan-web.sh http://192.168.56.12
#   scripts/scan-web.sh https://www.example.internal:8443
#
# The scanner sends a few harmless requests and reads the version that the web
# server says it has. That proves little: a repaired server often still shows
# the old number. A finding from this scan is therefore called "potential". Scan
# the machine over SSH to know for sure. Most detections cannot be checked this
# way, and the report says how many.
#
# With https the certificate has to be valid for this machine. The script has
# no switch for a certificate that nobody vouches for.
#
#   --help   this text
#
# Scan only machines that you own or are allowed to scan.
#
# Exit code 0: nothing was found. 1: at least one finding. 2: the scan failed.
# 3: the detection content failed its check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

url=
while [ "$#" -gt 0 ]; do
    case $1 in
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$url" ] || usage_error "one address at a time, please"; url=${1%/} ;;
    esac
    shift
done
[ -n "$url" ] || usage_error "the address is missing, for example http://192.168.56.12"
case $url in
    http://?* | https://?*) ;;
    *) usage_error "the address must start with http:// or https://" ;;
esac
rest=${url#*://}
case $rest in
    */*) usage_error "give the server only, without a path: ${url%%://*}://${rest%%/*}" ;;
    -* | *[!]A-Za-z0-9._:[-]*) usage_error "this is not the address of a web server: $url" ;;
esac
refuse_sudo
need_install
need_content

begin_report "web-$rest"
step "Look at $url"
code=0
contained --network host --user 65532:65532 \
    --mount "$(content_mount)" \
    "$SCANNER_IMAGE" scan --target "$url" --state /state --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?
end_report "$code" "$url"
