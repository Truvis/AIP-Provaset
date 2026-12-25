#!/bin/sh
# Scans the machine that this script runs on.
#
#   scripts/scan-this-machine.sh              the running system
#   scripts/scan-this-machine.sh --offline    only its files, from a container
#
# Without an option the scanner runs as a program under your own account. It
# sees installed packages, settings, running programs, open ports and services.
# It only reads. What your account may not read is reported as not known.
#
# With --offline the scanner runs in a container that has no network and can
# only read the files of this machine. It cannot see what is running, so more
# findings come back as "not decided". The scanner in the background works
# this way.
#
#   --help   this text
#
# Exit code 0: nothing exposed was found. 1: at least one finding needs work.
# 2: the scan failed. 3: the detection content failed its check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

offline=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --offline) offline=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
need_install
need_content

code=0
if [ "$offline" = yes ]; then
    begin_report this-machine-offline
    step "Scan the files of this machine"
    contained --network none --user 65532:65532 \
        --mount "type=bind,source=/,target=/host,readonly" \
        --mount "$(content_mount)" \
        "$SCANNER_IMAGE" scan --target rootfs:/host --state /state --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?
else
    [ -x "$DATA_DIR/bin/provaset" ] || fail "The scanner program is missing in $DATA_DIR/bin." "Run scripts/install.sh again."
    begin_report this-machine
    step "Scan this machine while it runs"
    "$DATA_DIR/bin/provaset" scan --target local: --state "$DATA_DIR/state" --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?
fi
end_report "$code" "offline=$offline"
