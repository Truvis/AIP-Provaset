#!/bin/sh
# Makes version data on this machine: for tens of thousands of known flaws, the
# version of each package that has the fix. With it a scan names every package
# with a known flaw, and not only the flaws that were studied one by one.
#
#   scripts/get-version-data.sh
#
# THIS DATA IS FOR TESTS. It comes from the public lists of Debian, Ubuntu, Red
# Hat, Alpine and CISA, was put together by a program, and no person has looked
# at it. Every report and every page says so. The version data of a signed release
# is another thing: one person has looked at its changes and approved them. This
# script approves nothing.
#
# What happens: the lists are downloaded (about 700 MB the first time, later only
# what changed) and compared with the data in use. The script shows what
# changed, signs the data with the key of this machine and gives it to the
# scanner and the console. A list that cannot be read keeps its old data. When
# much more changed than usual, nothing is used before you have looked at it.
#
#   --for "NAMES"   only for these systems: debian ubuntu redhat alpine. Smaller
#                   and faster. The data of the others stays as it is
#   --accept        use the data that the last run has held back
#   --help          this text
#
# Run it every day. Every night at 3:10, "crontab -e" and this line:
#   10 3 * * * $HOME/provaset/scripts/get-version-data.sh >/dev/null
#
# Behind a proxy: set HTTPS_PROXY. When the proxy inspects TLS, name a file with
# its certificates in PROVASET_BUILD_CA.
#
# Exit code 0: the new data is in use. 1: it is, and a list could not be read, so
# a part of it is old. 2: nothing changed, because of an error or because the
# data was held back.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

systems='' accept=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --for) option_value "$1" "$#"; systems=$2; shift ;;
        --accept) accept=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
for name in $systems; do
    case $name in
        debian | ubuntu | redhat | alpine) ;;
        *) usage_error "--for knows debian, ubuntu, redhat and alpine, and not $name" ;;
    esac
done
refuse_sudo
need_install

data=$DATA_DIR/version-data
held=$data/held-back
mkdir -p "$data/downloads" "$data/new" "$DATA_DIR/signing/content"
give_to_scanner "$data" "$DATA_DIR/signing/content"
new_temp
# Two runs at once, for example by hand and by cron, would work on the same files.
exec 9>"$data/lock"
if command -v flock >/dev/null 2>&1 && ! flock -n 9; then fail "Another run of this script is at work. Wait until it is done."; fi

set --
if [ "$accept" = yes ]; then
    [ -s "$held" ] || fail "No data was held back. Run the script without --accept."
    # The same lists as in the run that you have looked at, and nothing newer.
    set -- --offline
    while IFS= read -r group; do set -- "$@" --accept-move "$group"; done <"$held"
    systems=$(cat "$data/systems" 2>/dev/null || true)
fi
printf '%s\n' "$systems" >"$data/systems"
if [ -n "$systems" ]; then
    for name in $systems kev; do set -- "$@" --only "$name"; done
    # The titles come from the lists of Red Hat and Debian. The tool stops when
    # one of them is asked for and not read.
    case " $systems " in
        *" redhat "*) case " $systems " in *" debian "*) ;; *) set -- "$@" --meta-from redhat ;; esac ;;
        *" debian "*) set -- "$@" --meta-from debian ;;
        *) say "The titles of the flaws come from the list of Debian, so it is read as well."
            set -- "$@" --only debian --meta-from debian ;;
    esac
fi

step "Read the public lists"
space=2097152
case " $systems " in "  " | *" redhat "* | *" ubuntu "*) ;; *) space=524288 ;; esac
[ "$(df -Pk -- "$data" | awk 'NR == 2 {print $4}')" -gt "$space" ] || fail "This needs $((space / 1024)) MB of free disk space." "Nothing was changed. \"sudo docker builder prune\" often frees space."
say "This takes 5 to 30 minutes, most of it for Red Hat and Ubuntu. For Debian alone, one."
# Somebody who watches should see that it goes on.
ticker=
if [ -t 1 ]; then
    # sudo can hold the terminal in a mode where a new line does not begin at the left.
    (minutes=0; while sleep 60; do minutes=$((minutes + 1)); printf '\r  at work for %s min\r\n' "$minutes"; done) &
    ticker=$!
fi
code=0
(
    # The one container here with a way to the internet. It sees the lists and the
    # data in use, and neither a key nor a report.
    set -- --mount "type=bind,source=$DATA_DIR/signing/content,target=/in-use,readonly" \
        --mount "type=bind,source=$data/downloads,target=/downloads" \
        --mount "type=bind,source=$data/new,target=/new" \
        "$TOOLS_IMAGE" python3 -m provaforge.cli bundle --out /new/bundles --content /in-use --downloads /downloads "$@"
    if [ -n "${PROVASET_BUILD_CA:-}" ]; then
        set -- --mount "type=bind,source=$PROVASET_BUILD_CA,target=/ca.crt,readonly" --env SSL_CERT_FILE=/ca.crt "$@"
    fi
    if [ -n "${HTTPS_PROXY:-}" ]; then
        set -- --env "HTTPS_PROXY=$HTTPS_PROXY" "$@"
        case $HTTPS_PROXY in *://127.* | *://localhost* | *://\[::1\]*) set -- --network host "$@" ;; esac
    fi
    contained --user "$(scanner_uid):$(scanner_gid)" "$@"
) >"$TEMP_DIR/summary.json" 2>"$TEMP_DIR/bundle.log" || code=$?
[ -z "$ticker" ] || kill "$ticker" 2>/dev/null || true
cp -- "$TEMP_DIR/bundle.log" "$DATA_DIR/logs/version-data.log"
if [ "$code" -gt 1 ]; then
    note_run "failed with exit code $code"
    plain <"$TEMP_DIR/bundle.log" | tail -n 5 | sed 's/^/  /'
    fail "There is no new version data, for the reason above. What was in use stays in use." "All messages: $DATA_DIR/logs/version-data.log"
fi

step "What changed"
shown=0
contained -i --network none --user 65532:65532 --mount "type=bind,source=$data/new/bundles/report.md,target=/report.md,readonly" \
    "$TOOLS_IMAGE" python3 -I /opt/provaset/show_batch.py /report.md <"$TEMP_DIR/summary.json" >"$TEMP_DIR/shown" || shown=$?
sed -e '/^HELD-BACK /d' -e '/^NOT-READ$/d' "$TEMP_DIR/shown"
say ""
say "The full list, with samples to compare by hand: $data/new/bundles/report.md"
if [ "$shown" -eq 3 ]; then
    sed -n 's/^HELD-BACK //p' "$TEMP_DIR/shown" >"$held"
    note_run "held back"
    say ""
    say "THE NEW DATA IS NOT IN USE. Look at the reasons above. A list that was damaged or cut off looks"
    say "like this, and so does a day on which a distribution really changed very much. When you"
    say "believe it: scripts/get-version-data.sh --accept"
    exit 2
fi
[ "$shown" -eq 0 ] || fail "The change report could not be shown. The new data is not used."
rm -f -- "$held"
code=0
if grep -qx NOT-READ "$TEMP_DIR/shown"; then code=1; fi

"$SCRIPTS_DIR/update-content.sh" --version-data "$data/new/bundles"
note_run "new version data in use, exit code $code"
say ""
say "REMEMBER: this data is for tests. No person has approved it, and a finding that says \"exposed by"
say "version\" means only that the installed version is on a list. Look before you act on it."
[ "$code" -eq 0 ] || say "One or more lists could not be read. Their old data stays in use: see above."
exit "$code"
