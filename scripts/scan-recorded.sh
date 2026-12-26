#!/bin/sh
# Judges a Windows machine from a file that was recorded on it.
#
#   scripts/scan-recorded.sh ~/provaset-facts-W1-own-pc-administrator.json
#
# On the Windows machine somebody ran scripts/windows/Record-Provaset.ps1. It
# reads and changes nothing, and it writes one file (docs/WINDOWS_TESTING.md
# section 1a has every step). Bring that file here. Nothing contacts the
# Windows machine, neither now nor later.
#
# What it can say depends on the version data. Without the kind "windows" of
# scripts/get-version-data.sh it knows no flaw of Windows, and the report says so.
#
#   --max-age DAYS   how old the recording may be, 7 without this option. An older
#                    file says little about the machine of today
#   --help           this text
#
# Exit code 0: nothing was found. 1: at least one finding. 2: the scan failed.
# 3: the detection content failed its check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

file='' days=7
while [ "$#" -gt 0 ]; do
    case $1 in
        --max-age) option_value "$1" "$#"; days=$2; shift ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$file" ] || usage_error "one file at a time, please"; file=$1 ;;
    esac
    shift
done
[ -n "$file" ] || usage_error "the file is missing, for example provaset-facts-W1-own-pc-administrator.json"
case $days in '' | *[!0-9]* | ?????*) usage_error "--max-age needs a number of days, and not $days" ;; esac
[ -f "$file" ] || fail "There is no file $file."
name=$(basename -- "$file" .json)
case $name in
    [A-Za-z0-9]*) ;;
    *) usage_error "the name of the file must begin with a letter or a digit" ;;
esac
case $name in *[!A-Za-z0-9._-]*) usage_error "the name of the file may have letters, digits, dots, dashes and underscores: $name" ;; esac
[ "$(wc -c <"$file")" -le 16777216 ] || fail "$file has more than 16 MB. A recording is much smaller."
refuse_sudo
need_install
need_content

# A copy alone in a directory: the scanner sees this one file and nothing beside it.
new_temp
mkdir "$TEMP_DIR/facts"
cp -- "$file" "$TEMP_DIR/facts/$name.json"
give_to_scanner "$TEMP_DIR"
begin_report "recorded-$name"
step "Judge the recording $name"
code=0
contained --network none --user "$(scanner_uid):$(scanner_gid)" \
    --mount "$(content_mount)" \
    --mount "type=bind,source=$TEMP_DIR/facts,target=/facts,readonly" \
    "$SCANNER_IMAGE" scan --target "facts:$name" --facts-dir /facts --facts-max-age "$((days * 24))h" --state /state --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?
end_report "$code" "a recording of a Windows machine"
