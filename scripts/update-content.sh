#!/bin/sh
# Signs the detections of this project and gives them to the scanner.
#
#   scripts/update-content.sh            sign, check and load the detections
#   scripts/update-content.sh --check    only check what the scanner would load
#
#   --check   check the signed copy in the data directory, from the signature to
#             every single detection. Changes nothing. This is the way to see
#             that content which somebody changed is refused
#   --help    this text
#
# Run it after you got a newer version of the project, and at least every
# 14 days: signed content has an end date, and after it every report warns.
#
# What happens: the files of content/detections are copied, every one is
# checked by the scanner, the list is signed with a key that install.sh made on
# this machine, and the scanner verifies the signature before it loads anything.
# When one step fails, the scanner keeps the content it had.
#
# The key is a development key. No person has reviewed the detections it signs,
# and every report says so. Never give this content to a scanner of somebody
# else. It holds no secret, but nobody vouches for it.
#
# Exit code 0: loaded, or good. 2: an error. 3: the content failed the check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

check_only=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --check) check_only=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
need_install

user=$(scanner_uid):$(scanner_gid)

# load <content> <state> lets the scanner check a signed directory and make it
# the active content of a state directory.
load() {
    contained --network none --user "$user" \
        --mount "type=bind,source=$1,target=/content,readonly" \
        --mount "type=bind,source=$DATA_DIR/trust,target=/trust,readonly" \
        --mount "type=bind,source=$2,target=/state" \
        "$SCANNER_IMAGE" content pull --source /content --trust /trust --state /state
}
explain() {
    code=$1
    note_run "refused with exit code $code"
    say ""
    if [ "$code" -eq 3 ]; then
        say "REFUSED: the content failed the check. It was changed after it was signed, or signed with a key that is not trusted here."
    else
        say "The content was not loaded (exit code $code)."
    fi
    say "The scanner keeps the content it had before. Nothing else changed."
    exit "$code"
}

if [ "$check_only" = yes ]; then
    [ -s "$DATA_DIR/content/index.json" ] || fail "There is no signed content in $DATA_DIR/content yet." "Run scripts/update-content.sh without --check."
    step "Check $DATA_DIR/content"
    # With an empty state the scanner reads and checks every file. With its own
    # state it would use the copies it has checked before.
    new_temp
    mkdir "$TEMP_DIR/state"
    give_to_scanner "$TEMP_DIR"
    code=0
    load "$DATA_DIR/content" "$TEMP_DIR/state" >"$TEMP_DIR/check.log" 2>&1 || code=$?
    plain <"$TEMP_DIR/check.log"
    [ "$code" -eq 0 ] || explain "$code"
    if ! grep -q ' 0 skipped' "$TEMP_DIR/check.log"; then
        note_run "checked, a detection is damaged"
        say ""
        say "DAMAGED: the signature is good, but a detection is not the one that was signed. A scanner leaves it out and says so in every report."
        say "scripts/update-content.sh makes a new copy."
        exit 3
    fi
    note_run "checked, good"
    say ""
    say "The signature is good, and every detection is the one that was signed."
    exit 0
fi

key=$(find "$DATA_DIR/signing" -maxdepth 1 -type f -name 'dev-*.private.json' | sort | head -n 1)
[ -n "$key" ] || fail "The key that signs content on this machine is missing." "Run scripts/install.sh again. It makes a new one."
key_name=$(basename -- "$key" .private.json)

step "Sign the detections with the development key $key_name"
new_temp
mkdir -p "$TEMP_DIR/content/detections" "$DATA_DIR/signing/content"
# The version number and the list of withdrawn detections carry over from the
# last signed list. It is kept apart from the copy that scanners read, so a
# change to that copy cannot get into the next one.
for file in index.json index.json.sig; do
    [ ! -f "$DATA_DIR/signing/content/$file" ] || cp -- "$DATA_DIR/signing/content/$file" "$TEMP_DIR/content/$file"
done
mkdir -p "$TEMP_DIR/content/keys"
cp -- "$DATA_DIR/signing/$key_name.public.json" "$TEMP_DIR/content/keys/$key_name.json"
cp -- "$PROJECT_DIR"/content/detections/*.json "$TEMP_DIR/content/detections/"
# Links to published threat reports that prove the exploitation of a CVE.
if [ -d "$PROJECT_DIR/content/intel" ]; then
    mkdir -p "$TEMP_DIR/content/intel"
    cp -- "$PROJECT_DIR"/content/intel/* "$TEMP_DIR/content/intel/"
fi
give_to_scanner "$TEMP_DIR"
if ! contained --network none --user "$user" \
    --mount "type=bind,source=$TEMP_DIR/content,target=/content" \
    --mount "type=bind,source=$key,target=/signing-key.json,readonly" \
    "$TOOLS_IMAGE" python3 -m provaforge.cli release --content /content --key-file /signing-key.json \
    --require-provaset --allow-unreviewed --expires-days "$CONTENT_DAYS" >"$TEMP_DIR/release.log" 2>&1; then
    plain <"$TEMP_DIR/release.log" | sed 's/^/  /'
    note_run "signing failed"
    fail "The detections were not signed, for the reason above." "The scanner keeps the content it had before."
fi
count=$(find "$TEMP_DIR/content/detections" -name '*.json' | wc -l)
say "  $count detections checked and signed. No person has reviewed them yet, so every report says so."

step "Check the signature and load the content"
load "$TEMP_DIR/content" "$DATA_DIR/state" || explain "$?"

# Publish the copy that the scanner in the background reads: the detections
# first and the signature last.
mkdir -p "$DATA_DIR/content/detections" "$DATA_DIR/content/keys"
cp -- "$TEMP_DIR"/content/index.json "$TEMP_DIR"/content/index.json.sig "$DATA_DIR/signing/content/"
cp -- "$TEMP_DIR"/content/detections/*.json "$DATA_DIR/content/detections/"
for file in "$DATA_DIR"/content/detections/*.json; do
    [ -e "$TEMP_DIR/content/detections/${file##*/}" ] || rm -f -- "$file"
done
if [ -f "$TEMP_DIR/content/intel/tti.json" ]; then
    mkdir -p "$DATA_DIR/content/intel"
    cp -- "$TEMP_DIR/content/intel/tti.json" "$DATA_DIR/content/intel/"
else
    rm -f -- "$DATA_DIR/content/intel/tti.json"
fi
cp -- "$TEMP_DIR/content/keys/$key_name.json" "$DATA_DIR/content/keys/"
cp -- "$TEMP_DIR/content/index.json" "$DATA_DIR/content/"
cp -- "$TEMP_DIR/content/index.json.sig" "$DATA_DIR/content/"
note_run "signed and loaded $count detections"

say ""
say "Done. Scans use the new content from now on."
say "It is good for $CONTENT_DAYS days. After that, run this script again."
