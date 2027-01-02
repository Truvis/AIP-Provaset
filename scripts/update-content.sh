#!/bin/sh
# Signs the detections of this project and gives them to the scanner.
#
#   scripts/update-content.sh            sign, check and load the detections
#   scripts/update-content.sh --check    only check what the scanner would load
#
#   --version-data DIR   also take the version data in DIR, made by
#                        get-version-data.sh, which calls this script
#   --without-version-data   take the version data out again. Findings that rest
#                        on it alone are then closed as "check gone"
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
# With the same key a catalogue and the rules that name devices are signed. The
# web console sorts the detections by product with the one, and says what a
# device is with the other.
# When one step fails, the scanner keeps the content it had. Version data from an
# earlier get-version-data.sh stays in the content.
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
version_data=''
drop=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --version-data) option_value "$1" "$#"; version_data=$2; shift ;;
        --without-version-data) drop=yes ;;
        --check) check_only=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
[ -z "$version_data" ] || [ "$drop" = no ] || usage_error "--version-data and --without-version-data do not go together"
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
mkdir -p "$TEMP_DIR/content/detections" "$TEMP_DIR/catalogue" "$TEMP_DIR/devices" "$DATA_DIR/signing/content"
# The version number, the list of withdrawn detections and the version data
# carry over from the last signed list. It is kept apart from the copy that
# scanners read, so a change to that copy cannot get into the next one.
for part in index.json index.json.sig rows meta attacks applies signals.json.gz kernel.jsonl.gz; do
    [ ! -e "$DATA_DIR/signing/content/$part" ] || cp -R -- "$DATA_DIR/signing/content/$part" "$TEMP_DIR/content/$part"
done
mkdir -p "$TEMP_DIR/content/keys"
cp -- "$DATA_DIR/signing/$key_name.public.json" "$TEMP_DIR/content/keys/$key_name.json"
find "$PROJECT_DIR/content/detections" -type f -name '*.json' -exec cp -- {} "$TEMP_DIR/content/detections/" \;
# A check that the daily run has made again comes with the daily checks, when the console takes
# them. The older one here would keep it out. One that a person has read stays.
if ls "$DATA_DIR"/trust/only-add/*.json >/dev/null 2>&1; then
    for newer in "$PROJECT_DIR"/content/added/detections/*.json; do
        older=$TEMP_DIR/content/detections/${newer##*/}
        if [ -f "$older" ] && grep -Eq '"reviewed_by": *\[ *\]' "$older"; then rm -f -- "$older"; fi
    done
fi
# Lists that belong to the detections: until when releases get fixes, for example.
for file in platforms.json retired.json taxonomy.yaml withdrawn.yaml; do
    [ ! -f "$PROJECT_DIR/content/$file" ] || cp -- "$PROJECT_DIR/content/$file" "$TEMP_DIR/content/$file"
done
# Links to published threat reports that prove the exploitation of a CVE, and our
# own claims about attacks with the files that they are made from.
if [ -d "$PROJECT_DIR/content/intel" ]; then
    mkdir -p "$TEMP_DIR/content/intel"
    cp -- "$PROJECT_DIR"/content/intel/* "$TEMP_DIR/content/intel/"
fi
[ ! -d "$PROJECT_DIR/content/claims" ] || cp -R -- "$PROJECT_DIR/content/claims" "$TEMP_DIR/content/claims"
# The rules that say what a device is, for the search of a network.
[ ! -d "$PROJECT_DIR/content/fingerprints" ] || cp -R -- "$PROJECT_DIR/content/fingerprints" "$TEMP_DIR/content/fingerprints"
set --
if [ "$drop" = yes ]; then
    for file in "$TEMP_DIR"/content/rows/*.gz "$TEMP_DIR"/content/meta/*.gz "$TEMP_DIR"/content/attacks/*.gz "$TEMP_DIR"/content/applies/*.gz "$TEMP_DIR/content/signals.json.gz" "$TEMP_DIR/content/kernel.jsonl.gz"; do
        [ ! -f "$file" ] || set -- "$@" --drop-bundle "${file#"$TEMP_DIR/content/"}"
    done
fi
bundles='type=tmpfs,target=/bundles'
if [ -n "$version_data" ]; then
    [ -s "$version_data/manifest.json" ] || fail "There is no version data in $version_data." "Run scripts/get-version-data.sh."
    bundles="type=bind,source=$version_data,target=/bundles,readonly"
    set -- --bundles /bundles
fi
give_to_scanner "$TEMP_DIR"
if ! contained --network none --user "$user" \
    --mount "type=bind,source=$TEMP_DIR/content,target=/content" \
    --mount "type=bind,source=$key,target=/signing-key.json,readonly" \
    --mount "$bundles" \
    "$TOOLS_IMAGE" python3 -m provaforge.cli release --content /content --key-file /signing-key.json \
    --require-provaset --allow-unreviewed --expires-days "$CONTENT_DAYS" "$@" >"$TEMP_DIR/release.log" 2>&1; then
    plain <"$TEMP_DIR/release.log" | sed 's/^/  /'
    note_run "signing failed"
    fail "The detections were not signed, for the reason above." "The scanner keeps the content it had before."
fi
count=$(find "$TEMP_DIR/content/detections" -name '*.json' | wc -l)
say "  $count detections checked and signed. No person has reviewed them yet, so every report says so."
releases=$(find "$TEMP_DIR/content/rows" -name '*.jsonl.gz' 2>/dev/null | wc -l)
[ "$releases" -eq 0 ] || say "  Version data ($releases files) is in it. Nobody has approved it, and every report says so."

# The catalogue belongs to exactly this list. From it the console knows the
# product group, the products and the labels of each detection. No verdict
# depends on it, so without one the content is as good as with one.
catalogue=yes
if ! contained --network none --user "$user" \
    --mount "type=bind,source=$TEMP_DIR/content,target=/content,readonly" \
    --mount "type=bind,source=$TEMP_DIR/catalogue,target=/catalogue" \
    --mount "type=bind,source=$key,target=/signing-key.json,readonly" \
    "$TOOLS_IMAGE" python3 -m provaforge.cli catalogue --content /content --index /content --key-file /signing-key.json \
    --out /catalogue >"$TEMP_DIR/catalogue.log" 2>&1 ||
    [ ! -s "$TEMP_DIR/catalogue/catalogue.json" ] || [ ! -s "$TEMP_DIR/catalogue/catalogue.json.sig" ]; then
    catalogue=no
    plain <"$TEMP_DIR/catalogue.log" | sed 's/^/  /'
    warn "The catalogue could not be made. Scans are as good as before, and the web console shows no product groups for the detections."
fi

# The rules for devices belong to this list too. No scan needs them: without them a
# search of a network finds devices and says of none what it is.
devices=yes
if ! contained --network none --user "$user" \
    --mount "type=bind,source=$TEMP_DIR/content,target=/content,readonly" \
    --mount "type=bind,source=$TEMP_DIR/devices,target=/devices" \
    --mount "type=bind,source=$key,target=/signing-key.json,readonly" \
    "$TOOLS_IMAGE" python3 -m provaforge.cli devices --content /content --index /content --key-file /signing-key.json \
    --out /devices --allow-unreviewed >"$TEMP_DIR/devices.log" 2>&1 ||
    [ ! -s "$TEMP_DIR/devices/fingerprints.json" ] || [ ! -s "$TEMP_DIR/devices/fingerprints.json.sig" ]; then
    devices=no
    plain <"$TEMP_DIR/devices.log" | sed 's/^/  /'
    warn "The rules that name devices could not be made. Scans are as good as before, and a search of a network says of no device what it is."
fi

step "Check the signature and load the content"
code=0
load "$TEMP_DIR/content" "$DATA_DIR/state" >"$TEMP_DIR/load.log" 2>&1 || code=$?
# The console asks for the daily checks itself, at another place. Here are none, and that is no fault.
plain <"$TEMP_DIR/load.log" | grep -v '^ *automatic  *none: there is no added part at the source' || true
[ "$code" -eq 0 ] || explain "$code"

# Publish the copy that the scanner in the background and the console read: new
# files first, then the list that names them, and the signature last. Whoever
# reads in between sees files that do not fit the list, and keeps what it has.
mkdir -p "$DATA_DIR/content/detections" "$DATA_DIR/content/keys"
publish() { # publish <directory>: rows, titles, lists about attacks and links, only what changed
    for part in rows meta attacks applies; do
        [ ! -d "$TEMP_DIR/content/$part" ] || mkdir -p "$1/$part"
        for file in "$TEMP_DIR/content/$part"/*.gz; do
            [ ! -f "$file" ] || cmp -s -- "$file" "$1/$part/${file##*/}" || cp -- "$file" "$1/$part/"
        done
    done
    for file in signals.json.gz kernel.jsonl.gz; do
        [ ! -f "$TEMP_DIR/content/$file" ] || cp -- "$TEMP_DIR/content/$file" "$1/"
    done
    for file in "$TEMP_DIR"/content/intel/*.json; do
        [ ! -f "$file" ] || { mkdir -p "$1/intel" && cp -- "$file" "$1/intel/"; }
    done
}
withdraw() { # withdraw <directory>: files that no list names any more
    for file in "$1"/rows/*.gz "$1"/meta/*.gz "$1"/attacks/*.gz "$1"/applies/*.gz "$1/signals.json.gz" "$1/kernel.jsonl.gz" "$1"/intel/*.json "$1"/detections/*.json; do
        [ ! -f "$file" ] || [ -e "$TEMP_DIR/content/${file#"$1/"}" ] || rm -f -- "$file"
    done
}
publish "$DATA_DIR/signing/content"
cp -- "$TEMP_DIR"/content/index.json "$TEMP_DIR"/content/index.json.sig "$DATA_DIR/signing/content/"
withdraw "$DATA_DIR/signing/content"
publish "$DATA_DIR/content"
cp -- "$TEMP_DIR"/content/detections/*.json "$DATA_DIR/content/detections/"
cp -- "$TEMP_DIR/content/keys/$key_name.json" "$DATA_DIR/content/keys/"
if [ "$catalogue" = yes ]; then
    cp -- "$TEMP_DIR/catalogue/catalogue.json" "$TEMP_DIR/catalogue/catalogue.json.sig" "$DATA_DIR/content/"
else
    rm -f -- "$DATA_DIR/content/catalogue.json" "$DATA_DIR/content/catalogue.json.sig" # the one there is of another list
fi
if [ "$devices" = yes ]; then
    cp -- "$TEMP_DIR/devices/fingerprints.json" "$TEMP_DIR/devices/fingerprints.json.sig" "$DATA_DIR/content/"
else
    rm -f -- "$DATA_DIR/content/fingerprints.json" "$DATA_DIR/content/fingerprints.json.sig"
fi
cp -- "$TEMP_DIR/content/index.json" "$DATA_DIR/content/"
cp -- "$TEMP_DIR/content/index.json.sig" "$DATA_DIR/content/"
withdraw "$DATA_DIR/content"
note_run "signed and loaded $count detections"

say ""
say "Done. Scans use the new content from now on."
if [ -e "$DATA_DIR/console/console.yaml" ]; then
    say "The web console takes it within 70 minutes, or at once with \"Update now\" under Settings, Detection content."
fi
say "It is good for $CONTENT_DAYS days. After that, run this script again."
[ "${PROVASET_UPDATE:-}" = console ] || version_data_too_old # update-console.sh says it as its last word
