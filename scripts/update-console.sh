#!/bin/sh
# Brings the web console to the version of this project directory.
#
#   scripts/update-console.sh
#
# First get the new version: "git pull" in the project directory, or put the new
# file in its place. docs/CONSOLE_GUIDE.md section 11 has the commands. Then this
# script
#
#   1. fetches the new program, or builds it, and lets it check your
#      configuration,
#   2. makes a backup and keeps a copy of the data,
#   3. stops the console, starts the new one and waits until it works. When it
#      does not, the old program comes back with the data of before. A console that
#      is open to the network gets the setting of this machine with which it comes
#      back after a restart,
#   4. signs the detections of the new version, and says so when this version
#      needs new version data too.
#
# The console is away for less than a minute in step 3. A scan that runs then is
# marked as interrupted.
#
#   --build      build the images here and do not fetch them from GitHub
#   --no-build   the images are there already, for example because
#                scripts/install.sh has fetched or built them
#   --yes        answer yes to the question
#   --help       this text
#
# Exit code 0: the new version runs. 2: it does not. The old one then runs
# again, and the script says so.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

build=yes
while [ "$#" -gt 0 ]; do
    case $1 in
        --build) BUILD_HERE=yes ;;
        --no-build) build=no ;;
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
need_install
need_console
new_temp

new_scanner=$(with_tag "$SCANNER_IMAGE" update)
new_tools=$(with_tag "$TOOLS_IMAGE" update)
old_scanner=$(with_tag "$SCANNER_IMAGE" last-console)
old_tools=$(with_tag "$TOOLS_IMAGE" last-console)
version_of() { dk image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}, {{printf "%.12s" (index .Config.Labels "org.opencontainers.image.revision")}}, built {{printf "%.16s" .Created}} UTC' "$1" | sed 's/, unknown,/,/; s/T\([0-9:]*\) UTC$/ \1 UTC/'; }

drop_new() { dk image rm "$new_scanner" "$new_tools" >/dev/null 2>&1 || true; }
trap 'code=$?; trap - EXIT; drop_new; remove_temp "$code"' EXIT

# ---- 1. the new program ----------------------------------------------------------

step "1. The new program"
if [ "$build" = yes ]; then
    say "The console goes on meanwhile."
    get_images "$new_scanner" "$new_tools"
else
    dk tag "$SCANNER_IMAGE" "$new_scanner"
    dk tag "$TOOLS_IMAGE" "$new_tools"
fi
way_back=yes
if have_image "$old_scanner" && have_image "$old_tools"; then
    say "Now:  version $(version_of "$old_scanner" | plain)"
else
    way_back=no
    warn "The program that ran before is not on this machine any more. If the new one does not work, the way back is longer: docs/RUNBOOK.md section 8.1."
    ask "Go on?" || fail "Nothing was changed."
fi
say "Then: version $(version_of "$new_scanner" | plain)"
check_config "$new_scanner" "$CONSOLE_DIR/console.yaml" ||
    fail "The new version does not accept your configuration, for the reason above. The old one goes on." "The file is $CONSOLE_DIR/console.yaml. Change it as the message says and start this script again."

# ---- 2. the backup ----------------------------------------------------------------

step "2. The backup"
need_space "$DATA_DIR" "$(($(used_kb "$CONSOLE_DIR/data" "$CONSOLE_DIR/state") * 2 + 51200))" "the backup and the copy of the data"
make_backup "$DATA_DIR/backups"
say "  $BACKUP"

# ---- 3. the change -----------------------------------------------------------------

step "3. Start the new version"
was=stopped
if console_running; then was=running; fi
copy=$DATA_DIR/console-before-update
undone=yes
# go_back puts the old program and the old data in their place.
go_back() {
    set +e
    [ "$undone" = no ] || return 0
    console_down
    if [ -d "$copy/data" ]; then
        rm -rf -- "${CONSOLE_DIR:?}/data" "${CONSOLE_DIR:?}/state"
        mv -- "$copy/data" "$copy/state" "$CONSOLE_DIR/"
        cat "$copy/console.yaml" >"$CONSOLE_DIR/console.yaml"
    fi
    rm -rf -- "$copy"
    drop_new
    if [ "$way_back" = yes ]; then
        dk tag "$old_scanner" "$SCANNER_IMAGE"
        dk tag "$old_tools" "$TOOLS_IMAGE"
    fi
    if [ "$was" = running ] && [ "$way_back" = yes ] && console_up; then
        say ""
        say "The old version runs again, with the data of before."
    fi
    note_run "update taken back"
}
rm -rf -- "$copy"
undone=no
trap 'code=$?; trap - EXIT; go_back; remove_temp "$code"' EXIT
console_down
mkdir -m 0700 "$copy"
# While the console is stopped its files do not change.
cp -a -- "$CONSOLE_DIR/data" "$CONSOLE_DIR/state" "$CONSOLE_DIR/console.yaml" "$copy/" || { rm -rf -- "$copy"; fail "The data could not be copied. Is the disk full? df -h $DATA_DIR" "The update was not made."; }
dk tag "$new_scanner" "$SCANNER_IMAGE"
dk tag "$new_tools" "$TOOLS_IMAGE"
if ! console_up; then
    fail "The new version did not start, for the reason above. The update is taken back." "The backup from before the update: $BACKUP"
fi
undone=yes
trap remove_temp EXIT
rm -rf -- "$copy"
drop_new
say "The console runs with the new version."
note_run "updated to $(version_of "$SCANNER_IMAGE" | plain)"
stay_after_boot

# ---- 4. everything else that uses the program ------------------------------------------

take_program >/dev/null
if [ -n "$(dk ps -q --filter label=com.docker.compose.project=provaset-host)" ]; then
    compose_service up -d >/dev/null 2>&1 || warn "The scanner in the background did not start again. Run scripts/install.sh."
fi
step "4. The detections of the new version"
PROVASET_UPDATE=console "$SCRIPTS_DIR/update-content.sh" || warn "The detections were not updated. The console goes on with those it has. Run scripts/update-content.sh again."
if [ "$was" = stopped ]; then
    console_down
    say "The console was stopped before the update, so it is stopped again."
fi
say ""
say "Done. The backup from before the update: $BACKUP"
version_data_too_old
