#!/bin/sh
# Stops the test targets and removes them.
#
#   scripts/stop-test-targets.sh             remove all targets and their network
#   scripts/stop-test-targets.sh ssh-vuln    switch one target off, as if
#                                            somebody pulled the plug. Start it
#                                            again with start-test-targets.sh
#
#   --images   also remove the images, which frees the disk space
#   --help     this text
#
# Only containers, networks and images that start-test-targets.sh made are
# touched. Reports stay.
#
# Exit code 0: done. 2: something failed.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"

images=no
one=
while [ "$#" -gt 0 ]; do
    case $1 in
        --images) images=yes ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$one" ] || usage_error "one target at a time, or none for all of them"
            [ -n "$(target_line "$1")" ] || usage_error "there is no test target $1"
            one=$1 ;;
    esac
    shift
done
refuse_sudo
data_path_ok
need_docker

if [ -n "$one" ]; then
    [ "$images" = no ] || usage_error "--images goes with all targets"
    dk container inspect "$TARGETS_PREFIX-$one" >/dev/null 2>&1 || fail "The target $one does not exist."
    dk stop -t 2 "$TARGETS_PREFIX-$one" >/dev/null
    note_run "switched $one off"
    say "$one is off. A scan of $(target_address "$one") has to say that the machine could not be reached."
    exit 0
fi

count=0
for container in $(dk ps -aq --filter "label=$TARGETS_LABEL"); do
    dk rm -f -v "$container" >/dev/null
    count=$((count + 1))
done
say "$count test target(s) stopped and removed."
for network in $(dk network ls -q --filter "label=$TARGETS_LABEL"); do
    dk network disconnect -f "$network" provaset-console >/dev/null 2>&1 || true
    dk network rm "$network" >/dev/null
    say "Their network is removed."
done
# The host keys of these addresses belong to nothing any more.
if [ -s "$DATA_DIR/ssh/known_hosts" ]; then
    for name in $(target_names); do
        ssh-keygen -R "$(target_address "$name")" -f "$DATA_DIR/ssh/known_hosts" >/dev/null 2>&1 || true
    done
    rm -f -- "$DATA_DIR/ssh/known_hosts.old"
    chmod 0600 "$DATA_DIR/ssh/known_hosts"
    give_to_scanner "$DATA_DIR/ssh/known_hosts"
fi
if [ "$images" = yes ]; then
    for name in $(target_names); do
        if have_image "$TARGETS_IMAGE/$name:lab"; then dk image rm "$TARGETS_IMAGE/$name:lab" >/dev/null; say "Image $name removed."; fi
    done
fi
note_run "removed $count targets"
