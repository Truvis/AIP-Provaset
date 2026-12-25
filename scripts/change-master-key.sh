#!/bin/sh
# Gives the web console a new master key.
#
#   scripts/change-master-key.sh
#
# The master key opens the SSH keys, the mail password and the other secrets
# that the console stores. Change it when somebody may have seen it, or when
# somebody leaves who had a copy. The secrets themselves stay the same: when an
# SSH key was seen as well, make a new one in the console.
#
# The script makes a backup, stops the console for some seconds, encrypts the
# stored secrets with the new key and starts the console again.
#
#   --yes    answer yes to the question
#   --help   this text
#
# Exit code 0: the console runs with the new key. 2: it does not, and the script
# says which key is the right one.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

while [ "$#" -gt 0 ]; do
    case $1 in
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
need_install
need_console
same_program || fail "The program is another one than the last time the console ran." "Run scripts/update-console.sh --no-build first."
ask "Give the console a new master key now? It is away for some seconds." || fail "Nothing was changed."
new_temp

step "Backup"
make_backup "$DATA_DIR/backups"
say "  $BACKUP"

step "New key"
now=$(stamp)
was=stopped
if console_running; then was=running; fi
# Next to the old one before anything is encrypted with it, so that it cannot get
# lost when the machine stops in the middle.
(umask 077 && head -c 32 /dev/urandom | base64 >"$CONSOLE_DIR/master.key.new")
give_to_scanner "$CONSOLE_DIR/master.key.new"
console_down
CONSOLE_EXTRA_MOUNT="type=bind,source=$CONSOLE_DIR/master.key.new,target=/console/master.key.new,readonly"
if ! console_once "$SCANNER_IMAGE" "$CONSOLE_DIR/console.yaml" rotate-master-key --new-key-file /console/master.key.new >"$TEMP_DIR/rotate.log" 2>&1; then
    plain <"$TEMP_DIR/rotate.log" | tail -n 3 | sed 's/^/  /'
    rm -f -- "$CONSOLE_DIR/master.key.new"
    CONSOLE_EXTRA_MOUNT=
    if [ "$was" = running ]; then console_up || true; fi
    fail "The key was not changed, for the reason above. The old one is still right."
fi
CONSOLE_EXTRA_MOUNT=
mv -- "$CONSOLE_DIR/master.key" "$CONSOLE_DIR/master.key.until-$now"
mv -- "$CONSOLE_DIR/master.key.new" "$CONSOLE_DIR/master.key"
note_run "changed the master key"
console_up || fail "The key was changed, and the console did not start, for the reason above." "The right key is $CONSOLE_DIR/master.key."
if [ "$was" = stopped ]; then console_down; fi

say "The console works with the new master key."
say ""
say "KEEP A COPY OF THE NEW KEY in a safe place: $CONSOLE_DIR/master.key"
say "The backups that you have need the OLD key. It is in $CONSOLE_DIR/master.key.until-$now"
say "Move it to where your copy of it was, or delete it together with those backups. Then make"
say "a new backup: scripts/backup-console.sh"
