#!/bin/sh
# Makes a backup of the web console, also while it runs.
#
#   scripts/backup-console.sh
#
#   --to DIRECTORY   write it there, for example to a disk of another machine.
#                    Without it: ~/provaset-data/backups
#   --keep NUMBER    afterwards keep only the newest backups in that directory.
#                    Only files with the name of a backup are deleted
#   --help           this text
#
# In the backup: the database with machines, findings, users and the encrypted
# SSH keys, the configuration, the certificates, the detection content and the
# key that signs it on this machine. NOT in it: the master key, which opens the
# SSH keys. Keep a copy of that apart from the backups. Finished reports are in
# it as well, because the database holds them.
#
# Treat the file like a password: it names your machines and their flaws.
#
# Every night at 2:20, with the newest 14 kept, "crontab -e" and this line:
#   20 2 * * * $HOME/provaset/scripts/backup-console.sh --keep 14 >/dev/null
#
# Bring a backup back with scripts/restore-console.sh.
#
# Exit code 0: the backup is made. 2: there is no new backup.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

to=$DATA_DIR/backups
keep=
while [ "$#" -gt 0 ]; do
    case $1 in
        --to) option_value "$1" "$#"; to=$2; shift ;;
        --keep) option_value "$1" "$#"; keep=$2; shift ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
case $keep in
    '') ;;
    *[!0-9]* | 0*) usage_error "--keep needs a number from 1" ;;
esac
check_path "$to" "The directory for the backup"
refuse_sudo
need_install
need_console
new_temp

make_backup "$to"
note_run "wrote $BACKUP"
say "The backup is in $BACKUP ($(($(wc -c <"$BACKUP") / 1048576 + 1)) MB)."
if [ -n "$keep" ]; then
    find "$to" -maxdepth 1 -type f -name 'provaset-console-????????T??????Z.tar.gz' | sort -r | tail -n +"$((keep + 1))" | while IFS= read -r old; do
        rm -f -- "$old"
        say "Deleted the old backup ${old##*/}."
    done
fi
say "Copy it to another computer. The master key is not in it: $CONSOLE_DIR/master.key"
