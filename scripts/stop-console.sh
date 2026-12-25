#!/bin/sh
# Stops the web console. Its data stays, and start-console.sh continues with it.
#
#   scripts/stop-console.sh
#
# THIS SCRIPT IS PREPARED FOR A LATER VERSION, together with start-console.sh.
#
#   --help   this text
#
# Exit code 0: the console does not run any more, or did not run. 2: an error.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

case ${1:-} in
    '') ;;
    -h | --help) help; exit 0 ;;
    *) usage_error "unknown option $1" ;;
esac
refuse_sudo
data_path_ok
need_docker

if ! dk container inspect provaset-console >/dev/null 2>&1; then
    say "The console does not run."
    [ -e "$DATA_DIR/console" ] || say "This machine never had one: scripts/start-console.sh says whether this build has a console."
    exit 0
fi
# Docker asks the console to end and waits: scans in progress are marked as
# interrupted, and the database is closed.
dk stop -t 20 provaset-console >/dev/null
dk rm -v provaset-console >/dev/null
note_run "stopped"
say "The console is stopped. Its data stays in $DATA_DIR/console."
