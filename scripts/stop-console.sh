#!/bin/sh
# Stops the web console. Its data stays, and start-console.sh continues with it.
#
#   scripts/stop-console.sh
#
# The console gets up to 40 seconds to end what it does. A scan that runs is
# marked as interrupted, and no finding changes because of it. A console that
# was stopped stays off, also after a restart of the machine.
#
#   --help   this text
#
# Exit code 0: the console does not run any more, or did not run. 2: an error.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

case ${1:-} in
    '') ;;
    -h | --help) help; exit 0 ;;
    *) usage_error "unknown option $1" ;;
esac
refuse_sudo
data_path_ok
need_docker

if ! dk container inspect "$CONSOLE" >/dev/null 2>&1; then
    say "The console does not run."
    console_made || say "This machine has no console yet. scripts/start-console.sh makes one."
    exit 0
fi
console_down
note_run "stopped"
say "The console is stopped. Its data stays in $CONSOLE_DIR."
