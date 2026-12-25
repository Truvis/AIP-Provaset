#!/bin/sh
# Lets somebody into the web console who has lost the password.
#
#   scripts/reset-admin.sh NAME
#
# Prints a one-time password for the user NAME. It works for 48 hours, and the
# console asks for a new password right after the sign-in. All sessions of the
# user end. When there is no user NAME, the script names the admins.
#
#   --phone   the phone is lost as well: switch the one-time codes of this user
#             off. Set them up again under Account
#   --help    this text
#
# Whoever can start this script can get into the console. That is why the
# account on this machine needs a good password itself. The audit log of the
# console keeps a line about it.
#
# Exit code 0: the password is reset. 2: nothing was changed.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

name='' phone=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --phone) phone=yes ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$name" ] || usage_error "one user at a time"; name=$1 ;;
    esac
    shift
done
[ -n "$name" ] || usage_error "name the user, for example: scripts/reset-admin.sh admin"
refuse_sudo
need_install
need_console
new_temp

set -- --user "$name"
[ "$phone" = no ] || set -- "$@" --reset-one-time-codes
if ! console_once "$(console_image)" "$CONSOLE_DIR/console.yaml" reset-password "$@" >"$TEMP_DIR/password" 2>"$TEMP_DIR/messages"; then
    fail "$(plain <"$TEMP_DIR/messages" | grep -v ' level=' | tail -n 1 | sed 's/^provaset console: //')" "Nothing was changed."
fi
note_run "reset the password of a user"
say "One-time password for $name:"
say ""
say "    $(plain <"$TEMP_DIR/password" | head -n 1)"
say ""
say "It works for 48 hours. Sign in with it, and the console asks for a new password."
[ "$phone" = no ] || say "One-time codes are off for this user. Set them up again under Account."
if ! console_running; then say "The console does not run now. Start it with scripts/start-console.sh."; fi
