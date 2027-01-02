#!/bin/sh
# Lets the web console take the checks that are built every day and that no
# person has read. They can find more, and they can hide nothing: the program
# sees to that, not the checks (docs/SPEC.md section 7.5).
#
#   scripts/take-daily-checks.sh
#
# It copies the public halves of the keys that may only add from this project
# directory to the keys that the console trusts, writes the address of the
# checks into the configuration, and starts the console again. From then on the
# console looks for new ones by itself.
#
# Start it again when a key was stolen or replaced ("git pull" first): a key that
# is no longer in this project directory is taken off the console, and what it has
# signed does not count any more.
#
#   --source ADDRESS   where the checks are. Default: the branch content-live of
#                      the repository that this project directory came from
#   --off              take the address and the keys out again. The checks are
#                      gone when the console has started again, and the next scan
#                      retires what only they have found
#   --dry-run          only say what would be done
#   --help             this text
#
# Exit code 0: the console runs with the new setting. 2: nothing was changed, or
# the message says what was.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

address='' off=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --source) [ "$#" -ge 2 ] || usage_error "--source needs an address"; address=$2; shift ;;
        --off) off=yes ;;
        --dry-run) DRY_RUN=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
need_install
need_console
new_temp

keys=$PROJECT_DIR/content/keys/only-add
if [ "$off" = no ]; then
    if [ -z "$address" ]; then
        place=$(git -C "$PROJECT_DIR" remote get-url origin 2>/dev/null | sed -nE 's#^(https://([^@/]*@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$#\3#p' | sed 's/\.git$//')
        [ -n "$place" ] || fail "It is not known where this project directory came from." "Name the place: --source https://raw.githubusercontent.com/OWNER/REPO/content-live/content/added"
        address=https://raw.githubusercontent.com/$place/content-live/content/added
    fi
    case $address in https://*) ;; *) fail "The address has to begin with https://." "Look at --source." ;; esac
    case $address in *[!A-Za-z0-9._/:-]*) fail "The address has a character that does not belong there." "Look at --source." ;; esac
    ls "$keys"/add-*.json >/dev/null 2>&1 || fail "There is no key in content/keys/only-add yet." "scripts/make-signing-keys.sh makes one. Then \"git pull\" brings it here. To take a key off the console that it still trusts: --off"
fi

# write_address <file> <address or nothing> puts the line below "  source:" of the part "content:", or takes it out.
write_address() {
    ADDRESS=$2 awk '
        /^[^ #]/ { part = $1 }
        part == "content:" && /^  added_source:/ { next }
        { print }
        part == "content:" && /^  source:/ && ENVIRON["ADDRESS"] != "" { print "  added_source: " ENVIRON["ADDRESS"]; done++ }
        END { if (ENVIRON["ADDRESS"] != "" && done != 1) exit 1 }' "$1"
}

if [ "$DRY_RUN" = yes ]; then
    if [ "$off" = yes ]; then say "  would take the address and the keys that may only add out of the console"; else say "  would take the daily checks from $address"; fi
    exit 0
fi

write_address "$CONSOLE_DIR/console.yaml" "$address" >"$TEMP_DIR/console.yaml" || fail "$CONSOLE_DIR/console.yaml does not have the line \"source:\" below \"content:\" exactly once." "Write \"added_source: $address\" there by hand."
give_to_scanner "$TEMP_DIR/console.yaml"
if [ "$off" = yes ]; then
    rm -rf -- "$DATA_DIR/trust/only-add"
else
    mkdir -p "$DATA_DIR/trust/only-add"
    for key in "$DATA_DIR/trust/only-add"/*; do
        if [ -e "$key" ] && [ ! -e "$keys/${key##*/}" ]; then
            rm -f -- "$key"
            say "The key ${key##*/} is not in this project directory any more. The console does not trust it any more either."
        fi
    done
    for key in "$keys"/add-*.json; do
        cp -- "$key" "$DATA_DIR/trust/only-add/"
        chmod 0644 "$DATA_DIR/trust/only-add/${key##*/}"
    done
    chmod 0755 "$DATA_DIR/trust/only-add"
fi
if ! console_once "$SCANNER_IMAGE" "$TEMP_DIR/console.yaml" check-config >"$TEMP_DIR/check.log" 2>&1; then
    fail "The console does not take the new configuration. The old one is still there." "$(plain <"$TEMP_DIR/check.log" | tail -n 1)"
fi
cat "$TEMP_DIR/console.yaml" >"$CONSOLE_DIR/console.yaml"
if console_running; then
    compose_console restart >"$TEMP_DIR/restart.log" 2>&1 || fail "The console did not start again." "$(plain <"$TEMP_DIR/restart.log" | tail -n 1)"
fi
if [ "$off" = yes ]; then
    say "The console takes no more daily checks."
else
    say "The console takes the daily checks from $address."
    say "Each of them says on its page: made automatically, not reviewed."
fi
