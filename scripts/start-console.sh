#!/bin/sh
# Starts the web console of Provaset, and makes it the first time.
#
#   scripts/start-console.sh              start it, with questions the first time
#   scripts/start-console.sh --dry-run    only show what would happen
#
# The first time the script makes a directory for the console with its own
# master key and asks which networks the console may scan. Then it starts the
# console in a container, waits until it works, and shows the address, the
# fingerprint of its certificate and the token for the first sign-in. When the
# console runs already, it only shows how to open it. After a restart of the
# machine, Docker starts the console again.
#
# The console can be reached from this machine only. From your own computer you
# open it through SSH, and the script prints the command.
#
#   --networks "LIST"       networks that may be scanned, for example
#                           "192.168.1.0/24 10.0.0.5". Can be changed later
#   --mail-networks "LIST"  networks of your mail server and of webhooks. Without
#                           one the console sends nothing. "" switches it off
#   --find-in "LIST"        networks that the console may search for machines
#   --port NUMBER           another port than 8443
#   --open [ADDRESS]        open the port for other computers. Read the warning
#                           first. ADDRESS is one of this machine. Without it
#                           the script takes the one that you have typed for
#                           SSH, or the only one, or it asks
#   --close                 take that back
#   --yes                   answer yes, and take the suggested network
#   --dry-run               change nothing
#   --help                  this text
#
# An option that changes something starts the console again. A scan that runs
# then is marked as interrupted, and people have to sign in once more only when
# the address changed.
#
# Exit code 0: the console runs. 2: it does not.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

networks='' mail='' find_in='' port='' open=''
change=no close=no open_it=no set_networks=no set_mail=no set_find=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --networks) option_value "$1" "$#"; networks=$2 set_networks=yes change=yes; shift ;;
        --mail-networks) option_value "$1" "$#"; mail=$2 set_mail=yes change=yes; shift ;;
        --find-in) option_value "$1" "$#"; find_in=$2 set_find=yes change=yes; shift ;;
        --port) option_value "$1" "$#"; port=$2 change=yes; shift ;;
        --open)
            open_it=yes change=yes
            case ${2---} in --*) ;; *) open=$2; shift ;; esac ;;
        --close) close=yes change=yes ;;
        --yes) ASSUME_YES=yes ;;
        --dry-run) DRY_RUN=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
case $port in
    '') ;;
    *[!0-9]* | 0*) usage_error "--port needs a number from 1 to 65535" ;;
    *) [ "$port" -le 65535 ] || usage_error "--port needs a number from 1 to 65535" ;;
esac
case $open in
    0.0.0.0 | *[!0-9.]*) usage_error "--open needs one IPv4 address of this machine, for example 192.168.1.20" ;;
esac
[ "$open_it" = no ] || [ "$close" = no ] || usage_error "--open and --close do not go together"
[ "$set_networks" = no ] || [ -n "$networks" ] || usage_error "--networks needs at least one network"
check_networks "$networks $mail $find_in"
refuse_sudo
need_install
if [ "$open_it" = yes ] && [ -z "$open" ]; then choose_address; fi

if [ "$DRY_RUN" = no ] && [ "$change" = no ] && console_made && console_running; then
    say "The console runs already."
    stay_after_boot
    how_to_open
    show_token
    exit 0
fi

[ "$DRY_RUN" = no ] || say "This is a dry run. Nothing will be changed."
if console_made && ! same_program; then
    fail "The program is another one than the last time the console ran." "scripts/update-console.sh --no-build makes a backup first, starts the new one, and goes back when it does not work."
fi

# ---- the first time -----------------------------------------------------------

[ "$DRY_RUN" = yes ] || new_temp
if ! console_made; then
    step "Make the console"
    if [ -e "$CONSOLE_DIR" ] && [ -n "$(ls -A -- "$CONSOLE_DIR")" ]; then
        fail "$CONSOLE_DIR is not complete, for example because an earlier start was cut off." "Move it away and start this script again: mv $CONSOLE_DIR $CONSOLE_DIR.old"
    fi
    if [ "$set_networks" = no ]; then
        networks=$(own_networks)
        # The test targets are machines to try the console on.
        if dk network inspect "$TARGETS_NETWORK" >/dev/null 2>&1; then networks="$networks $TARGETS_NET.0/24"; fi
        networks=${networks# }
        say "The console connects to machines in the networks that you name here, and to no other"
        say "address, whatever somebody types into it later. Name only networks that are yours."
        if [ -n "$networks" ]; then say "This machine is in: $networks"; fi
        if [ "$ASSUME_YES" = no ] && [ "$DRY_RUN" = no ]; then
            [ -t 0 ] || fail "This step needs an answer, and nobody can type one here." "Use --networks \"192.168.1.0/24\", or --yes to take the network of this machine."
            printf 'Networks, with spaces between them%s: ' "${networks:+ [Enter: $networks]}"
            answer=
            IFS= read -r answer || true
            networks=${answer:-$networks}
        fi
        [ -n "$networks" ] || fail "The console needs at least one network." "Start again with --networks \"192.168.1.0/24\"."
        check_networks "$networks"
    fi
    if [ "$DRY_RUN" = yes ]; then
        say "  would create: $CONSOLE_DIR with a new master key, a configuration and an empty database"
        say "  would allow scans in: $networks"
    else
        # Everything is made next to its place and moved there at the end, so
        # that a start that is cut off leaves nothing half done.
        new=$TEMP_DIR/console
        mkdir -m 0700 "$new"
        give_to_scanner "$new"
        contained --network none --user "$CONSOLE_USER" --mount "type=bind,source=$new,target=/console" \
            "$SCANNER_IMAGE" console init --dir /console >"$TEMP_DIR/init.log" 2>&1 ||
            fail "The configuration could not be made." "$(plain <"$TEMP_DIR/init.log" | tail -n 1)"
        rmdir -- "$new/trust" # the console trusts the keys that the scanner trusts
        mkdir -m 0700 "$new/data" "$new/state" "$new/tls"
        yaml_value "$new/console.yaml" listen 0.0.0.0:8443 # in the container. compose decides who reaches it
        yaml_value "$new/console.yaml" source /content
        yaml_list "$new/console.yaml" allowed_networks "$networks"
        give_to_scanner "$new"
        [ ! -d "$CONSOLE_DIR" ] || rmdir -- "$CONSOLE_DIR"
        mv -- "$new" "$CONSOLE_DIR"
        save_settings 8443 '' # another port is a change, below
        say "Made $CONSOLE_DIR. The console may scan: $networks"
        say ""
        say "KEEP A COPY OF THE MASTER KEY in a safe place, for example in your password manager:"
        say "    $CONSOLE_DIR/master.key"
        say "It opens the SSH keys that the console stores. No backup contains it, and nobody can"
        say "make it again."
    fi
    set_networks=no
fi

# ---- changes ------------------------------------------------------------------

if [ "$DRY_RUN" = no ]; then
    port=${port:-$(console_port)}
    if [ -z "$open" ] && [ "$close" = no ]; then open=$(console_open); fi
else
    port=${port:-8443}
fi
if [ -n "$open" ] && { [ "$DRY_RUN" = yes ] || [ "$open" != "$(console_open)" ]; }; then
    own_addresses | grep -qxF "$open" || fail "This machine does not have the address $open." "Its addresses: $(own_addresses | tr '\n' ' ')"
    say ""
    say "WARNING. Everybody who reaches $open can then open the sign-in page of the console, and the"
    say "console holds the SSH keys to your machines. Docker opens the port itself: a firewall such"
    say "as ufw does NOT block it. Do this in a network that you trust, never on an address that the"
    say "internet reaches, and set up one-time codes for every user. The SSH tunnel needs none of this."
    say "One setting of this machine is written too, so that the console comes back after a restart:"
    say "$EARLY_FILE"
    ask "Open port $port on $open?" || fail "The port stays closed. Nothing was changed."
fi
if [ "$DRY_RUN" = yes ]; then
    say "  would start: docker compose -f examples/console/docker-compose.yml up -d"
    say "  would listen on: 127.0.0.1:$port${open:+ and $open:$port}"
    [ -z "$open" ] || say "  would write: $EARLY_FILE ($EARLY_SETTING)"
    say "  would wait until the console answers, and show its address, the fingerprint and the token"
    exit 0
fi

if [ "$change" = yes ]; then
    work=$TEMP_DIR/console.yaml
    cat "$CONSOLE_DIR/console.yaml" >"$work"
    [ "$set_networks" = no ] || yaml_list "$work" allowed_networks "$networks"
    [ "$set_mail" = no ] || yaml_list "$work" notification_networks "$mail"
    [ "$set_find" = no ] || yaml_list "$work" discovery_networks "$find_in"
    console_address "$work" "$(console_port)" "$(console_open)" "$port" "$open"
    chmod 0644 "$work"
    check_config "$SCANNER_IMAGE" "$work" || fail "The console does not accept this change, for the reason above. Nothing was changed."
    cp -p -- "$CONSOLE_DIR/compose.env" "$TEMP_DIR/compose.env"
    cp -p -- "$CONSOLE_DIR/console.yaml" "$TEMP_DIR/console.yaml.old"
    cat "$work" >"$CONSOLE_DIR/console.yaml"
    save_settings "$port" "$open"
else
    check_config "$SCANNER_IMAGE" "$CONSOLE_DIR/console.yaml" || fail "The console cannot start with its configuration, for the reason above." "Networks are changed with --networks \"192.168.1.0/24\". Everything else is in $CONSOLE_DIR/console.yaml, and docs/CONSOLE_GUIDE.md explains it."
    save_settings "$port" "$open"
fi

step "Start the console"
[ -s "$DATA_DIR/content/index.json" ] || warn "There is no detection content yet, so nothing can be found. Run scripts/update-content.sh."
if ! console_up; then
    note_run "the console did not start"
    if [ "$change" = yes ] && [ -e "$TEMP_DIR/compose.env" ]; then
        cat "$TEMP_DIR/console.yaml.old" >"$CONSOLE_DIR/console.yaml"
        cat "$TEMP_DIR/compose.env" >"$CONSOLE_ENV"
        fail "The console did not start with this change, for the reason above. The change was taken back." "scripts/start-console.sh starts it as it was."
    fi
    fail "The console did not start, for the reason above." "Its data was not changed. docs/CONSOLE_GUIDE.md has a list of messages and what to do."
fi
start_after_boot "$open"
note_run "started on port $port${open:+, open on $open}"
say "The console runs."
how_to_open
show_token
say ""
say "Stop it: scripts/stop-console.sh. How to go on: docs/CONSOLE_GUIDE.md."
