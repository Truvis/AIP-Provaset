#!/bin/sh
# Brings the web console back from a backup.
#
#   scripts/restore-console.sh FILE
#   scripts/restore-console.sh --list
#
# For a lost or damaged console on this machine, and for a move to a new one: on
# a new machine run scripts/install.sh first, copy the backup and the master key
# to it, and name both.
#
#   --master-key FILE   the master key that belongs to the backup. Without it the
#                       key that is on this machine is used
#   --list              show the backups on this machine
#   --yes               answer yes to the question
#   --help              this text
#
# The console that is here now is not deleted. It is moved to a directory next
# to it, and it comes back by itself when the one from the backup does not
# start. What happened after the backup was made is not in it: scan again
# afterwards.
#
# Exit code 0: the console from the backup runs. 2: it does not, and everything
# is as it was before.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"
. "$SCRIPTS_DIR/lib/console.sh"

file='' key='' list=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --master-key) option_value "$1" "$#"; key=$2; shift ;;
        --list) list=yes ;;
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$file" ] || usage_error "one backup at a time"; file=$1 ;;
    esac
    shift
done
refuse_sudo
data_path_ok
if [ "$list" = yes ]; then
    found=$(find "$DATA_DIR/backups" -maxdepth 1 -type f -name 'provaset-console-*.tar.gz' 2>/dev/null | sort -r)
    say "${found:-There is no backup in $DATA_DIR/backups.}"
    exit 0
fi
[ -n "$file" ] || usage_error "name the backup, or use --list"
[ -r "$file" ] || fail "This file cannot be read: $file"
[ -z "$key" ] || [ -r "$key" ] || fail "This file cannot be read: $key"
need_install
new_temp

# ---- look at the backup -----------------------------------------------------------

step "Look at the backup"
need_space "$DATA_DIR" "$(($(wc -c <"$file") * 6 / 1024 + 20480))" "unpacking the backup"
tar -tzf "$file" >"$TEMP_DIR/names" 2>/dev/null || fail "This is not a backup of the console, or it is damaged: $file"
if grep -qvE '^provaset-console(/|$)' "$TEMP_DIR/names" || grep -qE '(^|/)\.\.(/|$)' "$TEMP_DIR/names" || tar -tvzf "$file" | grep -qv '^[-d]'; then
    fail "This file has something in it that no backup of the console has. It was not unpacked."
fi
mkdir "$TEMP_DIR/unpacked"
tar -C "$TEMP_DIR/unpacked" --no-same-owner --no-same-permissions -xzf "$file"
from=$TEMP_DIR/unpacked/provaset-console
for part in about.txt SHA256SUMS console/console.db; do
    [ -s "$from/$part" ] || fail "This backup is not complete: $file"
done
(cd "$from" && sha256sum --check --quiet --strict SHA256SUMS) >"$TEMP_DIR/sums.log" 2>&1 || fail "This backup is damaged: $(plain <"$TEMP_DIR/sums.log" | head -n 1)" "Take another one: scripts/restore-console.sh --list"
grep -qx 'format 1' "$from/about.txt" || fail "This backup was made by a newer version of the project." "Get that version first."
say "Made: $(sed -n 's/^made //p' "$from/about.txt" | plain), by version $(sed -n 's/^program //p' "$from/about.txt" | plain | sed 's/ unknown$//')"

# Say it before anything is touched: with another key nothing could be opened.
if [ -z "$key" ]; then
    key=$CONSOLE_DIR/master.key
    [ -r "$key" ] || fail "The master key is needed and is not on this machine." "Name your copy of it: scripts/restore-console.sh --master-key FILE $file" "It is not in the backup on purpose. Without it nobody can open the stored SSH keys."
fi
[ "$(key_digest "$key")" = "$(sed -n 's/^master-key-sha256 //p' "$from/about.txt")" ] ||
    fail "This is not the master key of this backup: $key" "Nothing was changed. Name the right one with --master-key FILE. When you have replaced the key since then, it is the old one."
say "The master key belongs to it."

if console_made; then
    ask "Replace the console of this machine by the one from the backup?" || fail "Nothing was changed."
fi

# ---- put it together ----------------------------------------------------------------

now=$(stamp)
new=$TEMP_DIR/console
mkdir -m 0700 "$new" "$new/data" "$new/state" "$new/tls"
(umask 077 && printf '%s\n' "$(tr -d ' \t\r\n' <"$key")" >"$new/master.key")
cp -- "$from/console/console.yaml" "$from/console/compose.env" "$new/"
cp -- "$from/console/console.db" "$new/data/"
[ ! -d "$from/console/tls" ] || cp -R -- "$from/console/tls/." "$new/tls/"
[ ! -d "$from/console/data/tls" ] || cp -R -- "$from/console/data/tls" "$new/data/tls"
chmod -R go-rwx "$new/data" "$new/tls"
chmod 0644 "$new/console.yaml"
give_to_scanner "$new"

# The signed content goes with the console, when this machine signs with another
# key. Otherwise what is here is the same or newer.
own_content=yes
for signing in "$from"/signing/dev-*.private.json; do
    [ -e "$signing" ] || continue
    cmp -s -- "$signing" "$DATA_DIR/signing/${signing##*/}" || own_content=no
done

aside=$DATA_DIR/before-restore-$now
moved=
# put_back undoes everything from here on.
put_back() {
    set +e
    console_down
    [ ! -d "$CONSOLE_DIR" ] || mv -- "$CONSOLE_DIR" "$TEMP_DIR/not-restored"
    for part in $moved; do
        [ ! -d "$DATA_DIR/$part" ] || [ "$part" = console ] || mv -- "$DATA_DIR/$part" "$TEMP_DIR/not-restored-$part"
        mv -- "$aside/$part" "$DATA_DIR/$part"
    done
    rmdir -- "$aside" 2>/dev/null || true
    [ "$ran" = no ] || console_up >/dev/null || warn "The console that was here before did not start again. See scripts/start-console.sh"
}
ran=no
if console_running; then ran=yes; fi
step "Replace the console"
console_down
mkdir -m 0700 "$aside"
trap 'code=$?; trap - EXIT; put_back; remove_temp "$code"' EXIT
if [ -e "$CONSOLE_DIR" ]; then mv -- "$CONSOLE_DIR" "$aside/console" && moved=console; fi
mv -- "$new" "$CONSOLE_DIR"
if [ "$own_content" = no ]; then
    for part in signing content trust state; do
        mv -- "$DATA_DIR/$part" "$aside/$part"
        moved="$moved $part"
        mkdir -- "$DATA_DIR/$part"
        [ ! -d "$from/$part" ] || cp -R -- "$from/$part/." "$DATA_DIR/$part/"
    done
    chmod -R go-rwx "$DATA_DIR/signing"
    give_to_scanner "$DATA_DIR/signing" "$DATA_DIR/content" "$DATA_DIR/state"
fi

port=$(console_port) open=$(console_open)
if [ -n "$open" ] && ! own_addresses | grep -qxF "$open"; then
    warn "The backup had the port open on $open. This machine has another address, so the port stays closed."
    console_address "$CONSOLE_DIR/console.yaml" "$port" "$open" "$port" ''
    open=''
fi
save_settings "$port" "$open"
check_config "$SCANNER_IMAGE" "$CONSOLE_DIR/console.yaml" || fail "The configuration in the backup does not fit this version, for the reason above. Everything is as it was before."
console_up || fail "The console from the backup did not start, for the reason above. Everything is as it was before."
trap remove_temp EXIT
note_run "restored ${file##*/}"
stay_after_boot

if [ "$own_content" = no ]; then
    # Others that read the content hold on to the directories that were moved.
    if [ -n "$(dk ps -q --filter label=com.docker.compose.project=provaset-host)" ]; then compose_service up -d --force-recreate >/dev/null 2>&1 || warn "The scanner in the background did not start again. Run scripts/install.sh."; fi
    "$SCRIPTS_DIR/update-content.sh" >"$TEMP_DIR/content.log" 2>&1 || warn "The detection content could not be signed again. Run scripts/update-content.sh and read what it says."
fi

say "The console from the backup runs. Users, machines, SSH keys and findings are those of the backup."
if [ -n "$moved" ]; then
    say "What was here before is in $aside. Delete it when you are sure that you do not need it."
else
    rmdir -- "$aside"
fi
how_to_open
show_token
say ""
say "Start a scan now: what happened after the backup was made is not known to this console."
say "Users, passwords, roles and API tokens are those of the backup too. Take away again what was taken away since: Settings, Users and teams, and Settings, API and screens."
if grep -q '^  added_source:' "$CONSOLE_DIR/console.yaml"; then
    say "The daily checks are on, as in the backup. Run scripts/take-daily-checks.sh once more: a key that was taken out since then, after a theft for example, is trusted again until you do."
else
    say "The daily checks are off, as in the backup. scripts/take-daily-checks.sh switches them on."
fi
