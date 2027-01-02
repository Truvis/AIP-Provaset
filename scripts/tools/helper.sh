#!/bin/sh
# What the three helper containers of compose.yaml do beside the console, and
# the commands that a person types in a terminal of one of them. This file is in
# the helper image. On a machine the scripts in scripts/ do the same work.
#
# The containers, each with no more than it needs:
#
#   helper fetch      reads the public lists, now and then once a day. It has a
#                     way to the internet and no key
#   helper sign       makes the key that signs on this machine, signs the checks of
#                     this version and the version data. It has the key and no
#                     network
#   helper backups    makes a backup once a day, and one before a new version
#                     touches the data. It has no network and never sees the master
#                     key
#
# For a person, in a terminal of the container that stands behind it:
#
#   fetch-now             read the lists now and not at the set hour        fetch
#   accept                take the data that the last run has held back     fetch
#   backup                make a backup now                                 backup
#   restore [NAME]        show the backups, or bring one back               backup
#   reset-password NAME   a one-time password for a user                    backup
#   new-master-key        print a new master key. It is stored nowhere      every one
#
# Exit code 0: done. 2: it did not work, and the message says why.
set -eu
SCRIPTS_DIR=${PROVASET_SCRIPTS:-/opt/provaset/scripts}
PUBLISHED=${PROVASET_PUBLISHED:-/published}
CONSOLE=${PROVASET_CONSOLE:-/console}
SIGN=${PROVASET_SIGN:-/sign}
FETCH=${PROVASET_FETCH:-/fetch}
BACKUPS=${PROVASET_BACKUP_DIR:-/backups}
READY=${PROVASET_READY:-/tmp/ready}
ASKED=${PROVASET_ASKED:-/tmp}

job=$(basename -- "$0")
case $job in helper | helper.sh) job=${1:-}; [ "$#" -eq 0 ] || shift ;; esac

# open_data <directory> makes the directory of this container look like the data
# directory that the scripts know.
open_data() {
    PROVASET_DATA=$1 PROVASET_INSIDE=yes PROVASET_IMAGE=scanner PROVASET_TOOLS_IMAGE=tools
    export PROVASET_DATA PROVASET_INSIDE PROVASET_IMAGE PROVASET_TOOLS_IMAGE
    # shellcheck source=../lib/common.sh
    . "$SCRIPTS_DIR/lib/common.sh"
    mkdir -p "$DATA_DIR/tmp" "$DATA_DIR/logs"
    [ -e "$DATA_DIR/$DATA_MARK" ] || say "Made by the containers of Provaset." >"$DATA_DIR/$DATA_MARK"
}
link() { [ "$(readlink -- "$2" 2>/dev/null)" = "$1" ] || ln -sfn -- "$1" "$2"; }
tell() { printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M')" "$*"; }
now() { date +%s; }
number() { case ${1:-} in '' | *[!0-9]*) echo 0 ;; *) echo "$1" ;; esac; }
stored() { number "$(cat "$1" 2>/dev/null || true)"; }

# nap <seconds> sleeps so that a stop of the container does not have to wait.
nap() { sleep "$1" & wait "$!" || true; }
trap 'exit 0' TERM INT

# ---- a terminal of root -------------------------------------------------------

# Dockhand and Portainer open a terminal as root, whatever the user of the
# container is. Root has no rights here: it can neither read what belongs to 65532
# nor become that user. So a command of root leaves its words in a file, and the
# container itself does what they say. Both are in a directory that only this
# container sees.
#
#   ask.N    the word and what follows it, a line each, from the terminal
#   said.N   what the command says, done.N its exit code

# listen <name of the container> runs beside the work of a container.
listen() {
    printf '%s\n' "$1" >"$ASKED/service"
    (
        while :; do
            for file in "$ASKED"/ask.*; do
                number=${file##*.}
                case $number in *[!0-9]*) continue ;; esac
                [ ! -e "$ASKED/said.$number" ] || continue
                word='' what='' more=''
                { read -r word && read -r what && read -r more; } <"$file" || true
                case $word in
                    fetch-now | accept | backup | look | restore | reset-password) ;;
                    *) continue ;;
                esac
                # In this file and nowhere else: a log must not have a password.
                "$SCRIPTS_DIR/tools/helper.sh" "$word" ${what:+"$what"} ${more:+"$more"} >"$ASKED/said.$number" 2>&1 </dev/null && code=0 || code=$?
                echo "$code" >"$ASKED/done.$number"
            done
            for file in "$ASKED"/said.*; do
                number=${file##*.}
                if [ -e "$file" ] && [ ! -e "$ASKED/ask.$number" ]; then rm -f -- "$file" "$ASKED/done.$number"; fi
            done
            sleep 1
        done
    ) &
}

# through <word> <what> <more> lets the container do it, and shows what it says.
through() {
    file=$ASKED/ask.$$
    printf '%s\n%s\n%s\n' "$1" "${2:-}" "${3:-}" >"$file.new"
    mv -- "$file.new" "$file"
    waited=0
    until [ -e "$ASKED/done.$$" ]; do
        if [ "$waited" -ge 1800 ]; then
            rm -f -- "$file"
            echo "The container does not answer. Its log may say why." >&2
            exit 2
        fi
        waited=$((waited + 1))
        sleep 1
    done
    cat "$ASKED/said.$$"
    code=$(cat "$ASKED/done.$$")
    rm -f -- "$file"
    while [ -e "$ASKED/done.$$" ] && [ "$waited" -lt 1810 ]; do # the next command of this process needs its own answer
        waited=$((waited + 1))
        sleep 1
    done
    return "$code"
}

# ---- the set hour -----------------------------------------------------------

AT=${PROVASET_UPDATE_AT:-03:10}
check_hour() {
    case $AT in
        [01][0-9]:[0-5][0-9] | 2[0-3]:[0-5][0-9]) ;;
        [0-9]:[0-5][0-9]) AT=0$AT ;;
        *) tell "PROVASET_UPDATE_AT is $AT. It has to be an hour such as 03:10. Until then it is 03:10."; AT=03:10 ;;
    esac
}
# at_hour <day> prints the second at which the set hour of a day begins. An hour
# that the change to summer time leaves out is noon.
at_hour() { date -d "$1 $AT" +%s 2>/dev/null || date -d "$1 12:00" +%s; }
last_hour() { today=$(at_hour today); if [ "$today" -le "$(now)" ]; then echo "$today"; else at_hour yesterday; fi; }
next_hour() { today=$(at_hour today); if [ "$today" -gt "$(now)" ]; then echo "$today"; else at_hour tomorrow; fi; }

# ---- fetch ------------------------------------------------------------------

# What the page "Detection content" shows comes from this file. The container
# sign passes it on, because the console sees nothing of this volume.
status() { # status <state> <problem>
    {
        printf 'state=%s\nproblem=%s\n' "$1" "$(printf '%s' "$2" | tr '\n' ' ' | plain | cut -c1-500)"
        printf 'since=%s\ndone=%s\nnext=%s\n' "$(stored "$FETCH/began")" "$(stored "$FETCH/done")" "$(number "$due")"
    } >"$FETCH/status.new"
    mv -- "$FETCH/status.new" "$FETCH/status"
}

fetch_ready() {
    open_data "$FETCH"
    mkdir -p "$DATA_DIR/signing"
    link "$PUBLISHED/content" "$DATA_DIR/signing/content" # the data in use. It can be read here and not changed
    # A certificate of a proxy that inspects the traffic. It is no secret.
    if [ -n "${PROVASET_PROXY_CA:-}" ]; then
        printf '%s' "$PROVASET_PROXY_CA" | tr -d ' \n\r' | base64 -d >"$FETCH/proxy-ca.crt" 2>/dev/null || true
        grep -q 'BEGIN CERTIFICATE' "$FETCH/proxy-ca.crt" || fail "PROVASET_PROXY_CA is no certificate in base64." "This makes the line: base64 -w0 company.crt"
        cat /etc/ssl/certs/ca-certificates.crt >>"$FETCH/proxy-ca.crt"
        PROVASET_BUILD_CA=$FETCH/proxy-ca.crt
        export PROVASET_BUILD_CA
    fi
    if [ -n "${PROVASET_HTTPS_PROXY:-}" ]; then
        HTTPS_PROXY=$PROVASET_HTTPS_PROXY
        export HTTPS_PROXY
    else
        unset HTTPS_PROXY
    fi
}

# held_lists names the lists that wait for a yes.
held_lists() { tr '\n' ' ' <"$FETCH/version-data/held-back" 2>/dev/null | sed 's/ *$//; s/ /, /g'; }

# run_fetch <options...> reads the lists once, and notes how it went.
run_fetch() {
    now >"$FETCH/began"
    : >"$FETCH/running"
    status fetching ''
    { code=0; "$SCRIPTS_DIR/get-version-data.sh" "$@" </dev/null 2>&1 || code=$?; echo "$code" >"$FETCH/code"; } | tee "$FETCH/last-run" &
    wait "$!" || true
    code=$(stored "$FETCH/code")
    rm -f -- "$FETCH/running"
    now >"$FETCH/tried"
    if [ "$code" -le 1 ]; then
        cp -- "$FETCH/began" "$FETCH/good"
        now >"$FETCH/done"
        printf '%s\n' "$wanted" >"$FETCH/wanted"
        echo 0 >"$FETCH/failures"
    else
        echo $(($(stored "$FETCH/failures") + 1)) >"$FETCH/failures"
    fi
}

# how_it_went writes the status for the time until the next run.
how_it_went() {
    due=$1
    code=$(stored "$FETCH/code")
    if [ -s "$FETCH/version-data/held-back" ]; then
        status held "$(held_lists)"
    elif [ "$code" -eq 1 ]; then
        status failed "Not read: $(sed -n '/NOT READ THIS TIME:/,/^$/s/^  - \([^:]*\):.*/\1/p' "$FETCH/last-run" | sort -u | tr '\n' ',' | sed 's/,$//; s/,/, /g')"
    elif [ "$code" -ne 0 ]; then
        status failed "$(sed -n 's/^STOPPED: //p' "$FETCH/last-run" | tail -n 1)"
    else
        status current ''
    fi
}

fetch_service() {
    due=0
    fetch_ready
    listen fetch
    check_hour
    wanted=$(printf '%s' "${PROVASET_VERSION_DATA:-linux programs windows network}" | tr ',;' '  ' | tr -s ' ' | sed 's/^ //; s/ $//')
    case $wanted in
        off | none | no)
            tell "PROVASET_VERSION_DATA is $wanted: no version data is fetched. Only the checks of this version look for flaws."
            status off ''
            : >"$READY"
            while :; do nap 3600; done ;;
    esac
    for name in $wanted; do
        case $name in
            linux | programs | windows | network | debian | ubuntu | redhat | alpine | almalinux | rocky | suse | amazon | azurelinux) ;;
            *)
                tell "PROVASET_VERSION_DATA knows linux, programs, windows, network, the names of distributions, and off. It does not know $name. Nothing is fetched."
                status failed "PROVASET_VERSION_DATA does not know $name"
                while :; do nap 3600; done ;;
        esac
    done
    status waiting ''
    : >"$READY"
    until [ -s "$PUBLISHED/content/index.json" ]; do nap 5; done
    while :; do
        good=$(stored "$FETCH/good") failures=$(stored "$FETCH/failures") why=''
        if [ -e "$FETCH/accept" ]; then
            rm -f -- "$FETCH/accept"
            tell "Somebody has looked at what was held back and takes it."
            run_fetch --accept
            how_it_went "$(next_hour)"
            continue
        elif [ -e "$FETCH/asked" ]; then why="Somebody asked for it."
        elif [ -e "$FETCH/running" ]; then why="The last run was cut off. This one goes on where that stopped."
        elif [ "$failures" -gt 0 ]; then
            # 10 minutes after the first failure, then 20, 40 and so on, and never later than the set hour.
            pause=600 n=1
            while [ "$n" -lt "$failures" ] && [ "$pause" -lt 14400 ]; do pause=$((pause * 2)) n=$((n + 1)); done
            due=$(($(stored "$FETCH/tried") + pause))
            [ "$due" -lt "$(next_hour)" ] || due=$(next_hour)
            if [ "$due" -le "$(now)" ]; then why="The last run failed. This is another try."; fi
        elif [ "$good" -eq 0 ]; then why="This is the first run."
        elif [ "$wanted" != "$(cat "$FETCH/wanted" 2>/dev/null)" ]; then why="PROVASET_VERSION_DATA has changed."
        elif [ "$good" -lt "$(last_hour)" ]; then why="It is time, every day at $AT."
        else due=$(next_hour)
        fi
        if [ -n "$why" ]; then
            rm -f -- "$FETCH/asked"
            tell "$why Reading: $wanted."
            due=0
            run_fetch --for "$wanted"
            failures=$(stored "$FETCH/failures")
            if [ "$failures" -gt 0 ]; then tell "This did not work (exit code $code). The next try is in 10 minutes or later."; else tell "Done. The next run is at $AT."; fi
            continue
        fi
        how_it_went "$due"
        nap 30
    done
}

# ---- sign -------------------------------------------------------------------

sign_ready() {
    open_data "$SIGN"
    mkdir -p "$DATA_DIR/signing" "$DATA_DIR/state" "$PUBLISHED/content" "$PUBLISHED/trust" "$PUBLISHED/status"
    chmod 0700 "$DATA_DIR/signing"
    link "$PUBLISHED/content" "$DATA_DIR/content"
    link "$PUBLISHED/trust" "$DATA_DIR/trust"
}
show_status() { python3 -I "$SCRIPTS_DIR/tools/helper_status.py" "$FETCH" "$PUBLISHED/status/status.json" "$1" || true; }

# take_bundles copies the data that the container fetch has made. That container
# reads what strangers have written, and this one has a key: a link in there could
# name a file of this container, so nothing but plain files is taken.
take_bundles() {
    from=$FETCH/version-data/new/bundles
    [ -s "$from/manifest.json" ] || fail "There is no new version data."
    [ -z "$(find -P "$from" ! -type f ! -type d)" ] || fail "The new version data has something in it that is no file."
    rm -rf -- "$DATA_DIR/tmp/bundles"
    cp -R -P -- "$from" "$DATA_DIR/tmp/bundles"
    [ -z "$(find -P "$DATA_DIR/tmp/bundles" ! -type f ! -type d)" ] || fail "The new version data has something in it that is no file."
}

# sign_once <options...> signs under the lock that a restore takes too. It runs in
# the background, so that a stop of the container does not have to wait: what was
# not finished is not in use, and the next start signs again.
sign_once() {
    flock "$DATA_DIR/lock" "$SCRIPTS_DIR/update-content.sh" "$@" </dev/null 2>&1 &
    wait "$!"
}

sign_service() {
    due=0
    sign_ready
    exec 8>"$DATA_DIR/lock"
    flock 8
    make_signing_key "Bring a backup back, or remove the volumes of this stack and deploy again."
    exec 8>&-
    # The checks of this version. They are signed again when the image has others.
    ours=$(cd "$PROJECT_DIR/content" && find . -type f -exec sha256sum {} + | sort | sha256sum | cut -d' ' -f1)
    problem='' tried=0 shown=0 answered=''
    if [ -s "$PUBLISHED/status/answer" ]; then read -r answered _ <"$PUBLISHED/status/answer" || true; fi
    while :; do
        request=$(head -n 1 -- "$FETCH/request" 2>/dev/null | tr -cd '0-9-' | cut -c1-40)
        signed=$(stored "$DATA_DIR/signed") what=''
        if [ -n "$request" ] && [ "$request" != "$answered" ]; then what=data
        elif [ $(($(now) - tried)) -lt 600 ] && [ -n "$problem" ]; then : # a while after a failure
        elif [ ! -s "$PUBLISHED/content/index.json.sig" ]; then what=first
        elif [ "$ours" != "$(cat "$DATA_DIR/signed-what" 2>/dev/null)" ]; then what="other checks"
        elif [ $(($(now) - signed)) -gt 72000 ]; then what=again # good for 14 days, and signed every day
        fi
        if [ -n "$what" ]; then
            tried=$(now) code=0
            show_status "$problem"
            if [ "$what" = data ]; then
                tell "The container fetch has new version data."
                { (take_bundles) && sign_once --version-data "$DATA_DIR/tmp/bundles"; } || code=$?
                rm -rf -- "$DATA_DIR/tmp/bundles"
            else
                sign_once || code=$?
            fi
            if [ "$code" -eq 0 ]; then
                problem=''
                now >"$DATA_DIR/signed"
                printf '%s\n' "$ours" >"$DATA_DIR/signed-what"
            else
                problem="The content could not be signed. The log of the container sign says why"
                tell "$problem. What was in use stays in use."
            fi
            if [ "$what" = data ]; then
                answered=$request
                printf '%s %s\n' "$request" "$code" >"$PUBLISHED/status/answer.new"
                mv -- "$PUBLISHED/status/answer.new" "$PUBLISHED/status/answer"
            fi
            shown=0
        fi
        if [ $(($(now) - shown)) -ge 30 ]; then
            show_status "$problem"
            shown=$(now)
        fi
        nap 2
    done
}

# ---- backups ----------------------------------------------------------------

backup_ready() {
    open_data "$BACKUPS/.work"
    # shellcheck source=../lib/backup.sh
    . "$SCRIPTS_DIR/lib/backup.sh"
    LIST_BACKUPS=restore
    link "$SIGN/signing" "$DATA_DIR/signing"
    link "$PUBLISHED/content" "$DATA_DIR/content"
    link "$PUBLISHED/trust" "$DATA_DIR/trust"
}
# The form of the database belongs to the program, and both images have the same.
program() { sha256sum "$(command -v provaset)" | cut -d' ' -f1; }

# one_backup <name> writes one backup, in a process of its own: a step that fails
# has to end it, also when somebody asks how it went.
one_backup() {
    "$SCRIPTS_DIR/tools/helper.sh" make-backup "$1" &
    wait "$!"
}
make_one() {
    new_temp
    need_space "$BACKUPS" "$(($(used_kb "$CONSOLE/data" "$SIGN/signing" "$PUBLISHED/content") * 2 + 20480))" "a backup"
    mkdir -p "$TEMP_DIR/backup/provaset-console/console/data"
    provaset console backup --data-dir "$CONSOLE/data" --output "$TEMP_DIR/backup/provaset-console/console/console.db" >"$TEMP_DIR/backup.log" 2>&1 ||
        fail "The database could not be copied: $(plain <"$TEMP_DIR/backup.log" | tail -n 1)" "There is no new backup."
    [ ! -d "$CONSOLE/data/tls" ] || cp -R -- "$CONSOLE/data/tls" "$TEMP_DIR/backup/provaset-console/console/data/tls"
    pack_backup "$BACKUPS" "$1" "$(provaset version | sed 's/^provaset //')" "$(cat "$CONSOLE/data/master-key.sha256" 2>/dev/null || echo unknown)"
    tell "Made $1.tar.gz, $(du -m -- "$BACKUP" | cut -f1) MB. The master key is not in it."
}
# forget_old keeps the newest ones of every day. What a person or an update has made stays.
forget_old() {
    find "$BACKUPS" -maxdepth 1 -type f -name 'provaset-daily-*.tar.gz' | sort -r | tail -n "+$(($1 + 1))" | while IFS= read -r old; do rm -f -- "$old"; done
    find "$BACKUPS" -maxdepth 1 -type f -name 'provaset-before-update-*.tar.gz' | sort -r | tail -n +3 | while IFS= read -r old; do rm -f -- "$old"; done
}

backup_service() {
    backup_ready
    listen backup
    check_hour
    keep=$(number "${PROVASET_BACKUPS:-7}")
    # Compose starts the new console only when this container is ready, so the copy
    # is made before a new version changes the database. When it cannot be made, no
    # console starts and the data stays as it is.
    if [ -s "$CONSOLE/data/console.db" ] && [ "$(cat "$DATA_DIR/program" 2>/dev/null)" != "$(program)" ]; then
        if [ "$keep" -eq 0 ]; then
            tell "This is another version, and PROVASET_BACKUPS is 0, so there is no backup of before."
        else
            tell "This is another version than before. First a backup."
            until one_backup "provaset-before-update-$(stamp)"; do
                tell "Without it the new console does not start. Deploy again when the reason above is gone. PROVASET_BACKUPS=0 goes on without a backup."
                nap 60
            done
        fi
    fi
    program >"$DATA_DIR/program"
    [ -s "$CONSOLE/data/console.db" ] || now >"$DATA_DIR/last" # a new stack has nothing to keep before tomorrow
    : >"$READY"
    [ "$keep" -gt 0 ] || tell "PROVASET_BACKUPS is 0: no backup is made by itself."
    while :; do
        if [ "$keep" -gt 0 ] && [ -s "$CONSOLE/data/console.db" ] && [ "$(stored "$DATA_DIR/last")" -lt "$(last_hour)" ]; then
            now >"$DATA_DIR/last" # also when it fails: tomorrow again, and not every minute
            one_backup "provaset-daily-$(stamp)" || tell "There is no backup of today."
            forget_old "$keep"
        fi
        nap 60
    done
}

list_backups() { find "$BACKUPS" -maxdepth 1 -type f -name '*.tar.gz' -printf '%f\n' | sort -r; }

# look <name> says what a backup is and whether its master key is the one of this
# console. Nothing is changed.
look() {
    file=$BACKUPS/${1##*/}
    [ -r "$file" ] || fail "There is no backup $1." "This shows them all: restore"
    [ -d "$CONSOLE/data" ] || fail "There is no volume of a console here."
    exec 7>>"$CONSOLE/data/console.lock"
    flock -n 7 || fail "The console runs. Stop the container console first, and nothing else. Then type this again."
    new_temp
    open_backup "$file"
    if [ "$(backup_key)" = "$(cat "$CONSOLE/data/master-key.sha256" 2>/dev/null)" ]; then
        say "The master key of this console belongs to it."
    else
        say "THIS BACKUP NEEDS ANOTHER MASTER KEY than the one that this console has now. After this, put"
        say "your copy of that key into PROVASET_MASTER_KEY and deploy again. Without it the console does"
        say "not start, because nobody can open the logins in the backup."
    fi
}
REPLACE="Replace the data of this console by the backup?"

restore() {
    if [ -z "${1:-}" ]; then
        found=$(list_backups)
        say "${found:-There is no backup in $BACKUPS yet.}"
        say ""
        say "To bring one back: stop the container console, then type: restore NAME"
        return 0
    fi
    look "$1"
    [ "${2:-}" = --yes ] || ask "$REPLACE" || fail "Nothing was changed."
    step "Bring it back"
    mkdir -m 0700 "$TEMP_DIR/data" "$TEMP_DIR/state"
    cp -- "$FROM/console/console.db" "$TEMP_DIR/data/"
    [ ! -d "$FROM/console/data/tls" ] || cp -R -- "$FROM/console/data/tls" "$TEMP_DIR/data/tls"
    chmod -R go-rwx "$TEMP_DIR/data"
    rm -rf -- "$CONSOLE"/before-restore-* "$SIGN"/before-restore-* "$CONSOLE/new"
    mkdir -m 0700 "$CONSOLE/new"
    cp -R -p -- "$TEMP_DIR/data" "$TEMP_DIR/state" "$CONSOLE/new/"
    aside=before-restore-$(stamp)
    if signs_otherwise; then
        # The content was signed with the key in the backup. It comes back with the key.
        exec 8>"$SIGN/lock"
        flock -w 900 8 || fail "The container sign is at work and does not stop. Nothing was changed."
        mkdir -m 0700 "$SIGN/$aside"
        cp -R -- "$PUBLISHED/content" "$PUBLISHED/trust" "$SIGN/$aside/"
        mv -- "$SIGN/signing" "$SIGN/$aside/signing"
        cp -R -- "$FROM/signing" "$SIGN/signing"
        chmod -R go-rwx "$SIGN/signing"
        rm -rf -- "$SIGN/state" "$SIGN/signed" "$SIGN/signed-what"
        mkdir "$SIGN/state"
        for part in content trust; do
            find "$PUBLISHED/$part" -mindepth 1 -delete
            cp -R -- "$FROM/$part/." "$PUBLISHED/$part/"
        done
        say "The key that signs and the content are those of the backup."
    fi
    mkdir -m 0700 "$CONSOLE/$aside"
    mv -- "$CONSOLE/data" "$CONSOLE/state" "$CONSOLE/$aside/"
    mv -- "$CONSOLE/new/data" "$CONSOLE/new/state" "$CONSOLE/"
    rmdir -- "$CONSOLE/new"
    say "Done. Now start the container console again."
    say "Users, passwords, machines and findings are those of the backup. Take away again what was taken"
    say "away since, and start a scan: what happened after the backup is not known to this console."
    say "What was here before is in the volume of the console, as $aside, until the next restore."
}

# ---- healthy ----------------------------------------------------------------

healthy() {
    case ${1:-} in
        sign) [ -s "$PUBLISHED/content/index.json.sig" ] && [ -n "$(find "$PUBLISHED/trust" -maxdepth 1 -name 'dev-*.json' | head -n 1)" ] ;;
        backup) [ -e "$READY" ] ;;
        fetch)
            # Old version data is worth a red mark: nothing new came for three days.
            state=$(sed -n 's/^state=//p' "$FETCH/status" 2>/dev/null)
            case $state in
                off | fetching | waiting) return 0 ;;
                failed) [ $(($(now) - $(stored "$FETCH/done"))) -lt 259200 ] ;;
                *) [ -n "$state" ] ;;
            esac ;;
        *) return 2 ;;
    esac
}

# here <directory> <container> reports whether this process can do it itself.
# When it cannot, the container does, if it is the right one.
here() {
    if [ -w "$1" ]; then return 0; fi
    [ "$(cat "$ASKED/service" 2>/dev/null)" = "$2" ] || { echo "Type this in a terminal of the container $2." >&2; exit 2; }
    return 1
}

case $job in
    fetch) fetch_service ;;
    sign) sign_service ;;
    backups) backup_service ;;
    make-backup) backup_ready; make_one "$1" ;;
    healthy) healthy "$@" ;;
    fetch-now)
        here "$FETCH" fetch || { through fetch-now && exit 0 || exit "$?"; }
        : >"$FETCH/asked"
        echo "It begins within half a minute. The log of this container shows how it goes." ;;
    accept)
        here "$FETCH" fetch || { through accept && exit 0 || exit "$?"; }
        [ -s "$FETCH/version-data/held-back" ] || { echo "Nothing was held back." >&2; exit 2; }
        echo "Taken: $(held_lists)."
        : >"$FETCH/accept"
        echo "It begins within half a minute. The log of this container shows how it goes." ;;
    backup)
        here "$BACKUPS" backup || { through backup && exit 0 || exit "$?"; }
        backup_ready
        [ -s "$CONSOLE/data/console.db" ] || fail "There is no console to back up yet."
        one_backup "provaset-$(stamp)"
        say "Take it away from this machine: it is in the volume that ends in backups." ;;
    look) backup_ready; look "$1" ;;
    restore)
        if here "$BACKUPS" backup; then
            backup_ready
            restore "$@"
        elif [ -z "${1:-}" ]; then
            through restore
        else
            through look "$1"
            printf '%s [y/N] ' "$REPLACE"
            answer=
            IFS= read -r answer || true
            case $answer in y | Y | yes | Yes | YES) through restore "$1" --yes ;; *) echo "Nothing was changed."; exit 2 ;; esac
        fi ;;
    reset-password)
        [ -n "${1:-}" ] || { echo "Type the name of the user: reset-password NAME" >&2; exit 2; }
        here "$BACKUPS" backup || { through reset-password "$@" && exit 0 || exit "$?"; }
        user=$1
        shift
        exec provaset console reset-password --data-dir "$CONSOLE/data" --user "$user" "$@" ;;
    new-master-key) head -c 32 /dev/urandom | base64 ;;
    *) sed -n '2,/^set -eu/{/^#/s/^# \{0,1\}//p;}' "$SCRIPTS_DIR/tools/helper.sh"; [ "$job" = help ] || exit 2 ;;
esac
