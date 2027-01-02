# shellcheck shell=sh disable=SC2034 # the scripts use the names set here
# Shared parts of the scripts for the web console. They read this file after
# common.sh. It does nothing by itself.
#
# Everything of the console is in one directory, DATA_DIR/console:
#   console.yaml   the configuration. A person may edit it
#   master.key     opens the stored secrets. It is outside of data/ on purpose
#   data/          the database, finished reports, the certificate it made itself
#   state/         the active detection content
#   tls/           for a certificate of your own
#   compose.env    the settings of the container: port, address, account
#   last-image     the contents of the image that ran last and worked. Docker keeps
#                  that image under the tag last-console
CONSOLE=provaset-console
CONSOLE_DIR=$DATA_DIR/console
CONSOLE_ENV=$CONSOLE_DIR/compose.env
CONSOLE_COMPOSE=$PROJECT_DIR/examples/console
CONSOLE_USER=$(scanner_uid):$(scanner_gid)
CONSOLE_WAIT=${PROVASET_CONSOLE_WAIT:-120}

console_made() { [ -e "$CONSOLE_DIR/console.yaml" ] && [ -e "$CONSOLE_DIR/data" ]; }
need_console() { console_made || fail "There is no console on this machine yet: $CONSOLE_DIR is not complete." "scripts/start-console.sh makes one, scripts/restore-console.sh brings one back from a backup."; }
console_running() { [ "$(dk container inspect -f '{{.State.Running}}' "$CONSOLE" 2>/dev/null)" = true ]; }
console_log() { dk logs "$CONSOLE" 2>&1 | plain; }

# setting <name> reads a line of compose.env. The file is never executed.
setting() { sed -n "s/^$1=//p" "$CONSOLE_ENV" 2>/dev/null | tail -n 1; }
# save_settings <port> <open address or nothing>
save_settings() {
    cat >"$CONSOLE_ENV.new" <<EOF
# Written by scripts/start-console.sh. Read by docker compose.
PROVASET_CONSOLE_DIR="$CONSOLE_DIR"
PROVASET_CONSOLE_DATA="$CONSOLE_DIR/data"
PROVASET_CONSOLE_STATE="$CONSOLE_DIR/state"
PROVASET_CONTENT_DIR="$DATA_DIR/content"
PROVASET_TRUST_DIR="$DATA_DIR/trust"
PROVASET_CONSOLE_USER=$CONSOLE_USER
PROVASET_IMAGE=$SCANNER_IMAGE
PROVASET_CONSOLE_PORT=$1
PROVASET_CONSOLE_OPEN_ADDRESS=$2
EOF
    chmod 0600 "$CONSOLE_ENV.new"
    mv -- "$CONSOLE_ENV.new" "$CONSOLE_ENV"
}
console_port() { port=$(setting PROVASET_CONSOLE_PORT); printf '%s' "${port:-8443}"; }
console_open() { setting PROVASET_CONSOLE_OPEN_ADDRESS; }

# An open port is bound to one address of this machine. After a restart Docker is
# often faster than the network, the address is not there yet, and Docker does not
# try a second time. This setting lets a program wait on an address that comes
# later. The system reads the file at every start.
EARLY_FILE=/etc/sysctl.d/60-provaset-console.conf
EARLY_SETTING='net.ipv4.ip_nonlocal_bind = 1'

# start_after_boot <address> makes an open console come back after a restart of
# the machine. Without an address it takes the setting back.
start_after_boot() {
    if [ -n "$1" ]; then
        if grep -qxF "$EARLY_SETTING" "$EARLY_FILE" 2>/dev/null; then return 0; fi
        printf '# Written by scripts/start-console.sh --open: the console starts before the network is ready.\n%s\n' "$EARLY_SETTING" >"$TEMP_DIR/early.conf"
        say "The console is open to the network. So that it comes back after a restart of this machine, one setting is written:"
        as_root install -m 0644 "$TEMP_DIR/early.conf" "$EARLY_FILE" ||
            say "WARNING. $EARLY_FILE was not written. After a restart of this machine, start the console by hand: scripts/start-console.sh"
    elif [ -e "$EARLY_FILE" ]; then
        as_root rm -f -- "$EARLY_FILE" || say "WARNING. $EARLY_FILE is still there. It does no harm."
    fi
}
# stay_after_boot does that for a console that was opened before the scripts knew
# of this setting. One that only this machine reaches does not need it.
stay_after_boot() {
    [ -n "$(console_open)" ] || return 0
    [ -n "$TEMP_DIR" ] || new_temp
    start_after_boot "$(console_open)"
}

# compose_console runs docker compose for the console.
compose_console() {
    if [ -n "$(console_open)" ]; then set -- -f "$CONSOLE_COMPOSE/docker-compose.open.yml" "$@"; fi
    set -- docker compose --env-file "$CONSOLE_ENV" -f "$CONSOLE_COMPOSE/docker-compose.yml" "$@"
    if [ "$DOCKER_SUDO" = yes ]; then sudo "$@"; else "$@"; fi
}

# console_once <image> <configuration> <command> [options...] runs one command
# of the console next to the one that runs, or without it, and without a network.
# CONSOLE_EXTRA_MOUNT is one more mount.
CONSOLE_EXTRA_MOUNT=
console_once() {
    once_image=$1 once_config=$2 once_command=$3
    shift 3
    contained --network none --user "$CONSOLE_USER" \
        --mount "type=bind,source=$once_config,target=/console/console.yaml,readonly" \
        --mount "type=bind,source=$CONSOLE_DIR/master.key,target=/console/master.key,readonly" \
        --mount "type=bind,source=$DATA_DIR/trust,target=/console/trust,readonly" \
        --mount "type=bind,source=$CONSOLE_DIR/tls,target=/console/tls,readonly" \
        --mount "type=bind,source=$DATA_DIR/content,target=/content,readonly" \
        --mount "type=bind,source=$CONSOLE_DIR/state,target=/console/state" \
        --mount "type=bind,source=$CONSOLE_DIR/data,target=/console/data" \
        ${CONSOLE_EXTRA_MOUNT:+--mount "$CONSOLE_EXTRA_MOUNT"} \
        "$once_image" console "$once_command" --config /console/console.yaml "$@"
}

# ---- the configuration ------------------------------------------------------

# yaml_value <file> <key> <value> replaces the one line "  key: ...", and
# yaml_list <file> <key> <items> the list below "  key:". Both know the form of
# the file that "console init" writes, and stop when it is another one.
yaml_value() {
    [ "$(grep -c "^  $2:" "$1")" -eq 1 ] || fail "$CONSOLE_DIR/console.yaml does not have the line \"$2:\" exactly once." "Change the file by hand. docs/CONSOLE_GUIDE.md says how."
    KEY=$2 VALUE=$3 awk 'index($0, "  " ENVIRON["KEY"] ":") == 1 { print "  " ENVIRON["KEY"] ": " ENVIRON["VALUE"]; next } { print }' "$1" >"$1.edit"
    cat "$1.edit" >"$1"
    rm -f -- "$1.edit"
}
yaml_list() {
    [ "$(grep -c "^  $2:" "$1")" -eq 1 ] || fail "$CONSOLE_DIR/console.yaml does not have the line \"$2:\" exactly once." "Change the file by hand. docs/CONSOLE_GUIDE.md says how."
    KEY=$2 ITEMS=$3 awk '
        index($0, "  " ENVIRON["KEY"] ":") == 1 {
            n = split(ENVIRON["ITEMS"], item, " ")
            print "  " ENVIRON["KEY"] ":" (n ? "" : " []")
            for (i = 1; i <= n; i++) print "    - \"" item[i] "\""
            inside = 1
            next
        }
        inside && /^    - / { next }
        { inside = 0; print }' "$1" >"$1.edit"
    cat "$1.edit" >"$1"
    rm -f -- "$1.edit"
}
yaml_get() { sed -n "s/^  $2: *//p" "$1" | head -n 1 | sed 's/^"\(.*\)"$/\1/'; }

# console_address <file> <old port> <old open> <port> <open> changes the address
# in the browser to that of another port. One that a person has set stays.
console_address() {
    before=$(yaml_get "$1" public_url)
    if [ "$before" = "https://${3:-localhost}:$2" ]; then
        yaml_value "$1" public_url "https://${5:-localhost}:$4"
        yaml_list "$1" aliases "${5:+localhost:$4}"
    elif [ "$2" != "$4" ] || [ "$3" != "$5" ]; then
        warn "server.public_url in $CONSOLE_DIR/console.yaml is $before and was not changed."
    fi
}

# check_networks <list> refuses what is not a network, before it gets into a file.
check_networks() {
    for network in $1; do
        case $network in
            *[!0-9a-fA-F.:/]* | /* | */ | */*/*) fail "This is not a network: $network" "A network looks like 192.168.1.0/24, a single machine like 192.168.1.20." ;;
        esac
    done
}

# own_networks prints the networks that this machine is directly connected to,
# the one over which somebody is logged in first. A virtual machine often has two
# adapters: one to the internet, and one to its neighbours, which are the machines
# to scan. Networks of Docker and of tunnels are left out.
own_networks() {
    command -v ip >/dev/null 2>&1 || return 0
    here=$(ssh_address)
    ip -4 -o route show scope link 2>/dev/null | awk -v here="$here" '
        $1 !~ /^[0-9.]+\/[0-9]+$/ || $1 ~ /^169\.254\./ || / dev (docker|br-|veth|virbr|tun|tap|wg)/ || seen[$1]++ { next }
        here != "" && index($0 " ", " src " here " ") { print; next }
        { rest = rest $0 "\n" }
        END { printf "%s", rest }' | awk '{print $1}' | tr '\n' ' ' | sed 's/ $//'
}
own_addresses() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth)/ {sub("/.*", "", $4); print $4}'
}
# ssh_address is the address of this machine that somebody who is logged in over
# SSH has typed, or nothing. It is one that their computer reaches. The first
# address of the machine can be one that nobody else reaches.
ssh_address() {
    [ -n "${SSH_CONNECTION:-}" ] || return 0
    typed=$(printf '%s\n' "$SSH_CONNECTION" | cut -d' ' -f3)
    own_addresses | grep -xF -e "$typed" || true
}

# choose_address sets $open for --open without an address: the one that the
# person has typed for SSH, the only one, or the one that they name. The first
# one of several is mostly the way to the internet, and often nobody reaches it.
choose_address() {
    open=$(ssh_address)
    [ -z "$open" ] || return 0
    all=$(own_addresses)
    [ -n "$all" ] || fail "No address of this machine was found." "Name it: scripts/start-console.sh --open ADDRESS"
    case $all in
        *[!0-9.]*) ;; # more than one line
        *) open=$all; return 0 ;;
    esac
    say "This machine has several addresses. Which one does your own computer reach?"
    printf '%s\n' "$all" | sed 's/^/    /'
    if [ ! -t 0 ] || [ "$ASSUME_YES" = yes ] || [ "$DRY_RUN" = yes ]; then
        fail "The script does not choose one of them." "Name it: scripts/start-console.sh --open ADDRESS"
    fi
    printf 'Address: '
    IFS= read -r open || true
    printf '%s\n' "$all" | grep -qxF -e "$open" || fail "This machine does not have the address $open." "Nothing was changed."
}

# check_config <image> <file> lets the program itself check a configuration.
check_config() {
    if ! console_once "$1" "$2" check-config >"$TEMP_DIR/check.log" 2>&1; then
        plain <"$TEMP_DIR/check.log" | sed 's/^/  /'
        return 1
    fi
    grep -i 'warning' "$TEMP_DIR/check.log" | plain | sed 's/^/  /' || true
}

# ---- start and stop ---------------------------------------------------------

# console_up starts the container and waits until the console answers. When it
# does not, it says why, takes the container away and returns 1.
console_up() {
    if ! compose_console up -d --force-recreate --no-build --pull never >"$TEMP_DIR/up.log" 2>&1; then
        if grep -qi 'port is already allocated\|address already in use' "$TEMP_DIR/up.log"; then
            say "  Port $(console_port) is in use on this machine by another program."
            say "  Choose another one: scripts/start-console.sh --port 9443"
        else
            plain <"$TEMP_DIR/up.log" | tail -n 5 | sed 's/^/  /'
        fi
        dk rm -f -v "$CONSOLE" >/dev/null 2>&1 || true
        return 1
    fi
    waited=0
    until dk exec "$CONSOLE" /usr/local/bin/provaset console health --config /console/console.yaml >"$TEMP_DIR/health.log" 2>&1; do
        waited=$((waited + 1))
        # A console that cannot start ends, and Docker starts it again and again.
        if [ "$waited" -ge "$CONSOLE_WAIT" ] || [ "$(dk container inspect -f '{{.RestartCount}}' "$CONSOLE" 2>/dev/null)" != 0 ]; then
            say "  The console said:"
            { console_log | grep -v ' level=INFO ' | tail -n 6; plain <"$TEMP_DIR/health.log" | tail -n 1; } | awk 'NF && !seen[$0]++' | sed 's/^/    /'
            dk rm -f -v "$CONSOLE" >/dev/null 2>&1 || true
            return 1
        fi
        sleep 1
    done
    # A scan needs the detection content, which is read right after the start.
    if [ -s "$DATA_DIR/content/index.json" ]; then
        waited=0
        until console_log | grep -q ' msg="[a-z ]*content[a-z ]* is in use"'; do
            waited=$((waited + 1))
            if [ "$waited" -ge 60 ] || console_log | grep -q 'msg="the content pull failed"'; then
                warn "The console has no detection content yet, so it cannot scan. $(console_log | sed -n 's/.*msg="the content pull failed" error=//p' | tail -n 1)"
                break
            fi
            sleep 1
        done
    fi
    # The test targets are on a network of their own that has no way out.
    if dk network inspect "$TARGETS_NETWORK" >/dev/null 2>&1; then dk network connect "$TARGETS_NETWORK" "$CONSOLE" >/dev/null 2>&1 || true; fi
    # What worked keeps a name of its own. Docker throws an image away when a
    # new one takes its name.
    dk tag "$(dk container inspect -f '{{.Image}}' "$CONSOLE")" "$(with_tag "$SCANNER_IMAGE" last-console)"
    dk tag "$TOOLS_IMAGE" "$(with_tag "$TOOLS_IMAGE" last-console)"
    image_name "$SCANNER_IMAGE" >"$CONSOLE_DIR/last-image"
}

# console_image is the program that the data belongs to: the one that ran last. A
# newer one could change the form of the database, which only an update may do.
console_image() {
    last=$(with_tag "$SCANNER_IMAGE" last-console)
    if have_image "$last"; then printf '%s' "$last"; else printf '%s' "$SCANNER_IMAGE"; fi
}

# with_tag <image> <tag> is the name of an image with another tag.
with_tag() { case ${1##*/} in *:*) printf '%s:%s' "${1%:*}" "$2" ;; *) printf '%s:%s' "$1" "$2" ;; esac; }

# image_name prints the contents of an image. A build that changed nothing gives
# another id and the same contents.
image_name() { dk image inspect -f '{{join .RootFS.Layers ","}}' "$1"; }
# same_program says whether the console ran last with the program that is
# installed now, or never ran.
same_program() {
    [ -s "$CONSOLE_DIR/last-image" ] || return 0
    [ "$(cat "$CONSOLE_DIR/last-image")" = "$(image_name "$SCANNER_IMAGE")" ]
}

# console_down stops the container. Docker asks the console to end and waits:
# running scans are marked as interrupted, and the database is closed.
console_down() {
    if dk container inspect "$CONSOLE" >/dev/null 2>&1; then
        dk stop -t 40 "$CONSOLE" >/dev/null
        dk rm -v "$CONSOLE" >/dev/null
    fi
}

# setup_done says whether the console has its first user: /setup is then gone.
# The answer comes over TLS from this machine, and the certificate is checked.
setup_done() {
    certificate=$(yaml_get "$CONSOLE_DIR/console.yaml" '  cert_file')
    case $certificate in
        /console/tls/?*) certificate=$CONSOLE_DIR/tls/${certificate#/console/tls/} ;;
        *) certificate=$CONSOLE_DIR/data/tls/self-signed.crt ;;
    esac
    [ "$(curl --silent --output /dev/null --max-time 10 --noproxy '*' --cacert "$certificate" --connect-to "::127.0.0.1:$(console_port)" \
        --write-out '%{http_code}' "$(yaml_get "$CONSOLE_DIR/console.yaml" public_url)/setup" 2>/dev/null)" = 404 ]
}

# how_to_open explains in plain words how to get to the console.
how_to_open() {
    port=$(console_port)
    open=$(console_open)
    address=$(ssh_address)
    others=
    if [ -z "$address" ]; then
        address=$(own_addresses | head -n 1)
        others=$(own_addresses | tail -n +2 | tr '\n' ' ' | sed 's/ $//')
    fi
    step "How to open the console"
    url=$(yaml_get "$CONSOLE_DIR/console.yaml" public_url)
    if [ -n "$open" ]; then
        say "In the browser of a computer on your network: $url"
        say "On this machine: https://localhost:$port"
    elif [ "$url" != "https://localhost:$port" ]; then
        say "In the browser: $url, the address in $CONSOLE_DIR/console.yaml."
        say "The console itself listens on 127.0.0.1:$port of this machine, where your proxy finds it."
    else
        say "Only this machine reaches the console. From your own computer you go through SSH, and"
        say "nothing has to be opened in a firewall. Type this on YOUR computer and leave the window open:"
        say ""
        say "    ssh -L $port:127.0.0.1:$port $(id -un)@${address:-ADDRESS-OF-THIS-MACHINE}"
        if [ -n "$others" ]; then
            say ""
            say "This machine has more than one address. When that one does not answer, take: $others"
        fi
        say ""
        say "Then open https://localhost:$port in the browser of your computer."
    fi
    fingerprint=$(console_log | sed -n '/fingerprint in the browser/{n;s/^ *//p;}' | tail -n 1)
    if [ -n "$fingerprint" ]; then
        say ""
        say "The browser warns, because the console made its certificate itself. That is expected here."
        say "Look at the certificate in the browser. Its SHA-256 fingerprint has to be this one:"
        say ""
        say "    $fingerprint"
        say ""
        say "When it is another one, stop: you are not talking to this console."
    fi
}

# show_token prints the setup token while there is no user yet.
show_token() {
    if setup_done; then return 0; fi
    token=$(console_log | sed -n '/one-time setup token/{n;s/^ *//p;}' | tail -n 1)
    [ -n "$token" ] || return 0
    step "The first sign-in"
    say "There is no user yet. The first page asks for this setup token. It works once, and whoever"
    say "types it becomes the administrator, so show it to nobody:"
    say ""
    say "    $token"
    say ""
    say "It is good until the console starts again. Then this script shows a new one."
}

# free_kb <directory> prints the free space of its disk in KB, used_kb how much it takes.
free_kb() { df -Pk -- "$1" | awk 'NR == 2 {print $4}'; }
used_kb() { du -sk -- "$@" 2>/dev/null | awk '{n += $1} END {print n + 0}'; }
# need_space <directory> <KB> <for what>
need_space() {
    [ "$(free_kb "$1")" -gt "$2" ] ||
        fail "The disk is too full for $3: it needs $(($2 / 1024 + 1)) MB, and $(($(free_kb "$1") / 1024)) MB are free in $1." "Nothing was changed. \"sudo docker image prune\" and \"sudo docker builder prune\" often free space."
}

# ---- backups ----------------------------------------------------------------

# key_digest names a master key without telling it. A key that somebody typed in
# again may have other line ends.
key_digest() { tr -d ' \t\r\n' <"$1" | sha256sum | cut -d' ' -f1; }

# make_backup <directory> [name] writes one backup and sets BACKUP to its file.
# The console may run. The master key is left out on purpose. What stands in the
# file about it is a digest, so that a restore can tell the right key from another.
BACKUP=
make_backup() {
    mkdir -p -- "$1"
    chmod 0700 "$1"
    # The copy, and the packed file next to it for a moment.
    need_space "$DATA_DIR" "$(($(used_kb "$CONSOLE_DIR/data" "$DATA_DIR/signing" "$DATA_DIR/content") + 20480))" "a backup"
    pack=$TEMP_DIR/backup/provaset-console
    mkdir -p "$pack/console" "$TEMP_DIR/copy"
    give_to_scanner "$TEMP_DIR/copy"
    CONSOLE_EXTRA_MOUNT="type=bind,source=$TEMP_DIR/copy,target=/backup"
    if ! console_once "$(console_image)" "$CONSOLE_DIR/console.yaml" backup --output /backup/console.db >"$TEMP_DIR/backup.log" 2>&1; then
        CONSOLE_EXTRA_MOUNT=
        plain <"$TEMP_DIR/backup.log" | tail -n 3 | sed 's/^/  /'
        fail "The database could not be copied, for the reason above. There is no new backup."
    fi
    CONSOLE_EXTRA_MOUNT=
    mv -- "$TEMP_DIR/copy/console.db" "$pack/console/console.db"
    cp -- "$CONSOLE_DIR/console.yaml" "$CONSOLE_DIR/compose.env" "$pack/console/"
    for part in "$CONSOLE_DIR/data/tls" "$CONSOLE_DIR/tls"; do
        [ ! -d "$part" ] || { mkdir -p "$pack/${part#"$DATA_DIR/"}" && cp -R -- "$part/." "$pack/${part#"$DATA_DIR/"}/"; }
    done
    # The content and the key that signs it on this machine. Without them the
    # findings that came from version data would have nothing to rest on.
    for part in signing content trust; do cp -R -- "$DATA_DIR/$part" "$pack/$part"; done
    {
        say "format 1"
        say "made $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        say "program $(dk image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$(console_image)")"
        say "master-key-sha256 $(key_digest "$CONSOLE_DIR/master.key")"
    } >"$pack/about.txt"
    (cd "$pack" && find . -type f -exec sha256sum {} +) | sort -k 2 >"$TEMP_DIR/sums"
    mv -- "$TEMP_DIR/sums" "$pack/SHA256SUMS"
    BACKUP=$1/${2:-provaset-console-$(stamp)}.tar.gz
    (umask 077 && tar -C "$TEMP_DIR/backup" --owner=0 --group=0 --numeric-owner -czf "$BACKUP.part" provaset-console) || {
        rm -f -- "$BACKUP.part"
        fail "The backup could not be written to $1." "Is the disk full? df -h $1"
    }
    mv -- "$BACKUP.part" "$BACKUP"
    rm -rf -- "$TEMP_DIR/backup" "$TEMP_DIR/copy"
}
