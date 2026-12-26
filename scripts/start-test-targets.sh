#!/bin/sh
# Starts small machines with known flaws, as targets to try the scanner on.
#
#   scripts/start-test-targets.sh             start all of them
#   scripts/start-test-targets.sh ssh-vuln    start one of them
#   scripts/start-test-targets.sh --list      show their names and addresses
#
# THE OLD PROGRAMS IN THEM ARE REALLY VULNERABLE. They run as containers on a
# network of their own that only this machine can reach and that has no way
# out. Do not publish their ports and do not copy the images elsewhere. They do
# not start again after a restart of the machine.
#
# Two options play through what happens to a real machine:
#
#   --updated        replaces ssh-vuln by the same machine with the repaired
#                    package: same address, same host key
#   --new-host-key   gives ssh-vuln a new host key, as after a new
#                    installation. The next scan has to refuse it
#
# For the web console:
#
#   --console-key "KEY"   lets the key of the console in as well, on every target
#                         with an SSH server, now and after later starts. KEY is
#                         the public half, as Settings, SSH keys, your key shows
#                         it. Also shows the fingerprints that the console asks
#                         you to compare
#
#   --yes            answer yes to the question at the beginning
#   --help           this text
#
# The network is 172.30.77.0/24. When that is taken on your machine, choose
# another one: PROVASET_TARGETS_NET=10.99.77 scripts/start-test-targets.sh
#
# Exit code 0: they run. 2: something failed.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"
. "$SCRIPTS_DIR/lib/targets.sh"

action=start
wanted=
console_key=
while [ "$#" -gt 0 ]; do
    case $1 in
        --list) action=list ;;
        --updated) action=updated ;;
        --new-host-key) action=new-key ;;
        --console-key) option_value "$1" "$#"; action=console-key; console_key=$2; shift ;;
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -n "$(target_line "$1")" ] || usage_error "there is no test target $1. See --list"; wanted="$wanted $1" ;;
    esac
    shift
done
if [ "$action" = list ]; then
    list_targets
    exit 0
fi
if [ "$action" = console-key ]; then
    # The console shows the line as it belongs into authorized_keys.
    console_key=${console_key#restrict }
    { [ "$(printf '%s\n' "$console_key" | wc -l)" -eq 1 ] && printf '%s\n' "$console_key" | grep -qxE '(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/]{60,1200}={0,2}( [A-Za-z0-9@._-]{0,100})?'; } ||
        fail "This is not a public key." "Copy the whole line from the console: Settings, SSH keys. It starts with ssh-ed25519 or with restrict ssh-ed25519."
fi
refuse_sudo
need_install

# let_console_in <name> adds the key of the console, when there is one.
let_console_in() {
    [ -s "$DATA_DIR/test-targets/console-key.pub" ] || return 0
    # shellcheck disable=SC2016 # the shell in the container expands it
    printf 'restrict %s\n' "$(cut -d' ' -f1,2 "$DATA_DIR/test-targets/console-key.pub")" |
        dk exec -i "$TARGETS_PREFIX-$1" sh -c 'f=/home/provaset/.ssh/authorized_keys; grep "provaset-scan$" $f >$f.new; cat >>$f.new; chmod 644 $f.new; mv $f.new $f'
}

build_target() {
    step "Build the image for $1"
    build_image -f "$PROJECT_DIR/lab/fixtures/$1/Dockerfile" -t "$TARGETS_IMAGE/$1:lab" "$PROJECT_DIR/lab/fixtures"
}

# start_target <name> <image> [keep]: starts one target. With "keep" an SSH
# target gets the host keys that the target of this name had before.
start_target() {
    name=$1
    line=$(target_line "$name")
    kind=$(printf '%s' "$line" | cut -d'|' -f3)
    address=$(target_address "$name")
    container=$TARGETS_PREFIX-$name
    keys=$DATA_DIR/test-targets/$name
    dk rm -f -v "$container" >/dev/null 2>&1 || true
    dk create --name "$container" --label "$TARGETS_LABEL" --hostname "$name" --network "$TARGETS_NETWORK" --ip "$address" \
        --memory 256m --pids-limit 200 --restart no "$TARGETS_IMAGE/$2:lab" >/dev/null
    if [ "$kind" = ssh ] && [ "${3:-}" = keep ] && [ -s "$keys/ssh_host_ed25519_key" ]; then
        for file in "$keys"/ssh_host_*_key; do
            dk cp -q "$file" "$container:/etc/ssh/" && dk cp -q "$file.pub" "$container:/etc/ssh/"
        done
    fi
    dk start "$container" >/dev/null
    [ "$kind" = ssh ] || return 0

    # Prepared with the same script that a real machine gets.
    tries=0
    until dk exec "$container" test -s /etc/ssh/ssh_host_ed25519_key.pub; do
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || fail "$name did not start." "See: docker logs $container"
        sleep 1
    done
    dk cp -q "$SCRIPTS_DIR/prepare-target.sh" "$container:/root/prepare-target.sh"
    dk exec "$container" chown -R 0:0 /etc/ssh /root/prepare-target.sh
    dk exec "$container" sh /root/prepare-target.sh --yes --key "$(cat "$DATA_DIR/ssh/id_ed25519.pub")" >"$TEMP_DIR/$name.log" 2>&1 ||
        fail "$name could not be prepared for scans." "$(plain <"$TEMP_DIR/$name.log" | tail -n 3)"
    let_console_in "$name"
    mkdir -p "$keys"
    for type in ed25519 ecdsa rsa; do
        dk exec "$container" cat "/etc/ssh/ssh_host_${type}_key" >"$keys/ssh_host_${type}_key" 2>/dev/null || true
        dk exec "$container" cat "/etc/ssh/ssh_host_${type}_key.pub" >"$keys/ssh_host_${type}_key.pub" 2>/dev/null || true
    done
    chmod 0600 "$keys"/ssh_host_*_key
}

# trust_target stores the host key. It is read from inside the container, not
# over the network, so there is nothing to compare by eye.
trust_target() {
    address=$(target_address "$1")
    ssh-keygen -R "$address" -f "$DATA_DIR/ssh/known_hosts" >/dev/null 2>&1 || true
    rm -f -- "$DATA_DIR/ssh/known_hosts.old"
    printf '%s %s\n' "$address" "$(cut -d' ' -f1,2 "$DATA_DIR/test-targets/$1/ssh_host_ed25519_key.pub")" >>"$DATA_DIR/ssh/known_hosts"
    chmod 0600 "$DATA_DIR/ssh/known_hosts"
    give_to_scanner "$DATA_DIR/ssh/known_hosts"
}

running() { [ "$(dk container inspect -f '{{.State.Running}}' "$TARGETS_PREFIX-$1" 2>/dev/null)" = true ]; }

case $action in
    start)
        say "These targets run old programs with known flaws, on a network that only this machine can"
        say "reach. The first time, their images are built from old packages (about 300 MB)."
        ask "Start them?" || fail "Nothing was started."
        ;;
    console-key) ;;
    *) running ssh-vuln || fail "The target ssh-vuln does not run." "Start it first: scripts/start-test-targets.sh ssh-vuln" ;;
esac
new_temp
mkdir -p "$DATA_DIR/test-targets"
chmod 0700 "$DATA_DIR/test-targets"

if ! dk network inspect "$TARGETS_NETWORK" >/dev/null 2>&1; then
    dk network create --internal --subnet "$TARGETS_NET.0/24" --label "$TARGETS_LABEL" "$TARGETS_NETWORK" >/dev/null ||
        fail "The network $TARGETS_NET.0/24 could not be made. It may be in use on this machine." "Choose another one, for example: PROVASET_TARGETS_NET=10.99.77 scripts/start-test-targets.sh"
fi
# The web console reaches them when it is on their network as well.
dk network connect "$TARGETS_NETWORK" provaset-console >/dev/null 2>&1 || true
[ "$(dk network inspect -f '{{.Internal}}' "$TARGETS_NETWORK")" = true ] || fail "The network $TARGETS_NETWORK exists and has a way out. The targets were not started." "Remove it: docker network rm $TARGETS_NETWORK"

case $action in
    updated)
        have_image "$TARGETS_IMAGE/ssh-fixed:lab" || build_target ssh-fixed
        start_target ssh-vuln ssh-fixed keep
        note_run "ssh-vuln updated"
        say "ssh-vuln now has the repaired package, at the same address and with the same host key."
        say "Scan it again: scripts/scan-ssh.sh $(target_address ssh-vuln)"
        ;;
    console-key)
        printf '%s\n' "$console_key" >"$DATA_DIR/test-targets/console-key.pub"
        say "The key of the console is known. The test targets that it can log in to, as the user provaset:"
        for name in $(target_names); do
            if [ "$(target_line "$name" | cut -d'|' -f3)" != ssh ] || ! running "$name"; then continue; fi
            let_console_in "$name"
            printf '\n  %-15s address %s, fingerprints of its host keys:\n' "$name" "$(target_address "$name")"
            for file in "$DATA_DIR/test-targets/$name"/ssh_host_*_key.pub; do ssh-keygen -l -f "$file" | sed 's/^/    /'; done
        done
        note_run "let the key of the console in"
        ;;
    new-key)
        start_target ssh-vuln ssh-vuln
        note_run "ssh-vuln has a new host key"
        say "ssh-vuln now has another host key. The scanner has to refuse it:"
        say "  scripts/scan-ssh.sh $(target_address ssh-vuln)"
        ;;
    start)
        for name in ${wanted:-$(target_names)}; do
            build_target "$name"
            start_target "$name" "$name" keep
            if [ "$(target_line "$name" | cut -d'|' -f3)" = ssh ]; then trust_target "$name"; fi
        done
        note_run "started${wanted:- all}"
        step "Running"
        # shellcheck disable=SC2086 # a list of names from the table
        list_targets $wanted
        say ""
        say "Stop them with scripts/stop-test-targets.sh when you are done."
        ;;
esac
