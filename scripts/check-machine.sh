#!/bin/sh
# Looks at this machine and says what Provaset still needs. Changes nothing.
#
#   scripts/check-machine.sh
#
#   --offline   do not test whether the download addresses can be found
#   --help      this text
#
# Each line starts with one of these words:
#   OK       nothing to do
#   MISSING  needed, and scripts/install.sh installs it or a person has to act
#   NOTE     worth knowing, and not in the way
#
# Exit code 0: nothing is missing. Exit code 1: something is missing.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

online=yes
while [ "$#" -gt 0 ]; do
    case $1 in
        --offline) online=no ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo

missing=0
ok() { printf '  OK       %s\n' "$*"; }
lacks() { printf '  MISSING  %s\n' "$*"; missing=$((missing + 1)); }
info() { printf '  NOTE     %s\n' "$*"; }

step "System"
os_id=unknown
os_version=
if [ -r /etc/os-release ]; then
    # In a subshell: the file sets many names.
    os_id=$(. /etc/os-release && printf '%s' "${ID:-unknown}")
    os_version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
fi
case $os_id-$os_version in
    debian-1[23] | ubuntu-24.04) ok "$os_id $os_version" ;;
    debian-11 | ubuntu-22.04 | ubuntu-26.04) info "$os_id $os_version should work. These scripts were tested on Debian 12, Debian 13 and Ubuntu 24.04 only" ;;
    *) lacks "a supported system. install.sh works on Debian and Ubuntu, this is $os_id $os_version" ;;
esac
machine=$(uname -m)
case $machine in
    x86_64) ok "processor type $machine" ;;
    aarch64) info "processor type $machine: the scanner should work, the test targets were made for x86_64 and are not tested here" ;;
    *) lacks "a 64-bit x86 or ARM processor. This is $machine" ;;
esac
if [ -d /run/systemd/system ]; then ok "systemd is running"; else lacks "systemd. The scanner and Docker are started by it after a restart"; fi
if [ "$(id -u)" -eq 0 ]; then
    info "you are root. That works, an own account with sudo is better"
elif ! command -v sudo >/dev/null 2>&1; then
    lacks "sudo. As root (command: su -): apt install sudo, then: adduser $(id -un) sudo, then log out and in again"
elif id -nG | tr ' ' '\n' | grep -qx -e sudo -e admin -e wheel; then
    ok "sudo, and $(id -un) may use it"
elif sudo -n true 2>/dev/null; then
    ok "sudo, and $(id -un) may use it"
else
    lacks "the right to use sudo. As root (command: su -): adduser $(id -un) sudo, then log out and in again"
fi

step "Size"
cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
if [ "$cpus" -ge 2 ]; then ok "$cpus processors"; else info "1 processor: building the image takes long, 2 or more are better"; fi
memory=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
if [ "$memory" -ge 3500 ]; then ok "$memory MB memory"
elif [ "$memory" -ge 1900 ]; then info "$memory MB memory: enough for a scan, building the image may be slow or fail. 4 GB are better"
else lacks "memory: $memory MB, at least 2 GB are needed and 4 GB are better"; fi
# free_gb prints the free space for the nearest directory that exists.
free_gb() {
    where=$1
    while [ ! -d "$where" ]; do where=$(dirname -- "$where"); done
    df -Pk -- "$where" | awk 'NR == 2 {print int($4 / 1048576)}'
}
# Building needs more than working with what is built.
if [ -e "$DATA_DIR/$DATA_MARK" ]; then enough=2; else enough=5; fi
for place in /var/lib/docker "$DATA_DIR"; do
    space=$(free_gb "$place")
    if [ "$space" -ge 10 ]; then ok "$space GB free for $place"
    elif [ "$space" -ge "$enough" ]; then info "$space GB free for $place: enough for the scanner, tight with the test targets"
    else lacks "disk space for $place: $space GB free, 10 GB are better. sudo docker builder prune frees what building left behind"; fi
done

step "Clock"
# A wrong clock makes good certificates and good content look bad.
if command -v timedatectl >/dev/null 2>&1; then
    if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then
        ok "the clock is synchronised ($(date -u '+%Y-%m-%d %H:%M') UTC)"
    else
        info "the clock is not synchronised with the internet. Is this right? $(date -u '+%Y-%m-%d %H:%M') UTC. After going back to a snapshot it is often wrong"
    fi
else
    info "is the clock right? $(date -u '+%Y-%m-%d %H:%M') UTC"
fi

step "Programs"
for pair in curl:curl ssh-keygen:openssh-client ssh-keyscan:openssh-client gpg:gpg tar:tar; do
    if command -v "${pair%%:*}" >/dev/null 2>&1; then ok "${pair%%:*}"; else lacks "${pair%%:*} (package ${pair#*:}, install.sh installs it)"; fi
done
docker_answers=no
if ! command -v docker >/dev/null 2>&1; then
    lacks "Docker Engine (install.sh installs it)"
elif ! find_docker; then
    lacks "an answer from Docker. It is installed and does not run, or you may not use it. Try: sudo systemctl start docker"
else
    docker_answers=yes
    ok "Docker $(dk version --format '{{.Server.Version}}' 2>/dev/null)"
    [ "$DOCKER_SUDO" = no ] || info "Docker is used through sudo. That is fine"
    if dk buildx version >/dev/null 2>&1; then ok "Docker buildx"; else lacks "the buildx part of Docker"; fi
    if dk compose version >/dev/null 2>&1; then ok "Docker compose"; else lacks "the compose part of Docker"; fi
fi

if [ "$online" = yes ]; then
    step "Internet (for the installation only)"
    if [ -n "${HTTPS_PROXY:-}" ]; then
        info "a proxy is set (HTTPS_PROXY), so the addresses are not tested here"
    else
        for host in download.docker.com registry-1.docker.io proxy.golang.org files.pythonhosted.org snapshot.debian.org; do
            if getent hosts "$host" >/dev/null 2>&1; then ok "$host can be found"; else lacks "the address of $host. Is this machine connected to the internet?"; fi
        done
    fi
fi

step "Provaset"
for file in Dockerfile examples/host-rootfs/docker-compose.yml content/detections lab/fixtures; do
    [ -e "$PROJECT_DIR/$file" ] || lacks "$file in $PROJECT_DIR. The copy of the project is not complete"
done
ok "project directory $PROJECT_DIR"
if [ ! -e "$DATA_DIR/$DATA_MARK" ]; then
    lacks "the data directory $DATA_DIR (install.sh creates it)"
else
    ok "data directory $DATA_DIR"
    if [ "$(find "$DATA_DIR/ssh" "$DATA_DIR/signing" -type f \( -name id_ed25519 -o -name '*.private.json' \) -perm /077 2>/dev/null | wc -l)" -gt 0 ]; then
        lacks "protection of the keys in $DATA_DIR: others can read them. Run: chmod -R go= $DATA_DIR/ssh $DATA_DIR/signing"
    fi
    if [ -s "$DATA_DIR/ssh/id_ed25519" ]; then ok "SSH key for scans"; else lacks "the SSH key for scans (install.sh creates it)"; fi
fi
if [ "$docker_answers" = yes ]; then
    for image in "$SCANNER_IMAGE" "$TOOLS_IMAGE"; do
        if have_image "$image"; then ok "image $image"; else lacks "image $image (install.sh builds it)"; fi
    done
    if [ -e "$DATA_DIR/$DATA_MARK" ] && have_image "$SCANNER_IMAGE"; then
        if status=$(contained --network none --user "$(scanner_uid):$(scanner_gid)" --mount "$(content_mount)" "$SCANNER_IMAGE" content status --state /state 2>/dev/null); then
            expires=$(printf '%s\n' "$status" | sed -n 's/^ *"expires_at": *"\([0-9T:-]*\).*/\1/p' | head -n 1)
            if [ -n "$expires" ] && [ "$(printf '%s\n%s\n' "$expires" "$(date -u +%Y-%m-%dT%H:%M:%S)" | sort | head -n 1)" = "$expires" ]; then
                info "the detection content ended on $expires. Run scripts/update-content.sh"
            else
                ok "detection content, good until ${expires:-an unknown date}"
            fi
        else
            lacks "detection content (scripts/update-content.sh signs and loads it)"
        fi
        if [ -n "$(compose_service ps --status running -q 2>/dev/null)" ]; then ok "the scanner runs in the background"; else info "the scanner does not run in the background. install.sh starts it"; fi
        if [ -e "$DATA_DIR/console/console.yaml" ]; then
            case $(dk container inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' provaset-console 2>/dev/null) in
                "running healthy" | "running starting") ok "the web console runs. scripts/start-console.sh says how to open it" ;;
                running*) info "the web console runs and does not answer as it should: sudo docker logs --tail 20 provaset-console" ;;
                *) info "the web console does not run. scripts/start-console.sh starts it" ;;
            esac
        fi
    fi
fi

say ""
if [ "$missing" -eq 0 ]; then
    say "Nothing is missing. Nothing was changed."
    exit 0
fi
say "$missing line(s) say MISSING. Nothing was changed. Next: scripts/install.sh, which adds what it can."
exit 1
