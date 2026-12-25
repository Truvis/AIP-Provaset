#!/bin/sh
# Installs what Provaset needs on this machine, builds it and starts it.
#
#   scripts/install.sh --dry-run    only show what would happen
#   scripts/install.sh              do it, with a question before each change
#
#   --yes          answer yes to every question
#   --dry-run      change nothing and show each command
#   --no-build     do not build the images, use the ones that are there
#   --no-start     do not start the scanner in the background at the end
#   --help         this text
#
# Works on Debian and Ubuntu. Start it as a normal user, without sudo: it asks
# for administrator rights where it needs them. It can be run again at any
# time. What is there already stays as it is.
#
# Steps:
#   1. small programs from the system's own packages: ca-certificates, curl,
#      gpg, openssh-client, tar
#   2. Docker Engine from the official repository of Docker
#      (download.docker.com). The key of the repository is compared with the
#      fingerprint in this script before the system trusts it
#   3. the images: the scanner, and a helper that signs content and prints reports
#   4. a data directory with a key pair for scans over SSH and a key pair that
#      signs detection content on this machine
#   5. the signed detection content
#   6. the scanner in the background: it scans the files of this machine once a
#      day, without a network
#
# Data directory: ~/provaset-data, or the directory in PROVASET_DATA.
#
# Behind a proxy: set HTTPS_PROXY. When the proxy inspects TLS, name a file
# with its certificates in PROVASET_BUILD_CA.
#
# Exit code 0: done. 2: something failed or an answer was no.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

start=yes
build=yes
while [ "$#" -gt 0 ]; do
    case $1 in
        --yes) ASSUME_YES=yes ;;
        --dry-run) DRY_RUN=yes ;;
        --no-build) build=no ;;
        --no-start) start=no ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
refuse_sudo
data_path_ok

# The key that signs the packages of Docker. Docker names this fingerprint, and
# a key with another one is refused below.
DOCKER_KEY_FINGERPRINT=9DC858229FC7DD38854AE2D88D81803C0EBFCD88

os_id=$(. /etc/os-release && printf '%s' "${ID:-}")
os_suite=$(. /etc/os-release && printf '%s' "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")
case $os_id in
    debian | ubuntu) ;;
    *) fail "This script installs on Debian and Ubuntu only. This system is ${os_id:-unknown}." "On another system install Docker Engine yourself, with the instructions at https://docs.docker.com/engine/install/, and start this script again." ;;
esac
if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
    fail "The program sudo is missing." "Become root with: su -" "Then run: apt install sudo; adduser $(id -un) sudo" "Log out and in again, and start this script once more."
fi
[ "$DRY_RUN" = no ] || say "This is a dry run. Nothing will be changed."

# ---- 1. small programs -----------------------------------------------------

step "1. Programs from the packages of $os_id"
packages=
for pair in curl:curl gpg:gpg ssh-keygen:openssh-client tar:tar; do
    command -v "${pair%%:*}" >/dev/null 2>&1 || packages="$packages ${pair#*:}"
done
[ -e /etc/ssl/certs/ca-certificates.crt ] || packages="$packages ca-certificates"
if [ -n "$packages" ]; then
    ask "Install these packages:$packages?" || fail "These packages are needed."
    as_root apt-get update -q
    # shellcheck disable=SC2086 # a list of package names from this script
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $packages
else
    say "All there."
fi

# ---- 2. Docker ---------------------------------------------------------------

step "2. Docker Engine"
docker_complete() { find_docker && dk buildx version >/dev/null 2>&1 && dk compose version >/dev/null 2>&1; }
install_docker() {
    others=
    for package in docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc; do
        if dpkg-query -W -f '${Status}' "$package" 2>/dev/null | grep -q 'ok installed'; then others="$others $package"; fi
    done
    if [ -n "$others" ]; then
        fail "These packages are in the way of Docker Engine:$others" "This script does not remove them, because something else may use them." "To remove them yourself: sudo apt remove$others" "Then start this script again."
    fi
    say "Docker Engine runs the scanner and the test targets. It comes from the official"
    say "repository of Docker, and the system updates it from there later on."
    ask "Add the repository download.docker.com and install Docker Engine?" || fail "Docker Engine is needed."
    if [ "$DRY_RUN" = yes ]; then
        say "  would download: https://download.docker.com/linux/$os_id/gpg"
        say "  would refuse it unless its fingerprint is $DOCKER_KEY_FINGERPRINT"
        say "  would write: /etc/apt/keyrings/docker.asc and /etc/apt/sources.list.d/docker.sources"
    else
        curl --fail --silent --show-error --location --proto '=https' --output "$TEMP_DIR/docker.asc" "https://download.docker.com/linux/$os_id/gpg"
        mkdir -m 0700 "$TEMP_DIR/gnupg"
        found=$(gpg --homedir "$TEMP_DIR/gnupg" --batch --with-colons --show-keys "$TEMP_DIR/docker.asc" 2>/dev/null |
            awk -F: '$1 == "pub" {want = 1; keys++} $1 == "fpr" && want {print $10; want = 0} END {if (keys != 1) print "not one key"}')
        [ "$found" = "$DOCKER_KEY_FINGERPRINT" ] || fail "The key from download.docker.com is not the expected one. Nothing was installed." "expected: $DOCKER_KEY_FINGERPRINT" "found:    $found"
        say "  The key of the repository has the expected fingerprint."
        printf 'Types: deb\nURIs: https://download.docker.com/linux/%s\nSuites: %s\nComponents: stable\nArchitectures: %s\nSigned-By: /etc/apt/keyrings/docker.asc\n' \
            "$os_id" "$os_suite" "$(dpkg --print-architecture)" >"$TEMP_DIR/docker.sources"
        as_root install -m 0755 -d /etc/apt/keyrings
        as_root install -m 0644 "$TEMP_DIR/docker.asc" /etc/apt/keyrings/docker.asc
        as_root install -m 0644 "$TEMP_DIR/docker.sources" /etc/apt/sources.list.d/docker.sources
    fi
    as_root apt-get update -q
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    as_root systemctl enable --now docker.service
}

make_data
[ "$DRY_RUN" = yes ] || new_temp
if docker_complete; then
    say "Docker $(dk version --format '{{.Server.Version}}') is there and answers."
elif command -v docker >/dev/null 2>&1 && ! find_docker; then
    say "Docker is installed and does not answer."
    ask "Start it, now and after every restart of the machine?" || fail "Docker has to run."
    as_root systemctl enable --now docker.service
    [ "$DRY_RUN" = yes ] || docker_complete || fail "Docker still does not answer, or its parts buildx and compose are missing." "See: sudo systemctl status docker"
else
    install_docker
    [ "$DRY_RUN" = yes ] || docker_complete || fail "Docker was installed and does not answer." "See: sudo systemctl status docker"
fi
if [ "$DOCKER_SUDO" = yes ]; then
    say "The scripts use Docker through sudo. Your account is not added to the group \"docker\","
    say "because everybody in that group has the rights of an administrator without a password."
fi

# ---- 3. images ---------------------------------------------------------------

step "3. Images"
# take_program copies the program itself out of the image, for the scan of
# this machine while it runs. A tar stream, so that the file belongs to this
# account also when Docker is used through sudo.
take_program() {
    container=$(dk create --network none "$SCANNER_IMAGE" version)
    if ! dk cp "$container:/usr/local/bin/provaset" - | tar -x -O -f - provaset >"$TEMP_DIR/provaset"; then
        dk rm -v "$container" >/dev/null
        fail "The scanner could not be copied out of its image."
    fi
    dk rm -v "$container" >/dev/null
    chmod 0755 "$TEMP_DIR/provaset"
    mv -- "$TEMP_DIR/provaset" "$DATA_DIR/bin/provaset"
    "$DATA_DIR/bin/provaset" version
}
version=$(sed -n 's/^const EngineVersion = "\(.*\)"$/\1/p' "$PROJECT_DIR/internal/model/doc.go")
revision=$(git -C "$PROJECT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
if [ "$build" = no ]; then
    if [ "$DRY_RUN" = no ]; then
        for image in "$SCANNER_IMAGE" "$TOOLS_IMAGE"; do
            have_image "$image" || fail "--no-build was given and the image $image is not there."
        done
        take_program
    fi
    say "Not built, because --no-build was given."
else
    say "The source code of this project becomes two images. The first time this downloads about"
    say "400 MB and takes 3 to 15 minutes. After that only what changed is built."
    if [ "$DRY_RUN" = yes ]; then
        say "  would build: $SCANNER_IMAGE from Dockerfile"
        say "  would build: $TOOLS_IMAGE from scripts/tools/Dockerfile"
    else
        ask "Build them now?" || fail "The images are needed."
        build_image --build-arg "VERSION=${version:-unknown}" --build-arg "REVISION=$revision" --build-arg "CREATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            -t "$SCANNER_IMAGE" "$PROJECT_DIR"
        build_image --build-arg "SCANNER_IMAGE=$SCANNER_IMAGE" -f "$SCRIPTS_DIR/tools/Dockerfile" -t "$TOOLS_IMAGE" "$PROJECT_DIR"
        take_program
    fi
fi

# ---- 4. keys -------------------------------------------------------------------

step "4. Keys"
if [ "$DRY_RUN" = yes ]; then
    [ -s "$DATA_DIR/ssh/id_ed25519" ] || say "  would create: $DATA_DIR/ssh/id_ed25519 and id_ed25519.pub"
    ls "$DATA_DIR"/signing/dev-*.private.json >/dev/null 2>&1 || say "  would create: a development key in $DATA_DIR/signing"
else
    if [ -s "$DATA_DIR/ssh/id_ed25519" ]; then
        say "The SSH key for scans is there."
    else
        # Without a passphrase, because nobody is there to type it. The directory
        # is closed to other users, and the scan account on a target can do little.
        ssh-keygen -q -t ed25519 -N '' -C provaset-scan -f "$DATA_DIR/ssh/id_ed25519"
        say "Made an SSH key for scans: $DATA_DIR/ssh/id_ed25519"
    fi
    [ -e "$DATA_DIR/ssh/known_hosts" ] || : >"$DATA_DIR/ssh/known_hosts"
    chmod 0600 "$DATA_DIR/ssh/id_ed25519" "$DATA_DIR/ssh/known_hosts"
    give_to_scanner "$DATA_DIR/ssh"
    if ls "$DATA_DIR"/signing/dev-*.private.json >/dev/null 2>&1; then
        say "The key that signs content on this machine is there."
    else
        [ ! -e "$DATA_DIR/signing/content/index.json" ] || fail "The signing key is gone, and content signed with it is still there." "Move $DATA_DIR away and start again."
        name=dev-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
        contained --network none --user "$(scanner_uid):$(scanner_gid)" \
            --mount "type=bind,source=$DATA_DIR/signing,target=/signing" \
            "$TOOLS_IMAGE" python3 -m provaforge.cli keygen --out /signing --key-id "$name" >/dev/null
        cp -- "$DATA_DIR/signing/$name.public.json" "$DATA_DIR/trust/$name.json"
        chmod 0644 "$DATA_DIR/trust/$name.json"
        say "Made a development key for content: $name. The scanner here trusts this key and no other."
    fi
fi

# ---- 5. content ----------------------------------------------------------------

step "5. Detection content"
if [ "$DRY_RUN" = yes ]; then
    say "  would run: scripts/update-content.sh"
else
    "$SCRIPTS_DIR/update-content.sh"
fi

# ---- 6. the scanner in the background --------------------------------------------

step "6. The scanner in the background"
if [ "$start" = no ]; then
    say "Not started, because --no-start was given."
else
    say "It reads the files of this machine once a day, read-only and without a network."
    say "Docker starts it again after a restart of the machine."
    if ask "Start it?"; then
        if [ "$DRY_RUN" = yes ]; then
            say "  would run: docker compose -f examples/host-rootfs/docker-compose.yml up -d"
        else
            compose_service up -d
        fi
    else
        say "Not started. Run this script again when you want it."
    fi
fi

say ""
if [ "$DRY_RUN" = yes ]; then
    say "Dry run finished. Nothing was changed."
    exit 0
fi
note_run "finished"
say "Provaset is installed. Your data is in $DATA_DIR."
say "Next: scripts/scan-this-machine.sh"
