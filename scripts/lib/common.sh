# shellcheck shell=sh disable=SC2034 # the scripts use the names set here
# Shared parts of the scripts in this directory. The scripts read this file.
# It does nothing by itself.
#
# Rules for everything here and in the scripts:
#   - Nothing is written outside this project and one data directory
#     (PROVASET_DATA, default ~/provaset-data). install.sh and
#     prepare-target.sh change the system as well. They ask before each change
#     and say what they do.
#   - No download is piped into a shell. No check of a key, a signature or a
#     certificate is switched off.
#   - Text that comes from a scanned machine goes through "plain" before it
#     reaches the terminal.

# The sourcing script sets SCRIPTS_DIR to its own directory.
PROJECT_DIR=$(CDPATH='' cd -- "$SCRIPTS_DIR/.." && pwd)
SCRIPT_NAME=$(basename -- "$0")
SCANNER_IMAGE=${PROVASET_IMAGE:-provaset:dev}
TOOLS_IMAGE=${PROVASET_TOOLS_IMAGE:-provaset-tools:dev}
# Where .github/workflows/image.yml puts the two images that GitHub has built.
READY_IMAGES=ghcr.io/truvis/provaset
DATA_DIR=${PROVASET_DATA:-${HOME:?the variable HOME is not set}/provaset-data}
DATA_MARK=.provaset-data
SERVICE_COMPOSE=$PROJECT_DIR/examples/host-rootfs/docker-compose.yml
CONTENT_DAYS=14
# How messages name what comes next. inside.sh has other words.
GET_DATA=scripts/get-version-data.sh
ACCEPT_DATA='scripts/get-version-data.sh --accept'
SIGN_AGAIN='After that, run this script again.'
CUT_OFF='You can stop it with Ctrl-C, and the next run goes on there. Start it again within a day, or it begins with Linux again.'

# Answers for "ask". A script sets them from --yes and --dry-run.
ASSUME_YES=no
DRY_RUN=no
# --build: do not fetch the ready images.
BUILD_HERE=no

umask 022

# ---- talking to the person ------------------------------------------------

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
warn() { printf 'NOTE: %s\n' "$*" >&2; }
fail() {
    printf '\nSTOPPED: %s\n' "$1" >&2
    shift
    for line in "$@"; do printf '  %s\n' "$line" >&2; done
    exit 2
}
usage_error() {
    printf '%s: %s\n' "$SCRIPT_NAME" "$1" >&2
    printf 'Try: scripts/%s --help\n' "$SCRIPT_NAME" >&2
    exit 2
}

# help prints the comment block at the top of the script that calls it.
help() { sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; }

# plain removes control characters, also those that UTF-8 writes with two
# bytes, so that text from a scanned machine cannot change what the terminal
# shows.
plain() { LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C sed 's/\xc2[\x80-\x9f]//g'; }

# ask puts a yes or no question. Only "y" or "yes" is a yes.
ask() {
    if [ "$ASSUME_YES" = yes ]; then
        printf '%s [y/N] yes (--yes was given)\n' "$1"
        return 0
    fi
    if [ "$DRY_RUN" = yes ]; then
        printf '%s [y/N] (dry run: goes on as if the answer were yes)\n' "$1"
        return 0
    fi
    [ -t 0 ] || fail "This step needs an answer, and nobody can type one here." "Start the script in a terminal, or read --help for --yes."
    printf '%s [y/N] ' "$1"
    answer=
    IFS= read -r answer || true
    case $answer in
        y | Y | yes | Yes | YES) return 0 ;;
        *) return 1 ;;
    esac
}

# run shows a command and runs it. In a dry run it only shows it.
run() {
    if [ "$DRY_RUN" = yes ]; then
        printf '  would run: %s\n' "$*"
    else
        printf '  $ %s\n' "$*"
        "$@"
    fi
}

# as_root runs a command with administrator rights.
as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        run "$@"
    else
        run sudo "$@"
    fi
}

# option_value checks that an option has a value.
option_value() {
    [ "$2" -ge 2 ] || usage_error "$1 needs a value"
}

# refuse_sudo stops a script that was started with sudo. The files in the data
# directory would then belong to root and not to the person.
refuse_sudo() {
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        fail "Please start this script without sudo." "It asks for administrator rights itself where it needs them."
    fi
}

# ---- the data directory ---------------------------------------------------

# check_path refuses a path that the scripts cannot pass on safely.
check_path() {
    case $1 in
        /*) ;;
        *) fail "$2 must be a full path that starts with /: $1" ;;
    esac
    case $1 in
        *[!A-Za-z0-9/._@+\ -]*) fail "$2 has a character that the scripts do not support: $1" "Use letters, digits, spaces and the characters / . _ @ + -" ;;
    esac
}

# data_path_ok checks where the data directory is, without touching it.
data_path_ok() {
    check_path "$DATA_DIR" "The data directory (PROVASET_DATA)"
    case $DATA_DIR/ in
        *//* | */./* | */../*) fail "The data directory (PROVASET_DATA) must be a plain path: $DATA_DIR" ;;
        "$PROJECT_DIR"/*) fail "The data directory must not be inside the project: $DATA_DIR" "It holds private keys and reports, which do not belong next to the source code." ;;
    esac
    if [ -e "$DATA_DIR" ] && [ ! -e "$DATA_DIR/$DATA_MARK" ] && [ -n "$(ls -A -- "$DATA_DIR" 2>/dev/null)" ]; then
        fail "$DATA_DIR exists and was not made by these scripts." "Set PROVASET_DATA to another directory."
    fi
    if [ -e "$DATA_DIR" ] && [ "$(stat -c %u -- "$DATA_DIR")" != "$(id -u)" ]; then
        fail "$DATA_DIR belongs to another user." "Use the account that made it, or set PROVASET_DATA to another directory."
    fi
}

# make_data creates the data directory. Only its owner can enter it.
make_data() {
    data_path_ok
    if [ "$DRY_RUN" = yes ]; then
        [ -d "$DATA_DIR" ] || say "  would create: $DATA_DIR (only you can read it)"
        return 0
    fi
    [ -d "$DATA_DIR" ] || mkdir -p -- "$DATA_DIR"
    chmod 0700 "$DATA_DIR"
    [ -e "$DATA_DIR/$DATA_MARK" ] || say "Made by the scripts of Provaset. See docs/VM_TESTING.md." >"$DATA_DIR/$DATA_MARK"
    for dir in reports logs tmp ssh signing trust content state bin; do
        mkdir -p -- "$DATA_DIR/$dir"
    done
    chmod 0700 "$DATA_DIR/ssh" "$DATA_DIR/signing"
    give_to_scanner "$DATA_DIR/ssh" "$DATA_DIR/signing" "$DATA_DIR/content" "$DATA_DIR/state"
}

# The containers run as the person who starts the script. When that is root
# they run as the scanner's own account, because no container here needs root.
scanner_uid() { if [ "$(id -u)" -eq 0 ]; then echo 65532; else id -u; fi; }
scanner_gid() { if [ "$(id -u)" -eq 0 ]; then echo 65532; else id -g; fi; }
give_to_scanner() {
    if [ "$(id -u)" -eq 0 ]; then chown -R -h 65532:65532 -- "$@"; fi
}

# new_temp makes a directory in the data directory that is removed at the end.
TEMP_DIR=
new_temp() {
    # What a script left behind that was cut off, for example by a power cut.
    find "$DATA_DIR/tmp" -mindepth 1 -maxdepth 1 -type d -mtime +0 -exec chmod -R u+rwX {} \; -exec rm -rf {} \; 2>/dev/null || true
    TEMP_DIR=$(mktemp -d "$DATA_DIR/tmp/$SCRIPT_NAME.XXXXXX" 2>/dev/null) ||
        fail "There is no room to work in $DATA_DIR. The disk is probably full: df -h $DATA_DIR" "Nothing was changed. Old files in $DATA_DIR/backups and $DATA_DIR/reports can go, and \"sudo docker builder prune\" often frees space."
    trap remove_temp EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
}
remove_temp() {
    status=${1:-$?}
    trap - EXIT
    case $TEMP_DIR in
        "$DATA_DIR"/tmp/?*)
            # An unpacked image can hold directories that nobody may write to.
            chmod -R u+rwX -- "$TEMP_DIR" 2>/dev/null || true
            rm -rf -- "$TEMP_DIR"
            ;;
    esac
    exit "$status"
}

stamp() { date -u +%Y%m%dT%H%M%SZ; }

# note_run adds one line to the log of what was run. No key or token is ever
# an argument of a script, so nothing secret gets in.
note_run() {
    if [ -d "$DATA_DIR/logs" ]; then
        # A full disk must not end a script right after it has done its work.
        printf '%s %s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SCRIPT_NAME" "$*" | plain 2>/dev/null >>"$DATA_DIR/logs/history.log" || true
    fi
}

# ---- Docker ---------------------------------------------------------------

DOCKER_SUDO=no

# find_docker looks for a Docker daemon that answers, first as this user and
# then with sudo. It returns 1 when there is none.
find_docker() {
    command -v docker >/dev/null 2>&1 || return 1
    if docker version >/dev/null 2>&1; then
        DOCKER_SUDO=no
        return 0
    fi
    [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 || return 1
    if ! sudo -n true 2>/dev/null; then
        if [ ! -t 0 ]; then
            warn "Docker needs sudo here, sudo asks for a password, and nobody can type one."
            return 1
        fi
        say "Docker needs administrator rights here. sudo may ask for your password."
    fi
    sudo docker version >/dev/null 2>&1 || return 1
    DOCKER_SUDO=yes
}
need_docker() {
    find_docker || fail "Docker does not answer on this machine." "scripts/check-machine.sh says what is missing, scripts/install.sh installs it."
}
dk() { if [ "$DOCKER_SUDO" = yes ]; then sudo docker "$@"; else docker "$@"; fi; }
have_image() { dk image inspect "$1" >/dev/null 2>&1; }

# need_install stops when install.sh has not finished here.
need_install() {
    data_path_ok
    [ -e "$DATA_DIR/$DATA_MARK" ] || fail "Provaset is not installed for this user yet: $DATA_DIR does not exist." "Run scripts/install.sh first. When you used another data directory, set PROVASET_DATA to it."
    need_docker
    have_image "$SCANNER_IMAGE" || fail "The scanner image $SCANNER_IMAGE is missing." "Run scripts/install.sh again."
    have_image "$TOOLS_IMAGE" || fail "The image $TOOLS_IMAGE is missing." "Run scripts/install.sh again."
}
# version_data_too_old says what is left to do when the version data in use does not
# name the builds of the kernel that were read (version 1.0 of the file). Since 0.7.0
# the scanner believes no answer about a flaw of the kernel without that.
version_data_too_old() {
    for file in "$DATA_DIR"/content/applies/*.jsonl.gz; do
        [ -f "$file" ] || continue
        gzip -dc -- "$file" 2>/dev/null | LC_ALL=C awk '
            NR == 1 && !/"schema_version" *: *"1\.0"/ { exit 1 }
            /"package" *: *"linux"/ { found = 1; exit 0 }
            END { exit !found }' || continue
        say ""
        say "ONE MORE STEP: new version data, once. What is in use does not say which kernel was read, so"
        say "the flaws of the Linux kernel stay \"Not checked\" until then. This takes some minutes:"
        say "  scripts/get-version-data.sh --for debian"
        return 0
    done
}
# sign_version_data <directory> signs new version data and gives it to the scanner.
sign_version_data() { "$SCRIPTS_DIR/update-content.sh" --version-data "$1"; }

# make_signing_key makes the key that signs content on this machine, and trusts
# it. Nothing happens when there is one.
make_signing_key() {
    if ls "$DATA_DIR"/signing/dev-*.private.json >/dev/null 2>&1; then
        say "The key that signs content on this machine is there."
        return 0
    fi
    [ ! -e "$DATA_DIR/signing/content/index.json" ] || fail "The signing key is gone, and content signed with it is still there." "$1"
    key_name=dev-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
    contained --network none --user "$(scanner_uid):$(scanner_gid)" \
        --mount "type=bind,source=$DATA_DIR/signing,target=/signing" \
        "$TOOLS_IMAGE" python3 -m provaforge.cli keygen --out /signing --key-id "$key_name" >/dev/null
    cp -- "$DATA_DIR/signing/$key_name.public.json" "$DATA_DIR/trust/$key_name.json"
    chmod 0644 "$DATA_DIR/trust/$key_name.json"
    say "Made a development key for content: $key_name. The scanner here trusts this key and no other."
}
need_content() {
    [ -e "$DATA_DIR/state/content.json" ] || [ -n "$(ls -A -- "$DATA_DIR/state" 2>/dev/null)" ] ||
        fail "There is no detection content yet." "Run scripts/update-content.sh first."
}

# contained runs a container that can do as little as possible: no rights, no
# writable file system, a memory limit, and never root. The caller adds the
# network, the mounts, the image and the command.
contained() {
    dk run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
        --memory 2560m --pids-limit 512 --tmpfs /tmp --log-driver none "$@"
}

# compose_service runs docker compose for the scanner that install.sh starts.
compose_service() {
    set -- env "PROVASET_IMAGE=$SCANNER_IMAGE" "PROVASET_CONTENT_DIR=$DATA_DIR/content" "PROVASET_TRUST_DIR=$DATA_DIR/trust" \
        docker compose -f "$SERVICE_COMPOSE" "$@"
    if [ "$DOCKER_SUDO" = yes ]; then sudo "$@"; else "$@"; fi
}

# build_image builds an image. A proxy that inspects TLS needs its address in
# HTTPS_PROXY and its certificates in the file PROVASET_BUILD_CA. Neither
# becomes a part of the image.
build_image() {
    if [ -n "${HTTPS_PROXY:-}" ]; then
        set -- --build-arg "HTTPS_PROXY=$HTTPS_PROXY" "$@"
        # A proxy on this machine is out of reach from a build with its own network.
        case $HTTPS_PROXY in *://127.* | *://localhost* | *://\[::1\]*) set -- --network host "$@" ;; esac
    fi
    if [ -n "${PROVASET_BUILD_CA:-}" ]; then
        set -- --secret "id=build_ca,src=$PROVASET_BUILD_CA" --secret "id=lab_ca,src=$PROVASET_BUILD_CA" "$@"
    fi
    # sudo drops the variable, and the docker program needs the proxy as well.
    if [ "$DOCKER_SUDO" = yes ] && [ -n "${HTTPS_PROXY:-}" ]; then
        sudo env "HTTPS_PROXY=$HTTPS_PROXY" docker build "$@"
    else
        dk build "$@"
    fi || fail "An image could not be built. The last lines above say why." "When a server did not answer there, start this script again. What is done already stays."
}

# build_images <scanner> <tools> builds both images of this project.
build_images() {
    version=$(sed -n 's/^const EngineVersion = "\(.*\)"$/\1/p' "$PROJECT_DIR/internal/model/doc.go")
    build_image --build-arg "VERSION=${version:-unknown}" --build-arg "REVISION=$(git -C "$PROJECT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)" \
        --build-arg "CREATED=$(date -u +%Y-%m-%dT%H:%M:%SZ)" --label "io.provaset.source=$(ready_key || echo changed)" -t "$1" "$PROJECT_DIR"
    build_image --label "io.provaset.source=$(ready_key || echo changed)" --build-arg "SCANNER_IMAGE=$1" -f "$SCRIPTS_DIR/tools/Dockerfile" -t "$2" "$PROJECT_DIR"
}

# ready_key prints the name of the ready images for this checkout: a checksum of
# everything that they are built from. Without git, or when one of these files
# was changed here, there are no ready images, and it fails.
ready_key() {
    command -v git >/dev/null 2>&1 || return 1
    # The last lines are what a console from compose.yaml signs and runs: the helper image has it.
    set -- Dockerfile .dockerignore go.mod go.sum cmd internal schema pipeline scripts/tools sources/register.yaml \
        scripts/lib scripts/get-version-data.sh scripts/update-content.sh content/detections content/claims content/fingerprints content/intel \
        content/platforms.json content/retired.json content/taxonomy.yaml content/withdrawn.yaml
    changed=$(git -C "$PROJECT_DIR" status --porcelain -- "$@" 2>/dev/null) || return 1
    [ -z "$changed" ] || return 1
    files=$(git -C "$PROJECT_DIR" ls-tree HEAD -- "$@" 2>/dev/null) || return 1
    [ "$(printf '%s\n' "$files" | wc -l)" -eq "$#" ] || return 1
    printf '%s\n' "$files" | sha256sum | cut -c1-40
}

# fetch_images <scanner> <tools> takes the images that GitHub has built from
# exactly the source code of this checkout. It fails when there are none.
fetch_images() {
    [ "$(uname -m)" = x86_64 ] || return 1
    key=$(ready_key) || return 1
    for part in scanner tools; do
        ready=$READY_IMAGES:$part-$key
        dk pull -q "$ready" >/dev/null 2>"$TEMP_DIR/pull.log" || return 1
        [ "$(dk image inspect -f '{{index .Config.Labels "io.provaset.source"}}' "$ready")" = "$key" ] || return 1
    done
    dk tag "$READY_IMAGES:scanner-$key" "$1"
    dk tag "$READY_IMAGES:tools-$key" "$2"
    dk image rm "$READY_IMAGES:scanner-$key" "$READY_IMAGES:tools-$key" >/dev/null
}

# get_images <scanner> <tools> fetches both images, or builds them here.
get_images() {
    if [ "$BUILD_HERE" = no ]; then
        say "GitHub has built the images from the same source code. Fetching them, about 100 MB."
        if fetch_images "$1" "$2"; then return 0; fi
        say "There are no ready images for this version and this machine, or GitHub did not answer."
    fi
    say "Building them here. The first time this downloads about 400 MB and takes 3 to 15 minutes."
    say "After that only what changed is built."
    build_images "$1" "$2"
}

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

# ---- scans ----------------------------------------------------------------

# content_mount is the active content. A scan cannot change it.
content_mount() { printf 'type=bind,source=%s,target=/state,readonly' "$DATA_DIR/state"; }

# begin_report names the files of a scan. The name is made of plain characters.
begin_report() {
    REPORT_NAME=$(stamp)-$(printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9._-' '-' | cut -c1-60)
    REPORT=$DATA_DIR/reports/$REPORT_NAME.json
    REPORT_LOG=$DATA_DIR/logs/$REPORT_NAME.log
}

# end_report shows a report in plain words and explains the exit code.
#   end_report <exit code of the scanner>
end_report() {
    code=$1
    if [ -s "$REPORT" ]; then
        chmod 0600 "$REPORT"
        show_report <"$REPORT" || warn "The report could not be shown. It is in $REPORT"
        # What the scanner warned about, for example that it had to use older
        # content. A target that failed is in the report already.
        grep '^warning: ' "$REPORT_LOG" | grep -v ' was not scanned: ' | plain || true
        say ""
        say "Full report: $REPORT"
    else
        rm -f -- "$REPORT"
        say ""
        say "The scan did not make a report. The scanner said:"
        plain <"$REPORT_LOG" | sed 's/^/  /'
    fi
    say "Messages:    $REPORT_LOG"
    note_run "$2, exit code $code"
    case $code in
        0 | 1 | 2) ;;
        3) say "" && say "The detection content failed its check, so nothing was scanned. Run scripts/update-content.sh. If that fails too, see docs/RUNBOOK.md section 6." ;;
        130 | 143) say "" && say "The scan was stopped." ;;
        *) say "" && say "Docker could not run the scanner (exit code $code)." ;;
    esac
    return "$code"
}

show_report() {
    contained -i --network none --user 65532:65532 "$TOOLS_IMAGE" python3 -I /opt/provaset/show_report.py
}

# In the helper image itself there is no Docker, and the scripts call the
# programs directly.
if [ -n "${PROVASET_INSIDE:-}" ]; then
    # shellcheck source=inside.sh
    . "$SCRIPTS_DIR/lib/inside.sh"
fi
