#!/bin/sh
# Scans a container image or a mounted disk without starting anything from it.
#
#   scripts/scan-image.sh debian:12
#   scripts/scan-image.sh --directory /mnt/disk
#
# An image is unpacked into the data directory, scanned and removed again. That
# needs as much free space as the image is large. An image that is not on this
# machine yet is downloaded after a question.
#
#   --directory DIR   scan a directory that holds a Linux system, for example a
#                     disk that you mounted read-only. Nothing is written there
#   --yes             answer yes to the question about the download
#   --help            this text
#
# To mount the disk of a virtual machine that is switched off:
#   sudo mount -o ro,noload,loop,offset=... disk.raw /mnt/disk
#
# Only files are looked at. What would be running cannot be known, so more
# findings come back as "not decided".
#
# Exit code 0: nothing exposed was found. 1: at least one finding needs work.
# 2: the scan failed. 3: the detection content failed its check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

image=
directory=
while [ "$#" -gt 0 ]; do
    case $1 in
        --directory) option_value "$1" "$#"; directory=$2; shift ;;
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$image" ] || usage_error "one image at a time, please"; image=$1 ;;
    esac
    shift
done
if [ -n "$image" ] && [ -n "$directory" ]; then usage_error "either an image or --directory, not both"; fi
if [ -z "$image$directory" ]; then usage_error "name an image, or a directory with --directory"; fi
case $image in *[!A-Za-z0-9._/:@-]*) usage_error "this is not the name of an image: $image" ;; esac
refuse_sudo

if [ -n "$directory" ]; then
    check_path "$directory" "The directory"
    [ -d "$directory" ] || fail "There is no directory $directory."
    [ -e "$directory/etc" ] || fail "$directory does not look like a Linux system: it has no directory etc." "Is the disk mounted? Is it the right partition?"
    label=$directory
else
    label=$image
fi
need_install
need_content

if [ -n "$image" ]; then
    if ! have_image "$image"; then
        ask "The image $image is not on this machine. Download it?" || fail "Nothing was downloaded and nothing was scanned."
        dk pull -- "$image"
    fi
    step "Unpack $image"
    new_temp
    directory=$TEMP_DIR/root
    mkdir "$directory"
    # The container is created and never started. Its files are unpacked as
    # plain files of this account: no device, no other owner, no set-uid bit.
    container=$(dk create --network none -- "$image" /bin/true)
    unpacked=yes
    dk export "$container" | tar -x -f - -C "$directory" --no-same-owner --no-same-permissions --delay-directory-restore \
        --exclude='dev/*' --exclude='proc/*' --exclude='sys/*' 2>"$TEMP_DIR/tar.log" || unpacked=no
    dk rm -v "$container" >/dev/null
    if [ "$unpacked" = no ]; then
        plain <"$TEMP_DIR/tar.log" | tail -n 5 | sed 's/^/  /'
        fail "The image could not be unpacked, for the reason above." "Is the disk full?"
    fi
    chmod -R u+rX -- "$directory"
    find "$directory" -perm /6000 -type f -exec chmod ug-s {} +
    give_to_scanner "$directory"
fi

begin_report "files-$label"
step "Scan the files of $label"
code=0
contained --network none --user "$(scanner_uid):$(scanner_gid)" \
    --mount "type=bind,source=$directory,target=/target,readonly" \
    --mount "$(content_mount)" \
    "$SCANNER_IMAGE" scan --target rootfs:/target --state /state --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?
end_report "$code" "files of $label"
