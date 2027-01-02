#!/usr/bin/env bash
# Build the machine of one system for lab/servers/try.py:
#
#   lab/servers/build.sh debian-13 lab/debian-13
set -euo pipefail
system=${1:?a system, such as debian-13} image=${2:?a name for the image}
here=$(cd "$(dirname "$0")" && pwd)
case $system in
debian-* | ubuntu-*) file=debian.Dockerfile ;;
almalinux-*) file=rhel.Dockerfile ;;
*)
	echo "no machine for $system" >&2
	exit 2
	;;
esac
docker build -q --network host --build-arg BASE="${system%%-*}:${system#*-}" --build-arg MORE="${MORE:-}" \
	--build-arg http_proxy --build-arg https_proxy -t "$image" -f "$here/$file" "$here"
