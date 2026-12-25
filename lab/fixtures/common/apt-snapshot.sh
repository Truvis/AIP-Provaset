#!/bin/sh
# Install pinned packages from snapshot.debian.org during an image build.
#
# usage: apt-snapshot.sh <suite> <snapshot timestamp> <package[=version]>...
#
# The snapshot timestamp fixes every package version, including the ones not
# named on the command line. Release files of old snapshots have expired, so
# the validity check is switched off; package signatures are still verified
# with the archive keys that ship in the base image.
#
# Transport:
#   - With a CA bundle mounted at /run/lab/ca.crt (BuildKit secret "lab_ca"),
#     apt uses https and trusts that bundle. This is what a TLS-inspecting
#     proxy needs.
#   - Without it apt uses plain http, because slim base images carry no CA
#     certificates. Integrity still comes from the signed Release files.
#   - HTTPS_PROXY and HTTP_PROXY (predefined build arguments) are passed on.
#
# Nothing from the build environment (proxy address, CA path) is left in the
# image: the temporary apt configuration is removed before the layer is done.
set -eu

if [ "$#" -lt 3 ]; then
    echo "usage: $0 <suite> <snapshot timestamp> <package[=version]>..." >&2
    exit 2
fi
suite=$1
stamp=$2
shift 2

ca=/run/lab/ca.crt
conf=/etc/apt/apt.conf.d/99lab-build
https_proxy_url=${HTTPS_PROXY:-${https_proxy:-}}
http_proxy_url=${HTTP_PROXY:-${http_proxy:-}}

scheme=http
{
    echo 'Acquire::Check-Valid-Until "false";'
    echo 'Acquire::Retries "3";'
    echo 'APT::Install-Recommends "false";'
    if [ -s "$ca" ]; then
        echo "Acquire::https::CAInfo \"$ca\";"
    fi
    if [ -n "$https_proxy_url" ]; then
        echo "Acquire::https::Proxy \"$https_proxy_url\";"
    fi
    if [ -n "$http_proxy_url" ]; then
        echo "Acquire::http::Proxy \"$http_proxy_url\";"
    fi
} > "$conf"
if [ -s "$ca" ]; then
    scheme=https
fi

write_sources() {
    # $1 is the URL scheme.
    rm -f /etc/apt/sources.list.d/*
    {
        echo "deb [check-valid-until=no] $1://snapshot.debian.org/archive/debian/$stamp $suite main"
        echo "deb [check-valid-until=no] $1://snapshot.debian.org/archive/debian-security/$stamp $suite-security main"
    } > /etc/apt/sources.list
}

write_sources "$scheme"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades "$@"

# Leave the image with the pinned source recorded and no build-time settings.
write_sources http
rm -f "$conf"
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
