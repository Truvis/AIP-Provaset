#!/bin/sh
# Install pinned packages from named Debian or Ubuntu archives during a build.
#
# usage: apt-archive.sh "<archive> <suite> <component>..." ... -- <package[=version]>...
#
#   apt-archive.sh "archive.ubuntu.com/ubuntu focal main" -- samba=2:4.11.6+dfsg-0ubuntu1
#
# apt-snapshot.sh is the short form for one Debian release from
# snapshot.debian.org. This one takes any archive, so it also covers Ubuntu
# and Debian's backports. Name an archive that does not change: a dated
# snapshot, or the release pocket of a published Ubuntu release (the suite
# without -updates or -security).
#
# LAB_TARGET names the release that packages are taken from first (apt-get -t),
# for example bookworm-backports.
#
# LAB_DEBS names a file with "<sha256> <url>" lines. Those package files are
# downloaded and installed as well. This is for a build that an archive no
# longer lists and the publisher still keeps, for example on Launchpad.
#
# Transport, proxy and CA are handled as in apt-snapshot.sh. Package
# signatures are verified through the Release files, single files through
# their sha256. Nothing from the build environment is left in the image.
#
# With LAB_TRIM=1 documentation, translations, byte code and the test suite
# of python3-samba are deleted, because the lab holds many images. The package
# database is not touched.
set -eu

usage() {
    echo "usage: $0 \"<archive> <suite> <component>...\" ... -- <package[=version]>..." >&2
    exit 2
}

ca=/run/lab/ca.crt
conf=/etc/apt/apt.conf.d/99lab-build
lines=/tmp/lab-archives
https_proxy_url=${HTTPS_PROXY:-${https_proxy:-}}
http_proxy_url=${HTTP_PROXY:-${http_proxy:-}}

: > "$lines"
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    echo "$1" >> "$lines"
    shift
done
[ "$#" -ge 1 ] && [ -s "$lines" ] || usage
shift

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
# Through a proxy everything goes over https. Without one most archives have http alone, and
# snapshot.ubuntu.com has https alone.
only_https=http
if [ -s "$ca" ]; then
    only_https=https
    if [ -n "$https_proxy_url" ]; then scheme=https; fi
fi

write_sources() {
    # $1 is the URL scheme, and $2 the one of an archive that has https alone.
    rm -f /etc/apt/sources.list.d/*
    sed -e "s,^snapshot\.ubuntu\.com/,deb [check-valid-until=no] $2://&,; t" -e "s,^,deb [check-valid-until=no] $1://," "$lines" > /etc/apt/sources.list
}

write_sources "$scheme" "$only_https"
apt-get update

debs=/tmp/lab-debs
if [ -n "${LAB_DEBS:-}" ]; then
    mkdir -p "$debs"
    grep -v '^#' "$LAB_DEBS" | while read -r sum url; do
        [ -n "$sum" ] || continue
        /usr/lib/apt/apt-helper download-file "$url" "$debs/${url##*/}" "SHA256:$sum"
    done
    set -- "$@" "$debs"/*.deb
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades \
    ${LAB_TARGET:+-t "$LAB_TARGET"} "$@"

if [ "${LAB_TRIM:-}" = 1 ]; then
    rm -rf /usr/share/doc/* /usr/share/man/* /usr/share/info/* /usr/share/locale/* \
        /usr/lib/python*/dist-packages/samba/tests
    find /usr/lib/python* -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
fi

# Leave the image with the pinned source recorded and no build-time settings.
write_sources http http
rm -rf "$conf" "$lines" "$debs" /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/apt/archives/*.deb
