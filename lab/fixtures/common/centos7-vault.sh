#!/bin/sh
# Install pinned packages from the CentOS 7.6 vault during an image build.
#
# usage: centos7-vault.sh <key file> <name-version-release>...
#
# The vault tree of a finished release no longer changes. The microdnf of the
# UBI 7 image knows few options, so its own repository files are moved out of
# the way for the call. Packages are signature-checked with the given key. A
# CA bundle mounted at /run/lab/ca.crt (BuildKit secret "lab_ca") is trusted
# for the build only, and HTTPS_PROXY is passed on.
set -eu
key=$1
shift
ca=/run/lab/ca.crt
repos=/etc/yum.repos.d
proxy_url=${HTTPS_PROXY:-${https_proxy:-}}

mkdir /tmp/repos
mv "$repos"/*.repo /tmp/repos/
{
    echo '[lab-centos7-vault]'
    echo 'name=CentOS 7.6.1810 vault'
    echo 'baseurl=https://vault.centos.org/7.6.1810/os/x86_64/'
    echo 'enabled=1'
    echo 'gpgcheck=1'
    echo "gpgkey=file://$key"
    if [ -s "$ca" ]; then echo "sslcacert=$ca"; fi
    if [ -n "$proxy_url" ]; then echo "proxy=$proxy_url"; fi
} > "$repos/lab-build.repo"

microdnf --nodocs install "$@"
microdnf clean all

rm "$repos/lab-build.repo"
mv /tmp/repos/*.repo "$repos"/
rmdir /tmp/repos
