#!/bin/sh
# Install pinned packages from the Rocky Linux vault during an image build.
#
# usage: dnf-vault.sh <release> <name-version-release>...
#
# The vault tree of a finished point release no longer changes, so a
# name-version-release installed from it is reproducible. Packages are
# signature-checked with the Rocky Linux 9 key that ships in the base image,
# or with the key file named in LAB_GPG_KEY.
#
# A CA bundle mounted at /run/lab/ca.crt (BuildKit secret "lab_ca") is trusted
# for the build only, and HTTPS_PROXY is passed on. The temporary repository
# file is removed before the layer is done.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <release> <name-version-release>..." >&2
    exit 2
fi
release=$1
shift

ca=/run/lab/ca.crt
repo=/etc/yum.repos.d/lab-build.repo
key=${LAB_GPG_KEY:-/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9}
proxy_url=${HTTPS_PROXY:-${https_proxy:-}}

{
    echo '[lab-vault-baseos]'
    echo "name=Rocky Linux $release vault - BaseOS"
    echo "baseurl=https://dl.rockylinux.org/vault/rocky/$release/BaseOS/\$basearch/os/"
    echo 'enabled=1'
    echo 'gpgcheck=1'
    echo "gpgkey=file://$key"
    if [ -s "$ca" ]; then
        echo "sslcacert=$ca"
    fi
    if [ -n "$proxy_url" ]; then
        echo "proxy=$proxy_url"
    fi
} > "$repo"

microdnf -y --disablerepo='*' --enablerepo=lab-vault-baseos \
    --setopt=install_weak_deps=0 --nodocs install "$@"

rm -f "$repo"
microdnf clean all
