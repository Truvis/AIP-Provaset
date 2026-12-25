#!/bin/sh
# Install pinned packages from named rpm repositories during an image build.
#
# usage: rpm-archive.sh "<key> <repository address>" ... -- <name-version-release>...
#
#   rpm-archive.sh "CentOS-7 vault.centos.org/7.9.2009/os/x86_64" -- samba-4.10.16-5.el7
#
# dnf-vault.sh is the short form for Rocky Linux 9 on its own base image. This
# one is for the UBI images of Red Hat, whose own repositories list the newest
# build only. The packages then come from a rebuild that keeps old builds. Say
# so in "stand_in" of fixtures.yaml.
#
# <key> is a file in common/keys, mounted next to this script. Every package
# has to be signed with it. The keys were fetched from the publishers on
# 25 December 2026:
#
#   CentOS-7     6341AB2753D78A78A7C27BB124C6A8A7F4A80EB5
#   Rocky-9      21CB256AE16FC54C6E652949702D426D350D275D (the same file as in
#                the Rocky Linux base image)
#   TISSAMBA-9   DE4B317D2B02C922A639D02E4B26AE89FAEB9F9D (Tranquil IT, a
#                publisher of Samba packages that are not Red Hat's)
#   Rocky-10     FC226859C0860BF0DDB95B085B106C736FEDFC85
#   HyperScale   9B04530E0ED6ABC4B2C358DD2A01FA2AEB3DAC40 (the Hyperscale SIG of
#                CentOS, https://www.centos.org/keys/)
#
# LAB_EXCLUDE names packages that must not come from these repositories.
#
# CA and proxy are handled as in dnf-vault.sh. The temporary repository file
# is removed before the layer is done. With LAB_TRIM=1 documentation and
# translations are deleted. The package database is not touched.
set -eu

here=$(dirname "$0")
ca=/run/lab/ca.crt
repos=/etc/yum.repos.d
repo=$repos/lab-build.repo
proxy_url=${HTTPS_PROXY:-${https_proxy:-}}

# The repositories of the base image are put aside for the installation.
mv "$repos" "$repos.base"
mkdir "$repos"
n=0
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    n=$((n + 1))
    key=${1%% *}
    {
        echo "[lab-$n]"
        echo "name=lab $n"
        echo "baseurl=https://${1#* }/"
        echo 'enabled=1'
        echo 'gpgcheck=1'
        echo "gpgkey=file://$here/keys/$key"
        if [ -n "${LAB_EXCLUDE:-}" ]; then
            echo "excludepkgs=$LAB_EXCLUDE"
        fi
        if [ -s "$ca" ]; then
            echo "sslcacert=$ca"
        fi
        if [ -n "$proxy_url" ]; then
            echo "proxy=$proxy_url"
        fi
    } >> "$repo"
    shift
done
if [ "$n" -eq 0 ] || [ "$#" -lt 2 ]; then
    echo "usage: $0 \"<key> <repository address>\" ... -- <name-version-release>..." >&2
    exit 2
fi
shift

# RHEL 7 has no weak dependencies, and its microdnf does not know the option.
weak=--setopt=install_weak_deps=0
if [ "$(. /etc/os-release && echo "${VERSION_ID%%.*}")" = 7 ]; then weak=; fi
microdnf -y $weak --nodocs install "$@"

if [ "${LAB_TRIM:-}" = 1 ]; then
    rm -rf /usr/share/doc/* /usr/share/man/* /usr/share/info/* /usr/share/locale/*
fi
rm -rf "$repos"
mv "$repos.base" "$repos"
rm -rf /var/cache/yum/* /var/cache/dnf/* /var/lib/dnf/repos/*
