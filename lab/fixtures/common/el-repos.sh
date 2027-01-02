#!/bin/sh
# Install pinned packages from frozen repositories into an image of the RHEL
# family during an image build.
#
# usage: el-repos.sh "<key file>..." <repository address>... -- <package or rpm file>...
#
# The Red Hat base images (UBI) say ID="rhel", and their own repositories keep
# only the newest builds. Older builds come from the archive of a rebuild:
# same name, version and release, built from the same source by somebody else.
# The key files are the public keys of that rebuild, and what comes from a
# repository is checked against them. An rpm file named on the command line is
# installed as it is: the Dockerfile has checked its checksum. LAB_RPM_OPTIONS
# holds more options for those, for example --nodeps.
#
# A CA bundle mounted at /run/lab/ca.crt (BuildKit secret "lab_ca") is trusted
# for the build only, and HTTPS_PROXY is passed on. The repository file is
# removed, and those of the image are back, before the layer is done.
set -eu

keys=
for k in $1; do keys="$keys file://$k"; done
shift
# Only the repositories named here are used. The files of the image are put
# aside, because the microdnf of release 7 cannot switch them off by pattern.
aside=/etc/yum.repos.d.lab
mv /etc/yum.repos.d "$aside"
mkdir /etc/yum.repos.d
repo=/etc/yum.repos.d/lab-build.repo
: > "$repo"
n=0
while [ "$1" != "--" ]; do
    n=$((n + 1))
    {
        echo "[lab-build-$n]"
        echo "name=lab build $n"
        echo "baseurl=$1"
        echo "enabled=1"
        echo "gpgcheck=1"
        echo "gpgkey=${keys# }"
        # Builds of a module stream are named by their exact version here.
        echo "module_hotfixes=1"
        if [ -s /run/lab/ca.crt ]; then
            echo "sslcacert=/run/lab/ca.crt"
        fi
        if [ -n "${HTTPS_PROXY:-}" ]; then
            echo "proxy=$HTTPS_PROXY"
        fi
    } >> "$repo"
    shift
done
shift

files=
names=
for p in "$@"; do
    case $p in
        /*.rpm) files="$files $p" ;;
        *) names="$names $p" ;;
    esac
done
if [ -n "$names" ]; then
    # Release 7 knows no weak dependencies and no option for them.
    weak=--setopt=install_weak_deps=0
    if grep -q '^VERSION_ID="7' /etc/os-release; then weak=; fi
    # shellcheck disable=SC2086
    microdnf -y $weak --nodocs install $names
fi
if [ -n "$files" ]; then
    # shellcheck disable=SC2086
    rpm -U --nosignature ${LAB_RPM_OPTIONS:-} $files
fi
microdnf clean all
rm "$repo"
# A package may have brought a repository file of its own.
rm -f /etc/yum.repos.d/*.repo
rmdir /etc/yum.repos.d
mv "$aside" /etc/yum.repos.d
rm -rf /var/cache/yum /var/cache/dnf
