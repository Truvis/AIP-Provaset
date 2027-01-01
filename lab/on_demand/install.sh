#!/bin/sh
# Makes a machine with exactly the build of a package that a check is about.
#
# Runs in a plain container of the distribution, started by
# pipeline/provaforge/forge/back/on_demand.py. That reads from the version rows of
# a flaw which build is the last one without the fix and which is the first one
# with it, gets both from the archive of the distribution and checks their digests.
# They lie in /forge-in/debs. The packages that are named as arguments come from
# what the distribution publishes today. Nothing of this work stays in the image:
# no proxy, no certificate, no package list. No service is started.
set -eu
in=/forge-in
conf=/etc/apt/apt.conf.d/99lab
{
    echo 'Acquire::Retries "3";'
    echo 'APT::Install-Recommends "false";'
    if [ -s "$in/ca.crt" ]; then echo "Acquire::https::CAInfo \"$in/ca.crt\";"; fi
    if [ -s "$in/proxy" ]; then echo "Acquire::https::Proxy \"$(cat "$in/proxy")\";"; fi
} > "$conf"
# Behind a proxy that looks into TLS only https works, and its certificate is at hand.
if [ -s "$in/ca.crt" ]; then
    for list in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
        if [ -f "$list" ]; then sed -i 's|http://|https://|g' "$list"; fi
    done
fi
# No image of the first start is made for a kernel: the lab makes its own.
export INITRD=No
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
apt-get update
for deb in "$in"/debs/*.deb; do
    if [ -f "$deb" ]; then set -- "$@" "$deb"; fi
done
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades "$@"
rm -rf "$conf" /usr/sbin/policy-rc.d /usr/share/doc /usr/share/locale /usr/share/man /var/lib/apt/lists/* /var/cache/apt/*
if [ -s "$in/ca.crt" ]; then
    for list in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
        if [ -f "$list" ]; then sed -i 's|https://|http://|g' "$list"; fi
    done
fi
