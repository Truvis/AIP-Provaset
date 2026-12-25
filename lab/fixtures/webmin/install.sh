#!/bin/sh
# Installs a Webmin package without ever starting Webmin (build time only).
#
# usage: install.sh <package file>
#
# Webmin 1.882 to 1.921 hold the altered script this lab looks for, and the
# package starts the server at the end of its own install script. So that
# script is not run. Its other steps are repeated here: setup.sh with the same
# variables, with nostart=1. The build step has no network either.
#
# The modules are deleted afterwards, about 150 MB. No check reads them. What
# stays is the package database entry, the configuration that setup.sh wrote,
# the server's own files, the script the CVE is about and the reader of
# miniserv.conf that the state assertions use.
set -eu
package=$1

case $package in
    *.rpm)
        rpm -i --nodeps --noscripts "$package"
        cd /usr/libexec/webmin
        ;;
    *.deb)
        dpkg --unpack --force-depends "$package"
        # The start script of the package. dpkg only has to know that the
        # configuration step is done.
        echo '#!/bin/sh' > /var/lib/dpkg/info/webmin.postinst
        dpkg --configure --force-depends webmin
        cd /usr/share/webmin
        ;;
esac

config_dir=/etc/webmin var_dir=/var/webmin perl=/usr/bin/perl autoos=3 port=10000
login=root crypt=x host=lab ssl=0 atboot=1
nochown=1 autothird=1 noperlpath=1 nouninstall=1 nostart=1 nopostinstall=1
tempdir=/tmp/.webmin
export config_dir var_dir perl autoos port login crypt host ssl atboot
export nochown autothird noperlpath nouninstall nostart nopostinstall tempdir
mkdir -p "$tempdir"
if ! ./setup.sh > "$tempdir/setup.out" 2>&1; then
    cat "$tempdir/setup.out" >&2
    exit 1
fi
rm -rf "$tempdir"

for directory in */; do
    case $directory in
        lang/ | ulang/ | JSON/) ;;
        *) rm -rf "$directory" ;;
    esac
done
test "$(stat -c %a /etc/webmin/miniserv.conf)" = 600
