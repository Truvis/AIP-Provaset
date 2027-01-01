#!/bin/sh
# Puts a systemd-coredump fixture into one state during the image build.
#
# usage: coredump-state.sh <state>
#
# <state> is an id of content/dossiers/CVE-2025-4598/states.yaml. Only files
# below /etc are written. No live kernel setting is touched, here or in the
# running fixture: it would change the machine that runs the lab.
set -eu
case $1 in
    default-on | fixed | d12-backport-affected | d12-backport-fixed | no-coredump-package) ;;
    persisted-in-sysctl-conf)
        # The package has the file with comments only.
        echo 'fs.suid_dumpable = 0' >> /etc/sysctl.conf ;;
    later-file-sets-2)
        echo 'fs.suid_dumpable = 0' >> /etc/sysctl.conf
        echo 'fs.suid_dumpable = 2' > /etc/sysctl.d/zz.conf ;;
    package-file-masked) ln -s /dev/null /etc/sysctl.d/50-coredump.conf ;;
    *)
        echo "coredump-state.sh: unknown state $1" >&2
        exit 2
        ;;
esac
