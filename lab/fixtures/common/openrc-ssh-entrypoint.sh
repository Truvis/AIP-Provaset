#!/bin/sh
# Entry point of the Alpine OpenSSH fixtures.
#
# LAB_START says how sshd is started:
#   service  through the packaged OpenRC init script, so /etc/conf.d/sshd and
#            the script's choice of the binary count, as on a real machine
#   direct   "/usr/sbin/sshd -D", as the entry point of a container does it
#   stopped  each sshd service in a runlevel is started once through its init
#            script, what it offers is written to /run/lab-last-start, and it is
#            stopped again: the state between two starts
#   public   the packaged service is in its runlevel and does not run, and
#            /usr/local/sbin/lab-public runs another sshd of the state
#   none     not at all
# OpenRC does not run here. rc-service asks for its state directory and the
# softlevel file on a system that OpenRC did not boot. Host keys are made at
# start, never at build time, so no private key is stored in an image layer.
set -eu
case ${LAB_START:-service} in
    service)
        for d in exclusive starting started stopping inactive wasinactive failed scheduled daemons options tmp; do
            mkdir -p "/run/openrc/$d"
        done
        touch /run/openrc/softlevel
        rc-service sshd start
        ;;
    stopped)
        for d in exclusive starting started stopping inactive wasinactive failed scheduled daemons options tmp; do
            mkdir -p "/run/openrc/$d"
        done
        : > /run/lab-last-start.new
        for link in /etc/runlevels/*/sshd*; do
            service=${link##*/}
            level=${link%/*}
            echo "${level##*/}" > /run/openrc/softlevel
            rc-service "$service" start
            echo "$service $(lab-running-sshd passwordauthentication)" >> /run/lab-last-start.new
            rc-service "$service" stop
            # This shell is process 1 and has to collect the ended daemon.
            for _ in 1 2 3 4 5 6 7 8 9 10; do
                if ! ps -o comm | grep -q '^sshd'; then break; fi
                sleep 1
            done
        done
        mv /run/lab-last-start.new /run/lab-last-start
        ;;
    public)
        ssh-keygen -A >/dev/null
        exec /usr/local/sbin/lab-public
        ;;
    direct)
        ssh-keygen -A >/dev/null
        exec /usr/sbin/sshd -D -e
        ;;
    none)
        # The keys of a server that ran once, so that "sshd -T" answers.
        if [ -x /usr/sbin/sshd ]; then ssh-keygen -A >/dev/null; fi
        ;;
    *)
        echo "unknown LAB_START: $LAB_START" >&2
        exit 2
        ;;
esac
exec sleep infinity
