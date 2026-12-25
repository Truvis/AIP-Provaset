#!/bin/sh
# Prints settings of the sshd that runs in this container, as sshd itself
# reports them. Read-only, used by the state assertions in fixtures.yaml.
#
# usage: lab-running-sshd [-C <connection>] [-p] <keyword>...
#
#   -C  the settings for one connection, as in "sshd -T -C user=x,host=h,addr=a"
#   -p  print the program first, such as "program /usr/sbin/sshd.pam"
#
# "sshd -T" on its own reads the default file with the default program. The
# daemon may run another program, with options of its own. They are taken from
# its command line, which the listener shows as
#   /usr/sbin/sshd -D -oX=y          (OpenSSH 8.0)
#   sshd: /usr/sbin/sshd -D -oX=y [listener] 0 of 10-100 startups
set -eu
connection=
program=
while getopts C:p option; do
    case $option in
        C) connection=$OPTARG ;;
        p) program=1 ;;
        *) exit 2 ;;
    esac
done
shift $((OPTIND - 1))

line=
for dir in /proc/[0-9]*; do
    text=$(tr '\0' ' ' < "$dir/cmdline" 2>/dev/null) || continue
    text=$(printf '%s' "$text" | sed -e 's/^sshd[.a-z0-9]*: //' -e 's/ \[listener\].*$//')
    case $text in
        /usr/sbin/sshd*) line=$text; break ;;
    esac
done
if [ -z "$line" ]; then
    echo "no sshd runs"
    exit 0
fi
# The options hold no blanks in any fixture, so splitting at blanks is right.
# shellcheck disable=SC2086
set -- "$@" -- $line
wanted=
while [ "$1" != -- ]; do
    wanted="$wanted|$1"
    shift
done
shift
binary=$1
shift
if [ -n "$program" ]; then echo "program $binary"; fi
kept=
for arg in "$@"; do
    case $arg in
        -D | -e) ;;
        *) kept="$kept $arg" ;;
    esac
done
# shellcheck disable=SC2086
"$binary" -T ${connection:+-C "$connection"} $kept 2>/dev/null | grep -E "^(${wanted#|}) " || true
