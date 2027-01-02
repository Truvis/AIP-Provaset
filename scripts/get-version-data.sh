#!/bin/sh
# Makes version data on this machine: for tens of thousands of known flaws, the
# version that has the fix. With it a scan names every package, program, Windows
# and device with a known flaw, and not only the flaws that were studied one by
# one.
#
#   scripts/get-version-data.sh
#
# THIS DATA IS FOR TESTS. It comes from public lists, was put together by a
# program, and no person has looked at it. Every report says so, and the page
# Settings, Detection content.
# The version data of a signed release is another thing: one person has looked at
# its changes and approved them. This script approves nothing.
#
# There are four kinds, and all of them are made:
#
#   linux     packages of Linux distributions, from the lists of Debian, Ubuntu,
#             Red Hat, Alpine, AlmaLinux, Rocky Linux, SUSE, Amazon and Microsoft
#   programs  programs and libraries that no distribution packages, on Linux and
#             on Windows, and macOS: from the CVE List and lists of the makers
#   windows   Windows and the products of Microsoft, from Microsoft
#   network   firewalls, switches and other devices, and VMware: from the CVE
#             List, Cisco, Fortinet, Palo Alto Networks, SonicWall, F5 and the NVD
#
# What happens: the lists are downloaded and compared with the data in use. The
# script shows what changed, signs the data with the key of this machine and
# gives it to the scanner and the console. A list that cannot be read, or that
# has another form than before, keeps its old data, and the script says so. So
# does a list that changed much more than usual, until you have looked at it.
#
# When Debian has a new kernel, the script also reads the sources of the last one
# and of the new one (310 MB, two minutes), and carries what was read about the
# flaws of the last one as far as the code around them is the same. Nothing of
# that stays on the disk.
#
# THE FIRST RUN TAKES ONE TO TWO HOURS and downloads about 4 GB: the notices of
# single makers are asked for one after the other, with a pause. The packages of
# Linux distributions come first, in 5 to 30 minutes, and are in use from then
# on. So it is as long as the makers were not asked to the end, also after an
# update from a version that did not ask them. It needs 3 GB of free disk space,
# and afterwards the lists take 1.5 GB. You can stop it with Ctrl-C. The next run
# goes on where this one stopped. Later runs fetch only what changed and take 10
# to 30 minutes.
#
#   --for "NAMES"   only these: linux programs windows network, or single
#                   distributions: debian ubuntu redhat alpine almalinux rocky
#                   suse amazon azurelinux. The data of the others stays as it is.
#                   Most severities come from the list of Red Hat: with debian
#                   alone most flaws are not rated until the first run that has it
#   --accept        use the data that the last run has held back
#   --help          this text
#
# Run it every day. Every night at 3:10, "crontab -e" and this line:
#   10 3 * * * $HOME/provaset/scripts/get-version-data.sh >/dev/null
#
# Behind a proxy: set HTTPS_PROXY. When the proxy inspects TLS, name a file with
# its certificates in PROVASET_BUILD_CA.
#
# Exit code 0: the new data is in use. 1: it is, and a part of it is old, because
# a list could not be read or was held back. 2: nothing changed, because of an
# error.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

names='' accept=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --for) option_value "$1" "$#"; names=$2; shift ;;
        --accept) accept=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
# What the names mean: the distributions, and the kinds that "gather" asks for.
understand() {
    systems='' kinds=''
    for name in ${names:-linux programs windows network}; do
        case $name in
            linux) systems=all ;;
            debian | ubuntu | redhat | alpine | almalinux | rocky | suse | amazon | azurelinux) [ "$systems" = all ] || systems="$systems $name" ;;
            programs | windows | network) kinds="$kinds $name" ;;
            *) usage_error "--for knows linux, programs, windows, network and the names of distributions, and not $name" ;;
        esac
    done
}
understand
refuse_sudo
need_install

data=$DATA_DIR/version-data
held=$data/held-back
# takes_long says whether the makers still have to be asked for the first time, or that was not done to the end. It takes
# an hour or two. What lies in rows/ about a kind comes from a run that got as far as that.
takes_long() {
    for name in $kinds; do
        [ "$name" != windows ] || name=microsoft-windows
        [ -d "$data/work/rows/$name" ] || return 0
    done
    grep -Eqs '(stopped before this was done|[0-9]{3} notices are still to come), and the next run goes on there' "$data/work/gathered.json"
}
# A long run has two parts, so that nobody waits two hours for the Linux machines. The second part does not read the
# lists of the first one again. When somebody stops it, the file "part-two" says for a day that only this part is left.
linux_first=no held_first=''
if [ "$systems" = all ] && [ -n "$kinds" ] && [ "$accept" = no ]; then
    if [ -n "$(find "$data/part-two" -mtime -1 2>/dev/null)" ]; then
        say "The packages of Linux distributions are done. The second part of the long run goes on."
        names=$kinds
    elif takes_long; then
        say "The makers were not asked to the end yet, so this is a long run. It has two parts: first the packages"
        say "of Linux distributions, in 5 to 30 minutes, and then programs, Windows and network devices, in one to"
        say "two hours."
        linux_first=0
        "$SCRIPTS_DIR/get-version-data.sh" --for linux || linux_first=$?
        [ "$linux_first" -le 1 ] || exit "$linux_first"
        held_first=$(cat "$held" 2>/dev/null || true)
        : >"$data/part-two"
        say ""
        say "PART ONE IS DONE. Linux machines can be scanned now. Part two follows."
        names=$kinds
    fi
    understand
fi

mkdir -p "$data/downloads" "$data/work" "$data/new" "$DATA_DIR/signing/content"
give_to_scanner "$data" "$DATA_DIR/signing/content"
new_temp
# Two runs at once, for example by hand and by cron, would work on the same files.
exec 9>"$data/lock"
if command -v flock >/dev/null 2>&1 && ! flock -n 9; then fail "Another run of this script is at work. Wait until it is done."; fi

if [ "$accept" = yes ]; then
    [ -s "$held" ] || fail "No data was held back. Run the script without --accept."
    names=$(cat "$data/names" 2>/dev/null || true)
    understand
fi
printf '%s\n' "$names" >"$data/names"

# A file about a system or a program that the data in use does not have hides nothing, so it needs no yes.
set -- --hold-back --accept-move new
[ -z "$kinds" ] || set -- "$@" --gathered /work
if [ "$accept" = yes ]; then
    # The same lists as in the run that you have looked at, and nothing newer.
    set -- "$@" --offline
    lists=''
    while IFS= read -r group; do
        set -- "$@" --accept-move "$group"
        case $group in maker-*[!a-z0-9-]*) ;; maker-*) # the list of a maker of programs: its rows are made again from it
            lists="$lists --accept-move $group"
            set -- "$@" --accept-move "rows/$group-all" ;;
        esac
    done <"$held"
fi
if [ "$systems" != all ]; then
    for name in $systems kev; do set -- "$@" --only "$name"; done
    # The titles come from the lists of Red Hat, Debian and SUSE, the severities mostly from that of Red Hat. The tool
    # keeps the old titles when one of them is asked for and not read, so it has to hear which ones are.
    titles=''
    for name in redhat debian suse; do
        case " $systems " in *" $name "*) titles=$titles,$name ;; esac
    done
    case $titles,$systems in
        ,) ;; # no distribution: the titles in use stay, and those of the other kinds are put beside them
        ,redhat* | ,debian*) set -- "$@" --meta-from "${titles#,}" ;;
        *) say "The titles of the flaws come from the list of Debian, so it is read as well."
            set -- "$@" --only debian --meta-from "debian$titles" ;;
    esac
fi

step "Read the public lists"
began=$(date +%s)
space=524288
case " $systems " in *" debian "*) space=786432 ;; esac # with a new kernel its two sources
case " $systems " in *" all "* | *" redhat "* | *" ubuntu "* | *" suse "*)
    # What was downloaded before is not fetched again. Red Hat has a new archive every week, and the old one goes after it.
    space=$((3145728 - $(du -sk -- "$data/downloads" | cut -f1)))
    [ "$space" -gt 1048576 ] || space=1048576 ;;
esac
[ "$(df -Pk -- "$data" | awk 'NR == 2 {print $4}')" -gt "$space" ] || fail "This needs $((space / 1024)) MB of free disk space." "Nothing was changed. \"sudo docker builder prune\" often frees space."

# with_internet runs a tool in the one container here with a way to the internet.
# It sees the lists and the data in use, and neither a key nor a report.
with_internet() (
    set -- --mount "type=bind,source=$DATA_DIR/signing/content,target=/in-use,readonly" \
        --mount "type=bind,source=$data/downloads,target=/downloads" \
        --mount "type=bind,source=$data/work,target=/work" \
        --mount "type=bind,source=$data/new,target=/new" \
        "$TOOLS_IMAGE" python3 -m provaforge.cli "$@"
    set -- --env PROVAFORGE_NOW=/work/now "$@"
    if [ -n "${PROVASET_BUILD_CA:-}" ]; then
        set -- --mount "type=bind,source=$PROVASET_BUILD_CA,target=/ca.crt,readonly" --env SSL_CERT_FILE=/ca.crt "$@"
    fi
    if [ -n "${HTTPS_PROXY:-}" ]; then
        set -- --env "HTTPS_PROXY=$HTTPS_PROXY" "$@"
        case $HTTPS_PROXY in *://127.* | *://localhost* | *://\[::1\]*) set -- --network host "$@" ;; esac
    fi
    contained --user "$(scanner_uid):$(scanner_gid)" "$@"
)
log=$DATA_DIR/logs/version-data.log
: >"$log"
rm -f -- "$data/work/now"
# Somebody who watches should see that it goes on, and at what.
ticker=
# leave_when_stopped ends the script when the code of a tool says that somebody has pressed Ctrl-C. With sudo only the
# tool hears of it: sudo gives it a terminal of its own.
leave_when_stopped() {
    [ "$1" -eq 130 ] || return 0
    [ -z "$ticker" ] || kill "$ticker" 2>/dev/null || true
    note_run "stopped"
    say ""
    say "Stopped. What was in use stays in use, and the next run goes on where this one was."
    exit 130
}
if [ -t 1 ]; then
    # sudo can hold the terminal in a mode where a new line does not begin at the left.
    (
        minutes=0
        while sleep 60 && kill -0 $$ 2>/dev/null; do
            minutes=$((minutes + 1))
            at=$(head -n 1 -- "$data/work/now" 2>/dev/null | plain | cut -c1-400)
            printf '\r  %s min, at work on %s\r\n' "$minutes" "${at:-the downloads}"
        done
    ) 9>&- & # without the lock: after Ctrl-C it would keep the next run away for a minute
    ticker=$!
fi
code=0
if [ -n "$kinds" ] && [ "$accept" = no ]; then
    if takes_long; then
        say "First the makers are asked. This is the first time, and it takes one to two hours. You can stop it with"
        say "Ctrl-C, and the next run goes on there.$([ ! -e "$data/part-two" ] || echo " Start it again within a day, or it begins with Linux again.")"
    else
        say "First the makers are asked for what is new. This takes some minutes, and more when nobody asked for some days."
    fi
    gathered=0
    only=''
    for name in $kinds; do only="$only --only $name"; done
    # shellcheck disable=SC2086 # single words from the list above
    with_internet gather --work /work $only >"$TEMP_DIR/gathered" 2>>"$log" || gathered=$?
    leave_when_stopped "$gathered"
    if [ "$gathered" -gt 1 ] || [ ! -s "$TEMP_DIR/gathered" ]; then # a program that broke off says nothing, whatever its exit code is
        code=1
        tail -n 3 -- "$log" | plain | sed 's/^/  /'
        say "The makers could not be asked (exit code $gathered). What they said before stays in use."
    fi
fi
if [ "$accept" = yes ] && [ -n "$lists" ]; then
    # shellcheck disable=SC2086 # names of lists that were checked above
    with_internet gather --work /work --only programs --offline $lists >/dev/null 2>>"$log" || leave_when_stopped "$?"
fi
[ "$systems" != all ] || say "Now the lists of the Linux distributions. This takes 5 to 30 minutes, most of it for Red Hat and Ubuntu."
bundled=0
with_internet bundle --out /new/bundles --content /in-use --downloads /downloads --with-kernel-parts --with-applies "$@" >"$TEMP_DIR/summary.json" 2>>"$log" || bundled=$?
leave_when_stopped "$bundled"
[ -z "$ticker" ] || kill "$ticker" 2>/dev/null || true
if [ "$bundled" -gt 1 ] || [ ! -s "$TEMP_DIR/summary.json" ]; then
    note_run "failed with exit code $bundled"
    tail -n 5 -- "$log" | plain | sed 's/^/  /'
    fail "There is no new version data, for the reason above. What was in use stays in use." "All messages: $log"
fi

step "What changed"
contained -i --network none --user 65532:65532 --mount "type=bind,source=$data/new/bundles/report.md,target=/report.md,readonly" \
    "$TOOLS_IMAGE" python3 -I /opt/provaset/show_batch.py /report.md <"$TEMP_DIR/summary.json" >"$TEMP_DIR/shown" ||
    fail "The change report could not be shown. The new data is not used." "All messages: $log"
sed -e '/^HELD-BACK /d' -e '/^NOT-READ$/d' "$TEMP_DIR/shown"
say ""
say "The full list, with samples to compare by hand: $data/new/bundles/report.md"
sed -n 's/^HELD-BACK //p' "$TEMP_DIR/shown" >"$TEMP_DIR/held"
if [ -n "$held_first" ]; then # a yes is for both parts
    printf '%s\n' "$held_first" >>"$TEMP_DIR/held"
    printf '\n' >"$data/names"
fi
if [ -s "$TEMP_DIR/held" ]; then
    code=1
    cp -- "$TEMP_DIR/held" "$held"
    say ""
    say "A PART WAS HELD BACK. Look at the reasons above. A list that was damaged or cut off looks like"
    say "this, and so does a day on which very much really changed. When you believe it:"
    say "  scripts/get-version-data.sh --accept"
else
    rm -f -- "$held"
fi
if grep -qx NOT-READ "$TEMP_DIR/shown"; then code=1; fi

"$SCRIPTS_DIR/update-content.sh" --version-data "$data/new/bundles"
[ "$linux_first" != 1 ] || code=1
case " $kinds " in *" programs "*) rm -f -- "$data/part-two" ;; esac
note_run "new version data in use, exit code $code"
say ""
say "This took $((($(date +%s) - began + 59) / 60)) minutes. The lists take $(du -sm -- "$data" | cut -f1) MB of the disk, and the next run needs them."
say ""
say "REMEMBER: this data is for tests. No person has approved it, and a finding that says \"exposed by"
say "version\" means only that the installed version is on a list. Look before you act on it."
# Not to the same place as the rest: a schedule throws that away, and this is what somebody has to see.
[ "$code" -eq 0 ] || warn "A part of the version data is old. scripts/get-version-data.sh said why, and $log has every message."
exit "$code"
