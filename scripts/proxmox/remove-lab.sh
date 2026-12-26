#!/bin/bash
# Removes the Provaset lab from a Proxmox VE server: the machines, the network
# and the files that create-lab.sh made, and nothing else.
#
#   bash remove-lab.sh
#   bash remove-lab.sh --dry-run    change nothing and show what would happen
#   bash remove-lab.sh --help       this text
#
# A machine goes only when it has the tag "provaset-lab", one of the three
# names, and the description that create-lab.sh wrote. It asks before that.
#
# Exit code 0: removed, or nothing there. 2: it stopped, and the text says why.
set -euo pipefail

# The braces around everything make bash read the whole text before it begins.
{

dir=${PROVASET_LAB_DIR:-/root/provaset-lab}
top=${PROVASET_LAB_TOP:-} # only the tests set it
mark='Provaset lab'
dry=no
umask 077

say() { printf '%s\n' "$*"; }
fail() {
    printf '\nSTOPPED: %s\n' "$1" >&2
    shift
    [ "$#" -eq 0 ] || printf '  %s\n' "$@" >&2
    exit 2
}
ask() {
    local answer
    if [ "$dry" = yes ]; then say "$1 (dry run: goes on as if the answer were yes)"; return 0; fi
    [ -t 0 ] || fail "This needs an answer, and nobody can type one here." "Start it in the shell of the Proxmox web page."
    while read -r -t 0.3 _; do :; done # what was typed before the question is no answer to it
    while :; do
        printf '%s Type yes or no: ' "$1"
        read -r answer || return 1
        case $answer in y | Y | yes | Yes | YES) return 0 ;; n | N | no | No | NO) return 1 ;; esac
    done
}
run() {
    if [ "$dry" = yes ]; then printf '  would run:'; else printf '  $'; fi
    printf ' %q' "$@"
    printf '\n'
    [ "$dry" = yes ] || "$@" </dev/null
}

case ${1:-} in
    '') ;;
    --dry-run) dry=yes ;;
    -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
    *) printf 'remove-lab.sh: unknown option %s\nTry: bash remove-lab.sh --help\n' "$1" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || fail "This has to run as root, in the shell of the Proxmox web page."
command -v qm >/dev/null || fail "The command \"qm\" is missing. Is this the shell of a Proxmox VE server?"

# is_ours: all three signs, read again right before a machine is removed.
is_ours() {
    local config
    config=$(qm config "$1" 2>/dev/null) || return 1
    grep -Eq "^description: $mark [0-9a-f]{8}\. " <<<"$config" &&
        grep -Eq '^tags: (.*;)?provaset-lab(;.*)?$' <<<"$config" &&
        grep -Eqx 'name: provaset-(lab|old-debian|rocky)' <<<"$config"
}

# stays NUMBER: a machine that cannot be stopped or removed, and what helps.
lock_of() { qm config "$1" 2>/dev/null | sed -n 's/^lock: //p'; }
stays() {
    local lock
    lock=$(lock_of "$1")
    [ -z "$lock" ] || fail "Machine $1 is locked ($lock), so it cannot be removed now." \
        "Is a task running for it, for example a backup? The list is at the bottom of the web page. Wait for its end." \
        "When none runs, type: qm unlock $1" "Then start this script again. It goes on with what is left."
    fail "Machine $1 could not be removed." "Start this script again. When that does not help, send this text back."
}

machines=()
for file in "$top"/etc/pve/qemu-server/*.conf; do
    grep -qs '^tags:.*provaset-lab' "$file" || continue
    number=$(basename "$file" .conf)
    if is_ours "$number"; then machines+=("$number")
    else say "NOTE: machine $number has the tag of the lab and is not from create-lab.sh. It stays."; fi
done
network_file=$top/etc/network/interfaces.d/provaset-lab
main_file=$top/etc/network/interfaces
source_line="source /etc/network/interfaces.d/provaset-lab"
bridge=
! grep -qs "^# $mark" "$network_file" || bridge=$(sed -n 's/^iface \(vmbr[0-9]*\) .*/\1/p' "$network_file")

if [ "${#machines[@]}" -eq 0 ] && [ -z "$bridge" ] && [ ! -d "$dir" ]; then say "There is no Provaset lab on this server."; exit 0; fi
say "This will be removed, with everything that is stored in it:"
for number in "${machines[@]}"; do say "  machine $number, $(qm config "$number" | sed -n 's/^name: //p')"; done
[ -z "$bridge" ] || say "  the network $bridge of the lab"
[ ! -d "$dir" ] || say "  the directory $dir"
if [ "$dry" = no ] && [ -d "$dir" ]; then
    exec 9>"$dir/lock"
    flock -n 9 || fail "create-lab.sh runs in another window. Wait for its end."
fi
for number in "${machines[@]}"; do [ -z "$(lock_of "$number")" ] || stays "$number"; done
ask "Remove this for good?" || fail "Nothing was removed."

for number in "${machines[@]}"; do
    is_ours "$number" || fail "Machine $number changed in the meantime. It was not removed."
    [ "$(qm status "$number")" = "status: stopped" ] || run qm stop "$number" || stays "$number"
    run qm destroy "$number" --purge 1 --destroy-unreferenced-disks 1 || stays "$number"
done

if [ -n "$bridge" ]; then
    # Somebody may have put another machine into this network.
    others=$(grep -lsw -- "bridge=$bridge" "$top"/etc/pve/nodes/*/qemu-server/*.conf "$top"/etc/pve/nodes/*/lxc/*.conf | sed 's#.*/\([0-9]*\)\.conf#\1#' | sort -u || true)
    for number in "${machines[@]}"; do [ "$dry" = no ] || others=$(grep -vx "$number" <<<"$others" || true); done
    [ -z "$others" ] || fail "The network $bridge stays: these machines use it: $(tr '\n' ' ' <<<"$others")" "The machines of the lab are gone. Take these out of $bridge, then start this script again."
    [ ! -e "$top/sys/class/net/$bridge" ] || run ifdown "$bridge" ||
        fail "The network $bridge could not be stopped. The machines of the lab are gone." "Start this script again. When that does not help, send this text back."
    run rm -f "$network_file"
    if ! grep -qxF "$source_line" "$main_file"; then :
    elif [ -e "$main_file.new" ]; then
        say "  NOTE: network changes wait in the web page. So this line stays in $main_file, and it does nothing: $source_line"
    else
        say "  Taking the line \"$source_line\" out of $main_file again"
        [ "$dry" = yes ] || sed -i "\\#^$source_line\$#d" "$main_file"
    fi
fi
if [ -d "$dir" ]; then run rm -rf -- "$dir"; fi
say ""
if [ "$dry" = yes ]; then say "Dry run finished. Nothing was changed."; else say "Done. The lab is gone."; fi
exit 0

}
