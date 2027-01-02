#!/bin/bash
# Builds the Provaset lab on a Proxmox VE server: three small virtual machines
# and a network of their own. docs/PROXMOX_LAB.md explains it.
#
#   bash create-lab.sh --like NUMBER --key "ssh-ed25519 AAAA..."
#   bash create-lab.sh      later: go on, or show the lines for the agent again
#
#   --like NUMBER    a virtual machine in the network that you reach, or that
#                    the agent works from. The first card of "provaset-lab"
#                    goes into the same network
#   --key KEY        the public key of the lab. Only it can log in
#   --storage NAME   take this storage and not the one with the most room
#   --address A/N --gateway G
#                    a fixed address for "provaset-lab" in your network, when
#                    no router gives out addresses: 192.0.2.50/24 and 192.0.2.1
#   --dry-run        change nothing and show what would happen
#   --help           this text
#
# It shows what it will build and asks before it changes anything. When it was
# interrupted, start it again without options: it remembers them and goes on.
# remove-lab.sh takes everything back.
#
# Exit code 0: the lab is there. 2: it stopped, and the text says why.
set -euo pipefail

# The braces around everything make bash read the whole text before it begins:
# a file that was cut off does nothing, and a change of the file comes too late.
{

dir=${PROVASET_LAB_DIR:-/root/provaset-lab}
top=${PROVASET_LAB_TOP:-} # only the tests set it
minutes=${PROVASET_LAB_MINUTES:-15} # how long a first start may take
mark='Provaset lab'
keep_mb=4096 # this much memory always stays available for the other machines
most=80      # no storage gets fuller than this, in percent

names=(provaset-lab provaset-old-debian provaset-rocky)
systems=('Ubuntu 24.04' 'Debian 12.5 of 2024, with known flaws' 'Rocky Linux 9')
cores=(4 1 1)
memory=(3072 768 1536)
least=(2560 512 1024) # the server may take memory back down to this
disk=(60 10 15)
urls=(
    https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img
    https://cloud.debian.org/images/cloud/bookworm/20240211-1654/debian-12-generic-amd64-20240211-1654.qcow2
    https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2
)
sums=(
    ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2
    b679398972ba45a60574d9202c4f97ea647dd3577e857407138b73b71a3c3c039804e40aac2f877f3969676b6c8a1ebdb4f2d67a4efa6301c21e349e37d43ef5
    4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e
)

like=
key=
storage=
fixed=
gateway=
dry=no
ids=('' '' '')
ready=(no no no)
changed=no
finished=no
talker=
umask 077

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
note() { printf 'NOTE: %s\n' "$*"; }
fail() {
    printf '\nSTOPPED: %s\n' "$1" >&2
    shift
    [ "$#" -eq 0 ] || printf '  %s\n' "$@" >&2
    exit 2
}
usage_error() { printf 'create-lab.sh: %s\nTry: bash create-lab.sh --help\n' "$1" >&2; exit 2; }
# What a machine writes on its serial line is only text, whatever is in it.
plain() { LC_ALL=C tr -d '\000-\010\013-\037\177-\377'; }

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

# work says what it does and runs a command. A dry run shows the command.
work() {
    local text=$1 words hint=
    shift
    say "  $text"
    if [ "$dry" = yes ]; then printf '    would run:'; printf ' %q' "$@"; printf '\n'; return 0; fi
    printf '\n$ %s\n' "$*" >>"$dir/log"
    # 9 is the lock of this script. A virtual machine that is started here must not keep it.
    if ! "$@" >>"$dir/log" 2>&1 </dev/null 9>&-; then
        words=$(tail -n 6 "$dir/log" | plain | cut -c1-200)
        [[ $words != *"is locked"* ]] || hint="Is a task running for this machine, for example a backup? Wait for its end. When none runs, type: qm unlock, a space, and the number of the machine."
        fail "This did not work: $text" "The last words of the command:" "$words" ${hint:+"$hint"}
    fi
}

while [ "$#" -gt 0 ]; do
    case $1 in
        --like) [ "$#" -ge 2 ] || usage_error "$1 needs a value"; like=$2; shift ;;
        --key) [ "$#" -ge 2 ] || usage_error "$1 needs a value"; key=$2; shift ;;
        --storage) [ "$#" -ge 2 ] || usage_error "$1 needs a value"; storage=$2; shift ;;
        --address) [ "$#" -ge 2 ] || usage_error "$1 needs a value"; fixed=$2; shift ;;
        --gateway) [ "$#" -ge 2 ] || usage_error "$1 needs a value"; gateway=$2; shift ;;
        --dry-run) dry=yes ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done

# ---- can it work here? -----------------------------------------------------

[ "$(id -u)" -eq 0 ] || fail "This has to run as root, in the shell of the Proxmox web page."
for tool in pveversion qm pvesh pvesm genisoimage socat curl sha256sum sha512sum ssh-keygen ip ifup flock lvs; do
    command -v "$tool" >/dev/null || fail "The command \"$tool\" is missing. Is this the shell of a Proxmox VE server?"
done
version=$(pveversion)
case $version in pve-manager/8.* | pve-manager/9.*) ;; *) fail "This was made for Proxmox VE 8 and 9. Here is: $version" ;; esac
[ -e "$top/dev/kvm" ] || fail "This server cannot run fast virtual machines (/dev/kvm is missing)."

# An option that was not given has the value of the earlier start.
options=(like key storage fixed gateway)
for option in "${options[@]}"; do
    [ -n "${!option}" ] || printf -v "$option" '%s' "$(cat "$dir/option-$option" 2>/dev/null || true)"
done
key=$(awk 'NR == 1 {print $1 " " $2}' <<<"$key") # without the comment
fingerprint=
if [[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}$ ]]; then fingerprint=$(ssh-keygen -l -f - <<<"$key" 2>/dev/null | cut -d' ' -f2) || true; fi
[ -n "$fingerprint" ] || fail "There is no public key for the lab here, or it is damaged." "Use the block that you were sent, or make one with scripts/proxmox/make-paste.sh."
number_pattern='([0-9]{1,3}\.){3}[0-9]{1,3}'
if [ -n "$fixed$gateway" ] && ! [[ $fixed =~ ^$number_pattern/[0-9]{1,2}$ && $gateway =~ ^$number_pattern$ ]]; then
    usage_error "--address and --gateway belong together, for example: --address 192.0.2.50/24 --gateway 192.0.2.1"
fi
if [ -z "$like" ] && [ -t 0 ]; then
    qm list
    printf 'Which of these is in the network that you reach? The lab gets a card in the same one.\nType its number (VMID): '
    read -r like || like=
fi
[[ $like =~ ^[1-9][0-9]{2,8}$ ]] || usage_error "--like takes the number of a machine in the network that you reach"
like_config=$(qm config "$like" 2>/dev/null) || fail "There is no virtual machine $like on this server."
card=$(grep -E '^net[0-9]+:' <<<"$like_config" || true)
[ -n "$card" ] || fail "The virtual machine $like has no network card."
[ "$(wc -l <<<"$card")" -eq 1 ] || note "Machine $like has more than one network card. The first one counts."
card=${card%%$'\n'*}
home_bridge=$(sed -n 's/.*[ ,]bridge=\([A-Za-z0-9_.-]*\).*/\1/p' <<<"$card")
vlan=$(sed -n 's/.*,tag=\([0-9]*\).*/\1/p' <<<"$card")
if [ -z "$home_bridge" ] || ! [ -e "$top/sys/class/net/$home_bridge" ]; then
    fail "The network of machine $like was not found: $card"
fi
wall= # the firewall of Proxmox can be used for provaset-lab when it can be used for that machine
[[ $card, != *,firewall=1,* ]] || wall=,firewall=1

if [ "$dry" = no ]; then
    mkdir -p "$dir"
    exec 9>"$dir/lock"
    flock -n 9 || fail "The script already runs in another window."
fi

# ---- what is there from an earlier start? ----------------------------------

# is_ready: a finished machine is never built again. The host key is written
# after the first start, and the snapshot "fresh" is made right after that.
has_fresh() {
    local list
    list=$(qm listsnapshot "$1") || fail "The snapshots of machine $1 could not be read. Nothing was changed."
    grep -Eq '^[ `>-]*fresh ' <<<"$list"
}
is_ready() { [ -s "$dir/key-$1" ] || has_fresh "$1"; }
lab_id=
for file in "$top"/etc/pve/qemu-server/*.conf; do
    grep -qs '^tags:.*provaset-lab' "$file" || continue
    number=$(basename "$file" .conf)
    config=$(qm config "$number")
    [[ $config =~ (^|$'\n')"description: $mark "([0-9a-f]{8})\. ]] || continue
    [ -z "$lab_id" ] || [ "$lab_id" = "${BASH_REMATCH[2]}" ] || fail "There are parts of two different labs. Remove them first: bash $dir/remove-lab.sh"
    lab_id=${BASH_REMATCH[2]}
    for i in 0 1 2; do
        grep -qx "name: ${names[i]}" <<<"$config" || continue
        ids[i]=$number
        if ! is_ready "$number"; then continue; fi
        ready[i]=yes
        grep -qF ". Key ${fingerprint#SHA256:}. " <<<"$config" ||
            fail "The lab is there already, and it accepts only the key that it was built with. This is another one: $fingerprint" "Nothing was changed. For the new key the lab has to be built again, and everything in it is lost:" "type bash $dir/remove-lab.sh, then paste the block once more."
    done
done
[ -n "$lab_id" ] || lab_id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
while read -r number name _; do
    for i in 0 1 2; do
        [ "$name" != "${names[i]}" ] || [ "$number" = "${ids[i]}" ] ||
            fail "The machine $number is called $name and is not from this script." "Give it another name in the web page and start again."
    done
done < <(qm list)

network_file=$top/etc/network/interfaces.d/provaset-lab
bridge=
if grep -qs "^# $mark" "$network_file"; then
    bridge=$(sed -n 's/^iface \(vmbr[0-9]*\) .*/\1/p' "$network_file")
    net=$(sed -n 's/^# network \([0-9.]*\)\.0\/24$/\1/p' "$network_file")
    if [ -z "$bridge" ] || [ -z "$net" ]; then
        fail "The file $network_file was changed by somebody." "Ask the person who sent you this script."
    fi
elif [ -n "${ids[0]}${ids[1]}${ids[2]}" ]; then
    fail "The file $network_file of the lab is gone." "Remove the lab and build it again: bash $dir/remove-lab.sh"
fi

if [ "${ready[0]}" = yes ] && [ "$fixed" != "$(cat "$dir/option-fixed" 2>/dev/null || true)" ]; then
    fail "provaset-lab is there already, with another address." "To give it a fixed one, build the lab again: type bash $dir/remove-lab.sh, then paste the block once more."
fi
if [ "$dry" = no ]; then
    for option in "${options[@]}"; do printf '%s\n' "${!option}" >"$dir/option-$option"; done
fi

# is_ours: is the machine with this place really the one of this lab? Between
# the choice of a number and its use somebody else may have taken it.
is_ours() {
    local config
    config=$(qm config "${ids[$1]}" 2>/dev/null) || return 1
    grep -q "^description: $mark $lab_id\. " <<<"$config" &&
        grep -Eq '^tags: (.*;)?provaset-lab(;.*)?$' <<<"$config" &&
        grep -qx "name: ${names[$1]}" <<<"$config"
}
only_ours() {
    is_ours "$1" || fail "The number ${ids[$1]} belongs to another machine now. It was not touched." "Start this script again: it takes another number."
}

# ---- the server: storage, memory, network ----------------------------------

available_mb() { awk '/^MemAvailable:/ {print int($2 / 1024)}' "$top/proc/meminfo"; }

# promised_mb: what the running machines of the lab may still take. A machine
# takes its memory little by little after it was started.
promised_mb() {
    local i pid used sum=0
    for i in 0 1 2; do
        pid=$(cat "$top/var/run/qemu-server/${ids[i]:-none}.pid" 2>/dev/null) || continue
        used=$(awk '/^VmRSS:/ {print int($2 / 1024)}' "$top/proc/$pid/status" 2>/dev/null) || continue
        [ "${used:-0}" -ge "${memory[i]}" ] || sum=$((sum + memory[i] - ${used:-0}))
    done
    echo "$sum"
}
# left_mb: what stays available when the machines with these places run as well.
left_mb() {
    local i left
    left=$(($(available_mb) - $(promised_mb)))
    for i in "$@"; do left=$((left - memory[i] - 150)); done
    echo "$left"
}
gb() { awk -v mb="$1" 'BEGIN {printf "%.1f", mb / 1024}'; }
percent() { echo $((($1 * 100 + $2 - 1) / $2)); } # rounded up

# meta_percent: how full the directory of a thin pool is. When that is full,
# the pool stops as well.
meta_percent() {
    local where
    where=$(awk -v name="$1" '/^[a-z]+: / {here = ($1 == "lvmthin:" && $2 == name)} here && $1 == "vgname" {vg = $2} here && $1 == "thinpool" {pool = $2} END {print vg "/" pool}' "$top/etc/pve/storage.cfg")
    lvs --noheadings -o metadata_percent "$where" 2>/dev/null | awk '{print int($1 + 0.99)}'
}

load() { curl --fail --location --proto '=https' --connect-timeout 20 --speed-limit 1000 --speed-time 60 "$@" </dev/null; }

step "This server"
while read -r name kind state total used free _; do
    if [ "$state" != active ] || [ "$total" -eq 0 ]; then continue; fi
    if [ $((used * 100)) -gt $((total * 90)) ]; then
        note "The storage $name is $(percent "$used" "$total") % full, only $((free / 1048576)) GB are left."
        [ "$kind" != lvmthin ] || say "      When it is full, every machine on it can be damaged. Please make room there soon."
        say "      The lab never takes a storage that is this full."
    fi
done < <(pvesm status 2>/dev/null | tail -n +2)

missing=()
for i in 0 1 2; do [ "${ready[i]}" = yes ] || missing+=("$i"); done
need=$((disk[0] + disk[1] + disk[2] + 12)) # GB: all disks full, and 4 GB for each snapshot
# find_storage NAME GB: sets storage, format, full_now and full_then. Without a
# name it takes the one that is least full when these GB are used as well.
find_storage() {
    local name kind state total used after meta best=101 wanted=$1 need=$2
    storage=
    while read -r name kind state total used _; do
        case $kind in lvmthin | zfspool | dir) ;; *) continue ;; esac # these can take snapshots and hold thin disks
        if [ "$state" != active ] || [ "$total" -eq 0 ]; then continue; fi
        [ -z "$wanted" ] || [ "$name" = "$wanted" ] || continue
        [ $(((used + need * 1048576) * 100)) -le $((total * most)) ] || continue
        if [ "$kind" = lvmthin ]; then
            meta=$(meta_percent "$name")
            [ "${meta:-100}" -le "$most" ] || continue
        fi
        after=$(((used + need * 1048576) * 100 / total))
        if [ "$after" -lt "$best" ]; then
            best=$after storage=$name full_now=$(percent "$used" "$total") format=
            full_then=$(percent "$((used + need * 1048576))" "$total")
            [ "$kind" != dir ] || format=,format=qcow2
        fi
    done < <(pvesm status --content images 2>/dev/null | tail -n +2)
    [ -n "$storage" ]
}

memory_now=$(available_mb)
[ "$memory_now" -lt 20480 ] || { memory[0]=4096; least[0]=3072; }
say "  Memory: $(gb "$memory_now") GB are available."
if awk '/^SwapTotal:/ {t = $2} /^SwapFree:/ {f = $2} END {exit !(t > 0 && f * 10 < t)}' "$top/proc/meminfo"; then
    note "The swap memory of this server is full. It is short of memory, so the lab is small."
fi
others=$(qm list | awk '$3 == "running" && $2 !~ /^provaset-(lab|old-debian|rocky)$/ {sum += $4} END {print sum + 0}')
all_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' "$top/proc/meminfo")
if [ $((others + memory[0] + memory[1] + memory[2])) -gt "$all_mb" ]; then
    note "Your running virtual machines may take up to $(gb "$others") GB together, the lab $(gb $((memory[0] + memory[1] + memory[2]))) GB, and the server has $(gb "$all_mb") GB."
    say "      When its memory runs out, Linux ends a machine. The script marks those of the lab as the first ones to end."
fi

if [ "${#missing[@]}" -gt 0 ]; then
    [ "$(left_mb 0)" -ge "$keep_mb" ] ||
        fail "This server has not enough memory for the lab." "$(gb "$memory_now") GB are available, and $(gb "$keep_mb") GB have to stay free for your other machines." "Shut down a machine that you do not need, and start again. Nothing was changed."
    find_storage "$storage" "$need" ||
        fail "No storage has enough room. Nothing was changed." "The lab needs up to $need GB, and no storage may get fuller than $most %." "It takes storages of the types lvmthin, zfspool and dir that may hold disk images."
    room=$(df -Pk "$(dirname "$dir")" | awk 'NR == 2 {print int($4 / 1048576)}')
    if [ "${ready[0]}" = no ] && [ -n "$fixed" ] && ping -c 1 -W 2 "${fixed%/*}" >/dev/null 2>&1; then
        fail "Another device in your network has the address ${fixed%/*} already. Nothing was changed."
    fi
    [ "$room" -ge 5 ] || fail "The system disk of the server has $room GB left. 5 GB are needed for the downloads." "Nothing was changed."
    for i in "${missing[@]}"; do
        [ ! -s "$dir/${urls[i]##*/}" ] || continue
        load --silent --head --max-time 60 --output /dev/null "${urls[i]}" ||
            fail "This file cannot be loaded: ${urls[i]}" "Is the internet reachable from this server? When it is, the file is gone: send this text back for a new block." "Nothing was changed."
    done
    say "  Internet: the systems for the machines can be loaded."
fi

# The bridge and the addresses of the lab: names and numbers that nobody uses.
used_in_config() { grep -rqswF -- "$1" "$top/etc/network" "$top"/etc/pve/nodes/*/qemu-server "$top"/etc/pve/nodes/*/lxc "$top/etc/pve/sdn"; }
way_to() { ip -4 route get "$1" 2>&1 | sed -n '1{s/^[0-9.]* //;p;}'; }
if [ -z "$bridge" ]; then
    for number in {77..99}; do
        if [ ! -e "$top/sys/class/net/vmbr$number" ] && ! used_in_config "vmbr$number"; then bridge=vmbr$number; break; fi
    done
    net=
    for try in 10.77.0 10.77.77 172.30.177 192.168.177; do
        # Free means: the server would send it to the internet, like any unknown address.
        if [ "$(way_to "$try.1")" = "$(way_to 192.0.2.1)" ] && ! grep -rqsF -- "$try." "$top/etc/network" "$top/etc/hosts" "$top"/etc/pve/nodes/*/qemu-server "$top"/etc/pve/nodes/*/lxc; then net=$try; break; fi
    done
    if [ -z "$bridge" ] || [ -z "$net" ]; then
        fail "No free name or no free addresses for the network of the lab. Nothing was changed."
    fi
fi
addresses=("$net.1" "$net.11" "$net.12")

# Free machine numbers, without a forgotten disk of an old machine.
number_is_free() {
    local name
    pvesh get /cluster/nextid --vmid "$1" >/dev/null 2>&1 || return 1
    while read -r name _; do
        [ "$(pvesm list "$name" --vmid "$1" 2>/dev/null | wc -l)" -le 1 ] || return 1
    done < <(pvesm status --content images 2>/dev/null | awk 'NR > 1 && $3 == "active"')
}
number=7700
for i in 0 1 2; do
    if [ -n "${ids[i]}" ]; then continue; fi
    while number=$((number + 1)); do
        [ "$number" -lt 7800 ] || fail "No free machine number between 7701 and 7799. Nothing was changed."
        if number_is_free "$number"; then ids[i]=$number; break; fi
    done
done

# ---- the plan --------------------------------------------------------------

state_of() { { qm status "$1" 2>/dev/null || true; } | sed -n 's/^status: //p'; } # empty when it is not there
show_machines() {
    local i state
    for i in 0 1 2; do
        state=$(state_of "${ids[i]}")
        if [ -z "$state" ]; then state='not there'
        elif ! is_ours "$i"; then state='not there, the number belongs to another machine now'
        elif ! is_ready "${ids[i]}"; then state='not finished'; fi
        printf '  %s  %-20s %s\n' "${ids[i]}" "${names[i]}" "$state"
    done
}

if [ "${#missing[@]}" -gt 0 ]; then
    step "What will be built"
    stopped=()
    for i in 0 1 2; do
        [ "$(state_of "${ids[i]}")" = running ] || stopped+=("$i")
        where="$bridge only"
        [ "$i" -ne 0 ] || where="$home_bridge${vlan:+ VLAN $vlan} (your network, like machine $like $(sed -n 's/^name: //p' <<<"$like_config")) and $bridge"
        printf '  %s  %-20s %s\n' "${ids[i]}" "${names[i]}" "${systems[i]}"
        printf '        cores: %s, memory: %s MB, disk: %s GB\n' "${cores[i]}" "${memory[i]}" "${disk[i]}"
        printf '        network: %s\n' "$where"
        [ "$i" -ne 0 ] || printf '        address in your network: %s\n' "${fixed:-from your router (DHCP)}"
        if [ "${ready[i]}" = yes ]; then say "        is there already and stays as it is"
        elif [ -n "$(state_of "${ids[i]}")" ]; then say "        was not finished, is removed and built again"; fi
    done
    say "  Storage: $storage. $full_now % are used now, at most $full_then % when the lab is full."
    say "  Memory: about $(gb "$(left_mb "${stopped[@]}")") GB stay available when all of them run. Below $(gb "$keep_mb") GB none is started."
    say "  Download: up to 1.6 GB. Each file is compared with its checksum."
    say "  The machines do not start with the server, and their disks are not in its backups."
    say "  One key can log in to them, no password: $fingerprint"
    say "  Whoever has this key is administrator of provaset-lab and reaches from there"
    say "  every device in your network, like somebody who sits in it with a computer."
    ask "Build this?" || fail "Nothing was changed."
fi

# From here on something can be half done. Say what is there, whatever happens.
# shellcheck disable=SC2317,SC2329 # the trap below calls it
at_the_end() {
    local status=$?
    trap - EXIT
    [ -z "$talker" ] || kill "$talker" 2>/dev/null || true
    if [ "$finished" = no ] && [ "$changed" = yes ]; then
        printf '\nThe lab is not finished. This is there now:\n'
        show_machines
        say "Your other machines were not touched. You can"
        say "  go on:              bash $dir/create-lab.sh"
        say "  or remove the lab:  bash $dir/remove-lab.sh"
    fi
    exit "$status"
}
if [ "$dry" = no ]; then
    changed=yes
    trap at_the_end EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
fi

# ---- the network of the lab ------------------------------------------------

network_now() { ip -4 -br addr | awk -v b="$bridge" '$1 != b'; ip -4 route; }
main_file=$top/etc/network/interfaces
network_text="# $mark $lab_id. Made by create-lab.sh, removed by remove-lab.sh.
# A bridge without a network card and without an address: only the machines of
# the lab are in it, and this server is not.
# network $net.0/24
auto $bridge
iface $bridge inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0
    post-up [ ! -e /proc/sys/net/ipv6/conf/$bridge ] || echo 1 > /proc/sys/net/ipv6/conf/$bridge/disable_ipv6"
source_line="source /etc/network/interfaces.d/provaset-lab"

if [ -e "$top/sys/class/net/$bridge" ]; then
    grep -qs "^# $mark" "$network_file" || fail "Somebody made a network with the name $bridge in the meantime. It was not touched." "Start this script again: it takes another name."
else
    step "A network for the lab"
    [ ! -e "$main_file.new" ] ||
        fail "Somebody changed the network settings in the web page and did not apply them." "Look at your server in the web page: System, Network. Choose Apply Configuration or Revert there, and start again." "The lab does not touch them."
    say "  This file is new, $network_file:"
    printf '    | %s\n' "${network_text//$'\n'/$'\n'    | }"
    if grep -Eq '^[[:space:]]*source(-directory)?[[:space:]]+/etc/network/interfaces\.d(/|/\*|/provaset-lab)?[[:space:]]*$' "$main_file"; then
        source_line=
        say "  No line of your network settings changes, and only $bridge is started."
    else
        say "  Your network settings, $main_file, get this one line at the end:"
        say "    | $source_line"
        say "  Everything else stays as it is, and only $bridge is started. A copy of the old file goes to $dir/interfaces.before."
    fi
    ask "Make this network?" || fail "The network was not made."
    before=$(network_now)
    if [ "$dry" = no ]; then
        (umask 022; mkdir -p "$(dirname "$network_file")"; printf '%s\n' "$network_text" >"$network_file")
        if [ -n "$source_line" ]; then
            cp -p "$main_file" "$dir/interfaces.before"
            [ -z "$(tail -c 1 "$main_file")" ] || echo >>"$main_file"
            printf '%s\n' "$source_line" >>"$main_file"
        fi
    fi
    work "Starting $bridge" ifup "$bridge"
    if [ "$dry" = no ]; then
        [ -e "$top/sys/class/net/$bridge/bridge" ] || fail "The bridge $bridge did not start."
        if [ "$before" = "$(network_now)" ]; then say "  Checked: the addresses and routes of the server are the same as before."
        else note "The addresses or routes of the server changed in the same moment. Please look at System, Network."; fi
    fi
fi

# ---- what goes into the machines -------------------------------------------

indent() { sed 's/^/      /'; }
report_script() {
    cat <<'END'
#!/bin/sh
# Writes the address and the host keys of this machine to its serial line. The
# Proxmox server reads them there. Nothing in it is secret.
#   provaset-lab-report [TIMES]    without a number again and again
# Once is not enough: the login prompt may take the line away in that moment.
left=${1:-0}
while :; do
    {
        echo
        ip -4 -o addr show dev eth0 scope global | awk '{print "PVLAB address " $4}'
        for file in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f "$file" | awk '{print "PVLAB key " $NF " " $2}'; done
        echo "PVLAB end"
    } >/dev/ttyS0
    left=$((left - 1))
    [ "$left" -ne 0 ] || exit 0
    if [ "$left" -gt 0 ]; then sleep 3; else sleep 30; fi
done
END
}
report_unit() {
    cat <<'END'
[Unit]
Description=Address and host keys on the serial line
After=network-online.target ssh.service sshd.service
Wants=network-online.target
[Service]
ExecStart=/usr/local/sbin/provaset-lab-report
[Install]
WantedBy=multi-user.target
END
}
internet_script() {
    cat <<'END'
#!/bin/sh
# The targets of the lab have no way out. This opens one, and closes it again:
#   sudo lab-internet on
#   sudo lab-internet off
# It is off after every start. "on" is for the internet only: the network that
# this machine is in stays closed for the targets.
set -eu
case ${1:-} in on | off) ;; *) echo "Use: lab-internet on, or: lab-internet off" >&2; exit 2 ;; esac
for tool in iptables ip6tables; do
    $tool -w -N LAB-TARGETS 2>/dev/null || $tool -w -F LAB-TARGETS
    $tool -w -C FORWARD -j LAB-TARGETS 2>/dev/null || $tool -w -I FORWARD -j LAB-TARGETS
done
rule() { iptables -w -A LAB-TARGETS "$@"; }
nat="POSTROUTING -s LABNET.0/24 -o eth0 -j MASQUERADE"
if [ "$1" = on ]; then
    rule -i eth1 -o eth0 -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10 -j REJECT
    rule -i eth1 -o eth0 -j ACCEPT
    rule -i eth0 -o eth1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -w -t nat -C $nat 2>/dev/null || iptables -w -t nat -A $nat
    sysctl -q -w net.ipv4.ip_forward=1
else
    while iptables -w -t nat -D $nat 2>/dev/null; do :; done
fi
rule -i eth1 -o eth0 -j REJECT
rule -i eth0 -o eth1 -j REJECT
ip6tables -w -A LAB-TARGETS -i eth1 -j REJECT
ip6tables -w -A LAB-TARGETS -o eth1 -j REJECT
echo "The way from the targets to the internet is $1."
END
}
# Not before the network: on Ubuntu that closes a circle with cloud-init, and
# systemd then leaves something out. Nothing is passed on before Docker starts.
internet_unit() {
    cat <<'END'
[Unit]
Description=The targets of the lab have no way to the internet
Before=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/lab-internet off
[Install]
WantedBy=multi-user.target
END
}
file_entry() { printf '  - path: %s\n    permissions: "%s"\n    content: |\n' "$1" "$2"; indent; }

# make_seed writes the first settings of a machine (cloud-init, "NoCloud") into
# a small disk image. There is no password and no private key in it.
make_seed() {
    local i=$1 mac0=$2 mac1=$3 seed=$dir/seed-${names[$1]}
    rm -rf "$seed" "$seed.iso"
    mkdir -p "$seed"
    printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$lab_id" "$(date +%s)" "${names[i]}" >"$seed/meta-data"
    {
        cat <<END
#cloud-config
hostname: ${names[i]}
manage_etc_hosts: true
users:
  - name: lab
    gecos: Provaset lab
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $key provaset-lab
ssh_pwauth: false
package_update: false
package_upgrade: false
END
        # The build of Provaset needs more memory than this server can spare.
        [ "$i" -ne 0 ] || printf 'swap:\n  filename: /swapfile\n  size: 4G\n'
        # The old Debian has to stay old, also when somebody opens the internet for it.
        [ "$i" -ne 1 ] || printf 'bootcmd:\n  - [systemctl, --no-block, mask, --now, apt-daily.timer, apt-daily-upgrade.timer, unattended-upgrades.service]\n'
        echo 'write_files:'
        report_script | file_entry /usr/local/sbin/provaset-lab-report 0755
        report_unit | file_entry /etc/systemd/system/provaset-lab-report.service 0644
        if [ "$i" -eq 0 ]; then
            internet_script | sed "s/LABNET/$net/" | file_entry /usr/local/sbin/lab-internet 0755
            internet_unit | file_entry /etc/systemd/system/lab-internet.service 0644
        elif [ "$i" -eq 1 ]; then
            printf 'APT::Periodic::Enable "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' | file_entry /etc/apt/apt.conf.d/99provaset-lab 0644
        fi
        printf 'runcmd:\n  - [systemctl, daemon-reload]\n  - [systemctl, enable, provaset-lab-report.service]\n'
        [ "$i" -ne 0 ] || printf '  - [systemctl, enable, --now, lab-internet.service]\n'
        printf '  - [/usr/local/sbin/provaset-lab-report, "3"]\n'
        printf 'power_state:\n  mode: poweroff\n  timeout: 60\n  condition: true\n'
    } >"$seed/user-data"
    {
        printf 'version: 1\nconfig:\n  - type: physical\n    name: eth0\n    mac_address: "%s"\n    subnets:\n' "$mac0"
        if [ "$i" -eq 0 ]; then
            if [ -z "$fixed" ]; then printf '      - type: dhcp4\n'
            else printf '      - type: static\n        address: %s\n        gateway: %s\n        dns_nameservers: [%s, 9.9.9.9]\n' "$fixed" "$gateway" "$gateway"; fi
            printf '  - type: physical\n    name: eth1\n    mac_address: "%s"\n    subnets:\n      - type: static\n        address: %s/24\n' "$mac1" "${addresses[0]}"
        else
            printf '      - type: static\n        address: %s/24\n        gateway: %s\n        dns_nameservers: [9.9.9.9, 1.1.1.1]\n' "${addresses[i]}" "${addresses[0]}"
        fi
    } >"$seed/network-config"
    (cd "$seed" && genisoimage -quiet -output "$seed.iso" -volid cidata -joliet -rock user-data meta-data network-config)
    rm -rf "$seed"
}

# get_image sets image: the downloaded file, compared with its checksum.
get_image() {
    local url=${urls[$1]} sum=${sums[$1]} tool=sha256sum
    [ "${#sum}" -eq 64 ] || tool=sha512sum
    image=$dir/${url##*/}
    if [ -s "$image" ] && [ "$($tool <"$image")" = "$sum  -" ]; then return 0; fi
    rm -f "$image"
    say "  Downloading ${url##*/}"
    if [ "$dry" = yes ]; then say "    would load $url"; return 0; fi
    load --retry 3 --progress-bar --output "$image.part" "$url" ||
        fail "The download did not work: $url" "Is the internet reachable from this server? When the file is gone, ask for a new script."
    [ "$($tool <"$image.part")" = "$sum  -" ] || { rm -f "$image.part"; fail "The downloaded file is not the one that was expected. It was deleted." "$url"; }
    mv "$image.part" "$image"
}

# Small letters: cloud-init does not find a card whose address has large ones.
new_mac() { printf '02:%02x:%02x:%02x:%02x:%02x' $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)); }

# listen writes what a machine says on its serial line into the file $heard.
listen() {
    [ "$dry" = no ] || return 0
    [ -z "$talker" ] || kill "$talker" 2>/dev/null || true
    heard=$dir/serial-${ids[$1]}
    : >"$heard"
    socat -u "UNIX-CONNECT:$top/var/run/qemu-server/${ids[$1]}.serial0" "OPEN:$heard,append" 2>>"$dir/log" 9>&- &
    talker=$!
}
# ends_first: when the memory of the server runs out, Linux ends the process
# with the highest number here, and not the largest machine of the owner.
ends_first() {
    local pid
    [ "$dry" = no ] || return 0
    pid=$(cat "$top/var/run/qemu-server/${ids[$1]}.pid" 2>/dev/null) || pid=none
    if ! { echo 1000 >"$top/proc/$pid/oom_score_adj"; } 2>/dev/null; then
        note "${names[$1]} could not be marked as the first one to end when the memory runs out."
    fi
}
start_machine() {
    local left
    left=$(left_mb "$1")
    [ "$left" -ge "$keep_mb" ] || return 1
    [ "$dry" = yes ] || only_ours "$1"
    work "Starting ${names[$1]}" qm start "${ids[$1]}"
    ends_first "$1"
    listen "$1"
}
# hear waits until the machine has told its address and keys, and with a
# second word until it has also switched itself off.
hear() {
    local i=$1 until=${2:-} state begin=$SECONDS next=60
    [ "$dry" = no ] || return 0
    while [ "$((SECONDS - begin))" -le "$((minutes * 60))" ]; do
        state=$(state_of "${ids[i]}")
        [ "$state" != stopped ] || sleep 1 # its last words may still be on their way
        if grep -q 'PVLAB end' "$heard"; then
            if [ -z "$until" ] || [ "$state" = stopped ]; then
                kill "$talker" 2>/dev/null || true
                talker=
                return 0
            fi
        elif [ "$state" = stopped ]; then return 1; fi
        if [ "$((SECONDS - begin))" -ge "$next" ]; then say "    still working, $((next / 60)) min"; next=$((next + 60)); fi
        sleep 3
    done
    return 1
}
heard_value() { plain <"$heard" | sed -n "s/.*PVLAB $1 \([A-Za-z0-9:+/.]*\).*/\1/p" | tail -n 1; }

# ---- a snapshot that an earlier start did not make --------------------------

started_later() { [ -n "$(find "$top/var/log/pve/tasks" -name "UPID:*:qmstart:$1:*" -newer "$dir/key-$1" -print -quit 2>/dev/null)" ]; }
for i in 0 1 2; do
    id=${ids[i]}
    # The file "fresh" says that the snapshot was made. Whoever deletes it later wants that.
    if [ "${ready[i]}" = no ] || [ -e "$dir/fresh-$id" ]; then continue; fi
    if ! has_fresh "$id"; then
        if [ "$(state_of "$id")" != stopped ] || started_later "$id"; then
            note "${names[i]} (machine $id) has no snapshot \"fresh\": an earlier start of this script was interrupted, and the machine ran since."
            continue
        fi
        step "${names[i]} (machine $id)"
        work "Snapshot \"fresh\", which is still missing" qm snapshot "$id" fresh --description "After the first start"
    fi
    [ "$dry" = yes ] || : >"$dir/fresh-$id"
done

# ---- one machine after the other -------------------------------------------

for i in "${missing[@]}"; do
    id=${ids[i]}
    step "${names[i]} (machine $id)"
    if [ -n "$(state_of "$id")" ]; then
        only_ours "$i"
        [ "$(state_of "$id")" = stopped ] || work "Stopping what was not finished" qm stop "$id"
        only_ours "$i"
        work "Removing what was not finished" qm destroy "$id" --purge 1 --destroy-unreferenced-disks 1
    fi
    rm -f "$dir/key-$id" "$dir/fresh-$id" # of a machine that somebody has removed
    get_image "$i"
    find_storage "$storage" "$((disk[i] + 4))" || fail "The storage got too full in the meantime."
    mac0=$(new_mac)
    mac1=$(new_mac)
    seed=$dir/seed-${names[i]}.iso
    [ "$dry" = yes ] || make_seed "$i" "$mac0" "$mac1"
    if [ "$i" -eq 0 ]; then
        cards=(--net0 "virtio=$mac0,bridge=$home_bridge${vlan:+,tag=$vlan}$wall" --net1 "virtio=$mac1,bridge=$bridge")
    else
        cards=(--net0 "virtio=$mac0,bridge=$bridge")
    fi
    work "Making the machine" qm create "$id" --name "${names[i]}" --tags provaset-lab \
        --description "$mark $lab_id. ${systems[i]}. Key ${fingerprint#SHA256:}. Made by create-lab.sh. bash $dir/remove-lab.sh removes the lab" \
        --ostype l26 --cpu x86-64-v2-AES --cores "${cores[i]}" --cpuunits 50 --memory "${memory[i]}" --balloon "${least[i]}" \
        --onboot 0 --scsihw virtio-scsi-pci --serial0 socket "${cards[@]}"
    work "Copying the system to $storage" nice -n 10 qm set "$id" --scsi0 "$storage:0,import-from=$image,discard=on,backup=0$format"
    work "Giving it a disk of ${disk[i]} GB" qm disk resize "$id" scsi0 "${disk[i]}G"
    work "Adding its first settings" qm set "$id" --scsi1 "$storage:0,import-from=$seed,backup=0$format" --boot order=scsi0
    start_machine "$i" || fail "Not enough memory: less than $(gb "$keep_mb") GB would stay available for your other machines."
    say "  The first start takes some minutes. The machine sets itself up and switches itself off."
    if ! hear "$i" stopped; then
        fail "${names[i]} did not finish its first start." "Its last words:" "$(plain <"$heard" | grep -v '^ *$' | tail -n 8 | cut -c1-160)" "Send this text back, please."
    fi
    if [ "$dry" = no ]; then
        value=$(heard_value 'key (ED25519)')
        [[ $value =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || fail "${names[i]} did not tell its host key." "Send this text back, please."
        printf '%s\n' "$value" >"$dir/key-$id"
        rm -f "$heard" "$image" "$seed"
    fi
    work "Snapshot \"fresh\"" qm snapshot "$id" fresh --description "After the first start"
    [ "$dry" = yes ] || : >"$dir/fresh-$id"
done

# ---- start them, one after the other ---------------------------------------

step "Starting the lab"
address=
off=()
wanted=yes
if [ "${#missing[@]}" -eq 0 ]; then
    show_machines
    for i in 0 1 2; do
        [ "$(state_of "${ids[i]}")" = running ] || { ask "Start the machines that are stopped?" || wanted=no; break; }
    done
fi
for i in 0 1 2; do
    if [ "$(state_of "${ids[i]}")" = running ]; then
        say "  ${names[i]} runs already"
        ends_first "$i"
        [ "$i" -eq 0 ] || continue # only provaset-lab has an address that can change
        listen 0
    elif [ "$wanted" = no ]; then
        off+=("${names[i]}")
        continue
    elif ! start_machine "$i"; then
        off+=("${names[i]}")
        note "${names[i]} stays off: less than $(gb "$keep_mb") GB of memory would stay available."
        continue
    fi
    if ! hear "$i"; then note "${names[i]} runs and has not answered in $minutes minutes."; continue; fi
    if [ "$i" -eq 0 ] && [ "$dry" = no ]; then address=$(heard_value address); address=${address%/*}; fi
    rm -f "${heard:-}"
done
if [ "$dry" = yes ]; then
    say ""
    say "Dry run finished. Nothing was changed."
    exit 0
fi
finished=yes

if [ -z "$address" ] && [ "$wanted" = yes ]; then
    note "provaset-lab got no address. Does a router give out addresses in $home_bridge${vlan:+, VLAN $vlan}?"
    say "      Wait a minute and start this script again: it only looks. When it stays like this,"
    say "      send the lines back and say so: you then get a block with a fixed address."
fi
case $address in "$net".*) note "Your own network uses the addresses of the lab. Send this text back before anybody goes on." ;; esac

addresses[0]=${address:-no address}
{
    for i in 0 1 2; do printf '%-20s %-15s host key %s\n' "${names[i]}" "${addresses[i]}" "$(cat "$dir/key-${ids[i]}" 2>/dev/null || echo unknown)"; done
    say "machines ${ids[*]}, networks $home_bridge${vlan:+ VLAN $vlan} like $like, and $bridge with $net.0/24"
    say "login key $fingerprint"
    [ "${#off[@]}" -eq 0 ] || say "switched off: ${off[*]}"
} >"$dir/result"
step "Finished"
say "  Memory available now: $(gb "$(available_mb)") GB."
say "  To remove everything later, type: bash $dir/remove-lab.sh"
say ""
say "Send back these lines. Nothing in them is secret:"
say "------------------------------------------------------------"
cat "$dir/result"
say "------------------------------------------------------------"
exit 0

}
