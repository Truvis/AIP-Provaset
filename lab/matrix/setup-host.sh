#!/bin/bash
# Prepares a virtual machine with Ubuntu 24.04 for the matrix lab: Incus from
# the archive of Ubuntu, a storage pool, a network without a way out and a
# project of its own. lab/matrix/README.md explains it.
#
#   sudo bash lab/matrix/setup-host.sh --dry-run    show what would happen
#   sudo bash lab/matrix/setup-host.sh              do it, after a question
#   sudo bash lab/matrix/setup-host.sh --undo       take it all back
#
#   --size GB    size of the storage pool. It is one file that grows up to this
#                size. Normal: half of the free disk, at least 8 and at most 40
#   --yes        answer yes to the question
#   --help       this text
#
# It can be started again: what is there stays. It never touches containers,
# networks or storage of Incus that are not its own.
#
# Exit code 0: done. 2: it stopped, and the text says why.
set -euo pipefail

project=provaset-matrix
bridge=pvmx0
address=10.77.1.1/24
# dnsmasq-base and apparmor are only recommended by the package incus, and without the first one it makes no bridge.
packages=(incus incus-client dnsmasq-base apparmor btrfs-progs nftables debootstrap debian-archive-keyring ubuntu-keyring python3 python3-yaml openssh-client xz-utils)
rules=/etc/provaset-matrix.nft
unit=/etc/systemd/system/provaset-matrix-firewall.service
mark='# Made by lab/matrix/setup-host.sh of Provaset. "--undo" removes it.'

size='' dry=no undo=no yes=no
say() { printf '%s\n' "$*"; }
fail() { printf '\nSTOPPED: %s\n' "$1" >&2; shift; for line in "$@"; do printf '  %s\n' "$line" >&2; done; exit 2; }
work() {
    if [ "$dry" = yes ]; then printf '  would run:'; printf ' %q' "$@"; printf '\n'; return 0; fi
    printf '  $ %s\n' "$*"
    "$@"
}
write() { # file, text
    if [ "$dry" = yes ]; then say "  would write: $1"; return 0; fi
    printf '%s\n' "$2" >"$1.new"
    chmod 0644 "$1.new"
    mv -f "$1.new" "$1"
    say "  wrote $1"
}
ask() {
    if [ "$yes" = yes ]; then return 0; fi
    if [ "$dry" = yes ]; then say "$1 (dry run: goes on as if the answer were yes)"; return 0; fi
    [ -t 0 ] || fail "This needs an answer, and nobody can type one here." "Start it in a terminal, or read --help for --yes."
    local answer=
    read -r -p "$1 [y/N] " answer || true
    case $answer in y | Y | yes | Yes | YES) return 0 ;; *) return 1 ;; esac
}
while [ "$#" -gt 0 ]; do
    case $1 in
        --size) [ "$#" -ge 2 ] || fail "--size needs a number"; size=$2; shift ;;
        --dry-run) dry=yes ;;
        --undo) undo=yes ;;
        --yes) yes=yes ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) fail "unknown option $1" "Try: bash $0 --help" ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || fail "This changes the machine and needs administrator rights." "Start it with: sudo bash $0"
command -v pveversion >/dev/null && fail "This is the Proxmox server itself." "The lab belongs into a virtual machine on it."
command -v apt-get >/dev/null || fail "This was made for Ubuntu 24.04 and needs apt."
has_device() { grep -q "^$1:" <<<"$(incus profile device show --project "$project" default)"; }
there() { command -v incus >/dev/null && incus "$@" >/dev/null 2>&1; }

if [ "$undo" = yes ]; then
    say "This removes the project $project with every container in it, the network $bridge, the storage pool and the firewall rules."
    say "The package incus and everything else in Incus stay."
    ask "Remove it?" || fail "Nothing was changed."
    if there project show "$project"; then
        for name in $(incus list --project "$project" --format csv --columns n); do work incus delete --project "$project" --force "$name"; done
        for print in $(incus image list --project "$project" --format csv --columns f); do work incus image delete --project "$project" "$print"; done
        # The profile "default" of a project cannot be deleted. It goes with the project when it uses nothing.
        for device in root eth0; do incus profile device remove --project "$project" default "$device" >/dev/null 2>&1 || true; done
        work incus project delete "$project"
    fi
    if there network show "$bridge"; then work incus network delete "$bridge"; fi
    if there storage show "$project"; then work incus storage delete "$project"; fi
    if [ -e "$unit" ]; then
        work systemctl disable --now provaset-matrix-firewall.service
        work rm -f "$unit" "$rules"
        work systemctl daemon-reload
    fi
    say "Done. The results in the directory of the lab stay."
    exit 0
fi

# ---- what is here ------------------------------------------------------------

# shellcheck source=/dev/null
. /etc/os-release
[ "${ID:-}-${VERSION_ID:-}" = ubuntu-24.04 ] || say "NOTE: this was tried on Ubuntu 24.04. Here is: ${PRETTY_NAME:-something else}"
memory=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
free_gb=$(df -Pk /var/lib | awk 'NR == 2 {print int($4 / 1048576)}')
if [ -z "$size" ]; then
    size=$((free_gb / 2))
    [ "$size" -le 40 ] || size=40
    [ "$size" -ge 8 ] || size=8
fi
[[ $size =~ ^[1-9][0-9]*$ ]] || fail "--size takes a number of gigabytes"
if ! there storage show "$project"; then
    # PROVASET_MATRIX_ANY_DISK is for the tests, where the pool stays nearly empty.
    [ "$size" -lt "$free_gb" ] || [ "${PROVASET_MATRIX_ANY_DISK:-}" = yes ] || fail "A pool of $size GB does not fit: $free_gb GB of disk are free." "Give a smaller one with --size."
fi
net=${address%.*}
if [ ! -e "/sys/class/net/$bridge" ] && grep -qF "$net." <<<"$(ip -4 route)"; then
    fail "The addresses $net.0/24 are in use on this machine already." "$(ip -4 route | grep -F "$net.")"
fi

say "This machine: ${PRETTY_NAME:-unknown}, $memory MB memory, $free_gb GB of disk free"
[ "$memory" -ge 2800 ] || say "NOTE: 3 to 4 GB of memory are meant. With less, fewer containers run at the same time."
say ""
say "What will be made:"
say "  packages     ${packages[*]}"
say "  storage      the pool $project: one file with btrfs, up to $size GB, compressed"
say "  network      the bridge $bridge, $address. No NAT, no routing, no DHCP, no names. It has no network card in it"
say "  firewall     nothing goes from $bridge to another network or back, and no container opens a connection to this machine"
say "  project      $project in Incus. Everything of the lab is in it, and nothing else is ever touched"
[ -z "${SUDO_USER:-}" ] || say "  account      $SUDO_USER may use Incus from the next login on. That is as much as administrator rights on this machine"
ask "Do this?" || fail "Nothing was changed."

# ---- do it ---------------------------------------------------------------------

missing=()
for name in "${packages[@]}"; do [[ $(dpkg-query -W -f '${Status}' "$name" 2>/dev/null) == "install ok"* ]] || missing+=("$name"); done
if [ "${#missing[@]}" -gt 0 ]; then
    work apt-get update -q
    work env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${missing[@]}"
fi

# The rules stand in a table of their own, before those of Incus and Docker.
# Docker switches forwarding on for the whole machine, so the rule for it is
# written down here and does not rest on the setting of the bridge.
write "$rules" "$mark
table inet provaset_matrix
delete table inet provaset_matrix
table inet provaset_matrix {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname \"$bridge\" ct state established,related accept
        iifname \"$bridge\" drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname \"$bridge\" drop
        oifname \"$bridge\" drop
    }
}"
write "$unit" "$mark
[Unit]
Description=The containers of the matrix lab have no way out
Before=incus.service network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $rules
ExecStop=/usr/sbin/nft delete table inet provaset_matrix
[Install]
WantedBy=multi-user.target"
work systemctl daemon-reload
work systemctl enable --now provaset-matrix-firewall.service
work systemctl restart provaset-matrix-firewall.service

work incus admin waitready --timeout 120
there storage show "$project" || work incus storage create "$project" btrfs "size=${size}GiB" "btrfs.mount_options=user_subvol_rm_allowed,compress=zstd:1"
there network show "$bridge" || work incus network create "$bridge" "ipv4.address=$address" ipv4.nat=false ipv4.routing=false ipv4.dhcp=false ipv6.address=none dns.mode=none
there project show "$project" || work incus project create "$project" -c features.images=true -c features.profiles=true
if [ "$dry" = yes ] || ! has_device root; then
    work incus profile device add --project "$project" default root disk path=/ "pool=$project"
fi
if [ "$dry" = yes ] || ! has_device eth0; then
    # A container reaches this machine and no other container.
    work incus profile device add --project "$project" default eth0 nic name=eth0 "network=$bridge" security.port_isolation=true
fi
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && ! grep -qw incus-admin <<<"$(id -nG "$SUDO_USER")"; then
    work usermod -aG incus-admin "$SUDO_USER"
    say "NOTE: log out and in again, so that $SUDO_USER may use Incus."
fi
say ""
say "Ready. Go on with: python3 lab/matrix check"
