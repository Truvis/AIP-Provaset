#!/bin/sh
# Prints the block that the owner of a Proxmox VE server pastes into the shell
# of its web page: create-lab.sh and remove-lab.sh, a checksum of both, and the
# call with the public key of the lab.
#
#   scripts/proxmox/make-paste.sh --key-file lab.pub --like NUMBER > block.txt
#
#   --key-file FILE   the public key of the lab (ssh-ed25519, ends in .pub).
#                     Without it the block has PROVASET_LAB_PUBLIC_KEY in the
#                     place of the key, and somebody has to put the key there
#   --like NUMBER     a virtual machine in the network that you reach, or that
#                     the agent works from. Without it the script on the server
#                     shows a list and asks
#   --address A/N --gateway G
#                     a fixed address for "provaset-lab", when no router gives
#                     out addresses
#   --dry-run         the block only shows what would happen on the server
#   --help            this text
#
# Every line of the two scripts has a "# " in front of it, and the server takes
# it off again. So when the beginning of the paste gets lost, the rest is a lot
# of comments and not a lot of commands.
#
# The comment at the end of the key is left out, because it often has a name in
# it. Do not commit the block: the number and the key belong to one server.
#
# Exit code 0: printed. 2: something is wrong with the key or an option.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
fail() { printf 'make-paste.sh: %s\n' "$1" >&2; exit 2; }

key_file=
key=PROVASET_LAB_PUBLIC_KEY
like=
address=
gateway=
dry=
while [ "$#" -gt 0 ]; do
    case $1 in
        --key-file) [ "$#" -ge 2 ] || fail "$1 needs a value"; key_file=$2; shift ;;
        --like) [ "$#" -ge 2 ] || fail "$1 needs a value"; like=$2; shift ;;
        --address) [ "$#" -ge 2 ] || fail "$1 needs a value"; address=$2; shift ;;
        --gateway) [ "$#" -ge 2 ] || fail "$1 needs a value"; gateway=$2; shift ;;
        --dry-run) dry=' --dry-run' ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) fail "unknown option $1, try --help" ;;
    esac
    shift
done
case $like in *[!0-9]*) fail "--like takes a number" ;; esac
case $address$gateway in *[!0-9./]*) fail "--address and --gateway take numbers, for example 192.0.2.50/24 and 192.0.2.1" ;; esac
[ -n "$address" ] && [ -n "$gateway" ] || [ -z "$address$gateway" ] || fail "--address and --gateway belong together"
if [ -n "$key_file" ]; then
    [ -r "$key_file" ] || fail "the file $key_file cannot be read"
    ! grep -q 'PRIVATE KEY' "$key_file" || fail "this is the private key. It must not leave its machine. Take the file that ends in .pub"
    [ "$(grep -c . "$key_file")" -eq 1 ] || fail "the file must hold one public key"
    key=$(awk '{print $1 " " $2}' "$key_file")
    printf '%s\n' "$key" | grep -Eqx 'ssh-ed25519 [A-Za-z0-9+/]{68}' || fail "this is not a public key of the type ssh-ed25519"
fi

lab=/root/provaset-lab
echo "mkdir -p -m 700 $lab"
for name in create-lab.sh remove-lab.sh; do
    printf "sed 's/^# \\\\{0,1\\\\}//' > %s/%s.new <<'END_OF_FILE'\n" "$lab" "$name"
    sed 's/^/# /; s/ *$//' "$here/$name"
    echo END_OF_FILE
done
# New files, and moved over the old ones only when they are complete: a script
# that runs in another window keeps its own.
echo "if (cd $lab && sha256sum --quiet -c - &&"
echo "    mv -f create-lab.sh.new create-lab.sh && mv -f remove-lab.sh.new remove-lab.sh) <<'END_OF_FILE'"
(cd "$here" && sha256sum create-lab.sh remove-lab.sh) | sed 's/$/.new/'
# The last line is the only one that the owner sees at the lower end of the
# screen before Enter. It is longer than the ones before it, so that it covers them.
cat <<END
END_OF_FILE
then bash $lab/create-lab.sh${like:+ --like $like}${address:+ --address $address --gateway $gateway}$dry \\
    --key '$key'
else echo "STOPPED: a part of the text got lost while pasting. Nothing was done. Paste it again."
fi
# The whole text has arrived. Now press Enter once. ####################################################################
END
