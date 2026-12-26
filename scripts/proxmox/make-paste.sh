#!/bin/sh
# Prints the block that the owner of a Proxmox VE server pastes into the shell
# of its web page. It holds create-lab.sh and remove-lab.sh with the public key
# of the lab in them, a checksum of both, and the call.
#
#   scripts/proxmox/make-paste.sh --key-file lab.pub --like NUMBER > block.txt
#
#   --key-file FILE   the public key of the lab (ssh-ed25519, ends in .pub)
#   --like NUMBER     the virtual machine that the agent works from. Without
#                     it the script on the server shows a list and asks
#   --dry-run         the block only shows what would happen on the server
#   --help            this text
#
# The comment at the end of the key is left out, because it often has a name in
# it. Do not commit the block: the number and the key belong to one server.
#
# Exit code 0: printed. 2: something is wrong with the key or an option.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
fail() { printf 'make-paste.sh: %s\n' "$1" >&2; exit 2; }

key_file=
like=
options=
while [ "$#" -gt 0 ]; do
    case $1 in
        --key-file) [ "$#" -ge 2 ] || fail "$1 needs a value"; key_file=$2; shift ;;
        --like) [ "$#" -ge 2 ] || fail "$1 needs a value"; like=$2; shift ;;
        --dry-run) options=' --dry-run' ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) fail "unknown option $1, try --help" ;;
    esac
    shift
done
[ -n "$key_file" ] || fail "--key-file is missing, try --help"
[ -r "$key_file" ] || fail "the file $key_file cannot be read"
case $like in *[!0-9]*) fail "--like takes a number" ;; ?*) options=" --like $like$options" ;; esac
! grep -q 'PRIVATE KEY' "$key_file" || fail "this is the private key. It must not leave its machine. Take the file that ends in .pub"
[ "$(grep -c . "$key_file")" -eq 1 ] || fail "the file must hold one public key"
key=$(awk '{print $1 " " $2}' "$key_file")
printf '%s\n' "$key" | grep -Eqx 'ssh-ed25519 [A-Za-z0-9+/]{68}' || fail "this is not a public key of the type ssh-ed25519"

new=$(mktemp -d)
trap 'rm -rf -- "$new"' EXIT
sed "s|^key='ssh-ed25519 .*'\$|key='$key'|" "$here/create-lab.sh" >"$new/create-lab.sh"
cp "$here/remove-lab.sh" "$new/remove-lab.sh"
[ "$(grep -cF "key='$key'" "$new/create-lab.sh")" -eq 1 ] || fail "the line for the key was not found in create-lab.sh"

lab=/root/provaset-lab
echo "mkdir -p -m 700 $lab"
for name in create-lab.sh remove-lab.sh; do
    ! grep -q '^END_OF_FILE$' "$new/$name" || fail "$name holds the line that ends a file"
    printf "cat > %s/%s <<'END_OF_FILE'\n" "$lab" "$name"
    cat "$new/$name"
    echo END_OF_FILE
done
sums=$(cd "$new" && sha256sum create-lab.sh remove-lab.sh)
cat <<END
if (cd $lab && sha256sum --quiet -c -) <<'END_OF_FILE'
$sums
END_OF_FILE
then bash $lab/create-lab.sh$options
else echo "STOPPED: a part of the text got lost while pasting. Nothing was done. Paste it again."
fi
END
