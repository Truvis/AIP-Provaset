#!/bin/sh
# Prepares a Linux machine so that Provaset can scan it over SSH.
#
# Copy this one file to the machine and start it there. It needs nothing else:
#
#   sudo sh prepare-target.sh --key 'ssh-ed25519 AAAA...'
#   sudo sh prepare-target.sh --undo
#
# On the machine with the scanner, scripts/scan-ssh.sh --show-key prints the
# first line with the right key in it.
#
# What it does, after a question:
#   - creates the account "provaset" without a password. It cannot use sudo and
#     has no right that other plain accounts do not have
#   - installs the public key with the option "restrict": the key can start
#     commands and nothing else, no terminal and no forwarding of connections
#   - gives the home directory of the account to root, so that the account
#     cannot change its own key
# It does not touch the settings of the SSH server and installs no package. At
# the end it prints the fingerprints that scan-ssh.sh asks you to compare.
#
#   --key TEXT        the public key, in quotes
#   --key-file FILE   the public key from a file
#   --from ADDRESS    accept the key only from this address or network, for
#                     example 192.168.56.10 (recommended)
#   --user NAME       another name for the account (default: provaset)
#   --undo            remove the account and its key again
#   --yes             answer yes to the question
#   --dry-run         change nothing and show what would happen
#   --help            this text
#
# It can be run again, for example with a new key: the new key replaces the old.
#
# Exit code 0: done. 2: something failed or the answer was no.
set -eu

name=$(basename -- "$0")
mark='Provaset scan account'
user=provaset
key=
from=
undo=no
yes=no
dry=no

say() { printf '%s\n' "$*"; }
fail() { printf '\nSTOPPED: %s\n' "$1" >&2; shift; for line in "$@"; do printf '  %s\n' "$line" >&2; done; exit 2; }
usage_error() { printf '%s: %s\nTry: sh %s --help\n' "$name" "$1" "$name" >&2; exit 2; }
value() { [ "$2" -ge 2 ] || usage_error "$1 needs a value"; }
run() {
    if [ "$dry" = yes ]; then printf '  would run: %s\n' "$*"; else printf '  $ %s\n' "$*"; "$@"; fi
}
ask() {
    if [ "$yes" = yes ]; then return 0; fi
    if [ "$dry" = yes ]; then say "$1 [y/N] (dry run: goes on as if the answer were yes)"; return 0; fi
    [ -t 0 ] || fail "This step needs an answer, and nobody can type one here." "Start the script in a terminal, or read --help for --yes."
    printf '%s [y/N] ' "$1"
    answer=
    IFS= read -r answer || true
    case $answer in y | Y | yes | Yes | YES) return 0 ;; *) return 1 ;; esac
}

while [ "$#" -gt 0 ]; do
    case $1 in
        --key) value "$1" "$#"; key=$2; shift ;;
        --key-file) value "$1" "$#"; [ -r "$2" ] || fail "The file $2 cannot be read."; key=$(cat -- "$2"); shift ;;
        --from) value "$1" "$#"; from=$2; shift ;;
        --user) value "$1" "$#"; user=$2; shift ;;
        --undo) undo=yes ;;
        --yes) yes=yes ;;
        --dry-run) dry=yes ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done

case $user in '' | [!a-z_]* | *[!a-z0-9_-]*) usage_error "an account name has small letters, digits, _ and - only: $user" ;; esac
[ "${#user}" -le 32 ] || usage_error "the account name is too long"
case $from in *[!A-Za-z0-9.:/]*) usage_error "--from takes one address or network, for example 192.168.56.10 or 192.168.56.0/24" ;; esac
[ "$(id -u)" -eq 0 ] || [ "$dry" = yes ] || fail "This script changes accounts and needs administrator rights." "Start it with: sudo sh $name ..."

# Without the name it would remove another account, and this one could still log in.
take_back="sudo sh $name --undo"
[ "$user" = provaset ] || take_back="$take_back --user $user"

home=/home/$user
entry=$(grep "^$user:" /etc/passwd || true)
ours=no
if [ -n "$entry" ]; then
    # Only an account that carries the mark of this script is ever changed.
    if [ "$(printf '%s' "$entry" | cut -d: -f5)" = "$mark" ] && [ "$(printf '%s' "$entry" | cut -d: -f6)" = "$home" ]; then ours=yes; fi
fi

# ---- --undo ------------------------------------------------------------------

if [ "$undo" = yes ]; then
    if [ -z "$entry" ]; then say "There is no account \"$user\". Nothing to do."; exit 0; fi
    [ "$ours" = yes ] || fail "The account \"$user\" was not made by this script. It is left alone."
    ask "Remove the account \"$user\" and its key from this machine?" || fail "Nothing was changed."
    remover=deluser
    ! command -v userdel >/dev/null 2>&1 || remover=userdel
    # A login leaves a helper of systemd behind for some seconds.
    tries=1
    until run "$remover" "$user"; do
        [ "$tries" -lt 5 ] || fail "The account could not be removed. Is a scan running? Try again when it is done."
        say "  Still in use. Trying again in 5 seconds."
        tries=$((tries + 1))
        sleep 5
    done
    # Only what this script put there. Anything else stays and is named.
    [ ! -e "$home/.ssh/authorized_keys" ] || run rm -f -- "$home/.ssh/authorized_keys"
    for directory in "$home/.ssh" "$home"; do
        if [ -d "$directory" ] && ! run rmdir -- "$directory"; then say "  $directory is not empty and was left there."; fi
    done
    say ""
    if [ "$dry" = yes ]; then say "Dry run finished. Nothing was changed."; else say "Done. The scanner can no longer log in here."; fi
    exit 0
fi

# ---- the key -------------------------------------------------------------------

[ -n "$key" ] || usage_error "the public key is missing. Give it with --key or --key-file"
case $key in
    *"PRIVATE KEY"*) fail "This is a private key. It must never leave the machine with the scanner." "Give the public key: the file that ends in .pub" ;;
esac
[ "$(printf '%s\n' "$key" | wc -l)" -eq 1 ] || fail "The public key must be one line."
key_type=$(printf '%s' "$key" | awk '{print $1}')
key_data=$(printf '%s' "$key" | awk '{print $2}')
case $key_type in
    ssh-ed25519 | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp384 | ecdsa-sha2-nistp521 | ssh-rsa) ;;
    *) fail "This is not a public key that starts with a type such as ssh-ed25519." "Was the whole line copied, with the quotes around it?" ;;
esac
case $key_data in
    '' | *[!A-Za-z0-9+/=]*) fail "The public key is damaged: its second part has a character that does not belong there." ;;
esac
[ "${#key_data}" -ge 64 ] || fail "The public key is cut off. Was the whole line copied?"
if command -v ssh-keygen >/dev/null 2>&1; then
    test_file=$(mktemp)
    printf '%s %s\n' "$key_type" "$key_data" >"$test_file"
    if ! fingerprint=$(ssh-keygen -l -f "$test_file" 2>/dev/null); then rm -f -- "$test_file"; fail "The public key is damaged. Was the whole line copied?"; fi
    rm -f -- "$test_file"
    say "Key of the scanner: $(printf '%s' "$fingerprint" | cut -d' ' -f2)"
fi
options=restrict
[ -z "$from" ] || options="restrict,from=\"$from\""

# ---- the account ---------------------------------------------------------------

if [ -n "$entry" ] && [ "$ours" = no ]; then
    fail "There is an account \"$user\" that this script did not make. It is left alone." "Choose another name with --user, and give the same name to scan-ssh.sh."
fi
if [ "$ours" = no ] && [ -e "$home" ]; then fail "$home exists already and belongs to no account of this script." "Choose another name with --user."; fi
for path in "$home" "$home/.ssh" "$home/.ssh/authorized_keys"; do
    [ ! -L "$path" ] || fail "$path is a link. That is not from this script, so nothing was changed."
done
if [ "$ours" = yes ]; then
    question="The account \"$user\" is there. Replace its key?"
else
    question="Create the account \"$user\" without a password and let this key log in?"
fi
ask "$question" || fail "Nothing was changed."

if [ "$ours" = no ]; then
    if command -v useradd >/dev/null 2>&1; then
        run useradd --system --no-create-home --home-dir "$home" --shell /bin/sh --comment "$mark" "$user"
    else
        run adduser -S -D -H -h "$home" -s /bin/sh -g "$mark" "$user"
    fi
fi
# A star is no password that anybody can type. The usual "!" would lock the
# account, and some SSH servers then refuse a key as well.
if command -v usermod >/dev/null 2>&1; then
    run usermod --password '*' "$user"
elif [ "$dry" = yes ]; then
    say "  would set the password field of $user to *"
else
    printf '%s:*\n' "$user" | chpasswd -e 2>/dev/null
fi

run mkdir -p -- "$home/.ssh"
if [ "$dry" = yes ]; then
    say "  would write: $home/.ssh/authorized_keys with the options $options"
else
    printf '%s %s %s provaset-scan\n' "$options" "$key_type" "$key_data" >"$home/.ssh/authorized_keys.new"
    mv -f -- "$home/.ssh/authorized_keys.new" "$home/.ssh/authorized_keys"
fi
run chown -R 0:0 -- "$home"
run chmod 0755 -- "$home" "$home/.ssh"
run chmod 0644 -- "$home/.ssh/authorized_keys"
if command -v restorecon >/dev/null 2>&1; then run restorecon -R "$home"; fi

if [ "$dry" = yes ]; then
    say ""
    say "Dry run finished. Nothing was changed. What it does can be taken back: $take_back"
    exit 0
fi

# ---- would the SSH server accept it? --------------------------------------------

say ""
sshd=$(command -v sshd || true)
[ -n "$sshd" ] || [ ! -x /usr/sbin/sshd ] || sshd=/usr/sbin/sshd
if [ -z "$sshd" ]; then
    say "NOTE: there is no SSH server on this machine. Install the package openssh-server."
elif settings=$("$sshd" -T -C "user=$user,host=scanner,addr=${from%%/*}" 2>/dev/null || "$sshd" -T 2>/dev/null); then
    setting() { printf '%s\n' "$settings" | sed -n "s/^$1 //p"; }
    [ "$(setting pubkeyauthentication)" = yes ] || say "NOTE: the SSH server does not accept keys (PubkeyAuthentication). The scan will be refused."
    case " $(setting authorizedkeysfile) " in *" .ssh/authorized_keys "* | *" %h/.ssh/authorized_keys "*) ;; *) say "NOTE: the SSH server reads keys from another place: $(setting authorizedkeysfile)" ;; esac
    for limit in allowusers allowgroups denyusers denygroups; do
        [ -z "$(setting "$limit")" ] || say "NOTE: the SSH server limits who may log in ($limit). The account \"$user\" has to fit that rule."
    done
fi

say "Done. This machine can be scanned as \"$user\"."
say ""
say "Its host key has these fingerprints. scan-ssh.sh shows one of them. Compare it:"
shown=no
for file in /etc/ssh/ssh_host_*_key.pub; do
    if [ -r "$file" ] && command -v ssh-keygen >/dev/null 2>&1; then ssh-keygen -l -f "$file" | awk '{print "  " $2 "  " $NF}'; shown=yes; fi
done
[ "$shown" = yes ] || say "  (none found: is the SSH server installed?)"
if addresses=$(hostname -I 2>/dev/null); then say "Its addresses: $addresses"; fi
say ""
say "To take all of this back: $take_back"
