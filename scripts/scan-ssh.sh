#!/bin/sh
# Scans another Linux machine over SSH, or a Windows machine.
#
#   scripts/scan-ssh.sh 192.168.56.11
#   scripts/scan-ssh.sh --user provaset --port 2222 server1.example.internal
#   scripts/scan-ssh.sh --windows 192.168.56.21
#
# Prepare the other machine once with scripts/prepare-target.sh. This command
# shows the line to type there:
#
#   scripts/scan-ssh.sh --show-key
#
# A Windows machine is prepared with scripts/windows/Prepare-ProvasetTarget.ps1.
# This shows the lines for it:
#
#   scripts/scan-ssh.sh --windows --show-key
#
# The first time, the script fetches the host key of the machine, which is its
# identity, and shows the fingerprint. Compare it with the one that
# prepare-target.sh printed on the machine itself. Only when you say that both
# are the same does the scanner log in. After that every scan checks the key.
#
#   --windows            the other machine is a Windows machine
#   --user NAME          account on the other machine (default: provaset)
#   --port NUMBER        SSH port (default: 22)
#   --fingerprint TEXT   the expected fingerprint (SHA256:...). It is compared
#                        in place of the question
#   --forget             remove the stored host key of the machine, for example
#                        after it was installed again. Asks first, scans nothing
#   --facts              also store everything that the scanner read from the
#                        machine. Use it when a result is wrong: the file shows
#                        why. It lists all installed programs, open ports and
#                        some settings
#   --show-key           show how to prepare a machine, scan nothing
#   --help               this text
#
# Scan only machines that you own or are allowed to scan.
#
# Exit code 0: nothing exposed was found. 1: at least one finding needs work.
# 2: the scan failed, for example because the machine is off, the login was
# refused or the host key changed. 3: the detection content failed its check.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

user=provaset
port=22
host=
expected=
action=scan
facts=no
scheme=ssh
while [ "$#" -gt 0 ]; do
    case $1 in
        --user) option_value "$1" "$#"; user=$2; shift ;;
        --port) option_value "$1" "$#"; port=$2; shift ;;
        --fingerprint) option_value "$1" "$#"; expected=$2; shift ;;
        --forget) action=forget ;;
        --facts) facts=yes ;;
        --windows) scheme=ssh+windows ;;
        --show-key) action=show ;;
        -h | --help) help; exit 0 ;;
        -*) usage_error "unknown option $1" ;;
        *) [ -z "$host" ] || usage_error "one machine at a time, please"; host=$1 ;;
    esac
    shift
done
refuse_sudo

known=$DATA_DIR/ssh/known_hosts
if [ "$action" = show ]; then
    data_path_ok
    [ -s "$DATA_DIR/ssh/id_ed25519.pub" ] || fail "There is no SSH key yet." "Run scripts/install.sh first."
    if [ "$scheme" = ssh+windows ]; then
        script=Prepare-ProvasetTarget.ps1
        folder="C:\\Program Files\\ProvasetSetup"
        say "Copy scripts/windows/$script to the Windows machine, into the downloads of your account."
        say "There click Start, type powershell, choose \"Run as administrator\", and paste these lines one by one."
        say "The first one copies the file to a place where only administrators can change it. The second one"
        say "says True when nobody has changed the file:"
        say ""
        say "  mkdir '$folder' -Force | Out-Null; Copy-Item \"\$HOME\\Downloads\\$script\" '$folder'"
        say "  (Get-FileHash '$folder\\$script').Hash -eq '$(sha256sum "$PROJECT_DIR/scripts/windows/$script" | cut -c1-64 | tr a-f A-F)'"
        say "  Unblock-File '$folder\\$script'"
        say "  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$folder\\$script' -Key '$(cut -d' ' -f1,2 "$DATA_DIR/ssh/id_ed25519.pub")' -From ADDRESS-OF-THE-SCANNER"
        say ""
        say "In the last line, put the address of this machine in the place of the capital letters. It has: $(hostname -I 2>/dev/null | plain || true)"
        say "When there are several: the one that begins like the address of the Windows machine, which ipconfig shows there."
        say "The key is the public half. It is no secret."
        exit 0
    fi
    say "Copy scripts/prepare-target.sh to the machine that you want to scan, for example with:"
    say "  scp scripts/prepare-target.sh YOUR-ACCOUNT@ADDRESS:"
    say "Then type this on that machine, in one line:"
    say "  sudo sh prepare-target.sh --key '$(cut -d' ' -f1,2 "$DATA_DIR/ssh/id_ed25519.pub")'"
    say "This is the public half of the key. It is no secret."
    exit 0
fi

[ -n "$host" ] || usage_error "the address of the machine is missing"
case $host in -* | *[!A-Za-z0-9._:-]*) usage_error "this is not an address or a name: $host" ;; esac
case $user in '' | -* | *[!A-Za-z0-9._-]*) usage_error "this is not an account name: $user" ;; esac
case $port in '' | *[!0-9]*) usage_error "the port must be a number: $port" ;; esac
{ [ "$port" -ge 1 ] && [ "$port" -le 65535 ]; } || usage_error "the port must be between 1 and 65535"
case $expected in '' | SHA256:*) ;; *) usage_error "a fingerprint starts with SHA256:" ;; esac

if [ "$port" -eq 22 ]; then entry=$host; else entry="[$host]:$port"; fi
case $host in *:*) address="[$host]" ;; *) address=$host ;; esac
if [ "$scheme" = ssh+windows ] && [ "$user" != provaset ]; then usage_error "on Windows the account is always provaset, because the set-up script makes no other"; fi
need_install

if [ "$action" = forget ]; then
    if ! ssh-keygen -F "$entry" -f "$known" >/dev/null; then
        say "There is no stored host key for $entry. Nothing to do."
        exit 0
    fi
    say "Stored for $entry:"
    ssh-keygen -l -F "$entry" -f "$known" | grep -v '^#' | plain | sed 's/^/  /'
    say "Remove it only when you know why the key changed, for example because the machine was installed again."
    ask "Remove the stored key?" || fail "The key was kept."
    ssh-keygen -R "$entry" -f "$known" >/dev/null 2>&1
    rm -f -- "$known.old"
    chmod 0600 "$known"
    give_to_scanner "$known"
    note_run "removed the stored host key of $entry"
    say "Removed. The next scan shows the new fingerprint and asks again."
    exit 0
fi
need_content

if ! ssh-keygen -F "$entry" -f "$known" >/dev/null; then
    step "Identity of $entry"
    new_temp
    ssh-keyscan -T 10 -p "$port" -t ed25519,ecdsa,rsa -- "$host" >"$TEMP_DIR/keys" 2>"$TEMP_DIR/messages" || true
    : >"$TEMP_DIR/key"
    for type in ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 ssh-rsa; do
        # Only one key is kept: the scanner asks for the type that it knows.
        awk -v type="$type" -v entry="$entry" '$2 == type && $3 ~ /^[A-Za-z0-9+\/=]+$/ {print entry, $2, $3; exit}' "$TEMP_DIR/keys" >"$TEMP_DIR/key"
        [ ! -s "$TEMP_DIR/key" ] || break
    done
    if [ ! -s "$TEMP_DIR/key" ]; then
        note_run "$entry did not answer"
        fail "No SSH server answered at $entry." "Is the machine on, is the address right, and is SSH installed there (package openssh-server, or on Windows Prepare-ProvasetTarget.ps1)?" "A firewall on the way can be the reason too."
    fi
    fingerprint=$(ssh-keygen -l -f "$TEMP_DIR/key" | awk '{print $2}')
    kind=$(awk '{print $2}' "$TEMP_DIR/key")
    say "The machine at $entry shows this $kind key:"
    say ""
    say "  $fingerprint"
    say ""
    if [ -n "$expected" ]; then
        [ "$expected" = "$fingerprint" ] || fail "This is not the fingerprint that you gave. Nothing was scanned." "expected: $expected"
        say "It is the fingerprint that you gave."
    else
        if [ "$scheme" = ssh+windows ]; then
            say "Compare it with the machine itself. Prepare-ProvasetTarget.ps1 printed it there at its end, and with -Check it prints it again."
        else
            say "Compare it with the machine itself. prepare-target.sh printed it there, and this command prints it again:"
            say "  for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f \$f; done"
        fi
        say "When they differ, another machine answers in its place. Say no then."
        ask "Is it the same?" || fail "Nothing was scanned, and the key was not stored."
    fi
    cat "$TEMP_DIR/key" >>"$known"
    note_run "stored the host key of $entry: $fingerprint"
    say "Stored. From now on every scan checks this key."
elif [ -n "$expected" ]; then
    ssh-keygen -l -F "$entry" -f "$known" | grep -qF -- "$expected" || fail "The stored key of $entry has another fingerprint than the one that you gave." "Nothing was scanned."
fi

begin_report "ssh-$host-$port"
step "Scan $user@$entry"
code=0
# The container shares the network of this machine, so that it reaches what
# this machine reaches. It opens connections and listens nowhere.
contained --network host --user "$(scanner_uid):$(scanner_gid)" \
    --mount "type=bind,source=$DATA_DIR/ssh/id_ed25519,target=/ssh/id_ed25519,readonly" \
    --mount "type=bind,source=$known,target=/ssh/known_hosts,readonly" \
    --mount "$(content_mount)" \
    "$SCANNER_IMAGE" scan --target "$scheme://$user@$address:$port" --ssh-key /ssh/id_ed25519 --known-hosts /ssh/known_hosts \
    --state /state --format json >"$REPORT" 2>"$REPORT_LOG" || code=$?

end_report "$code" "$user@$entry" || true
if [ "$code" -eq 2 ]; then
    say ""
    if grep -q 'does not match the known_hosts file' "$REPORT_LOG"; then
        say "THE HOST KEY CHANGED. Either the machine was installed again, or another machine answers in its place."
        say "The scanner did not log in. Find out why before you go on. When there is a good reason:"
        say "  scripts/scan-ssh.sh --port $port --forget $host"
    elif grep -q 'unable to authenticate' "$REPORT_LOG"; then
        say "The machine refused the login. Is the account \"$user\" there, with the key of this scanner?"
        if [ "$scheme" = ssh+windows ]; then
            say "On Windows the key works only from the address that was given with -From. This machine may have another one now."
            say "  scripts/scan-ssh.sh --windows --show-key"
        else
            say "  scripts/scan-ssh.sh --show-key"
        fi
    elif grep -q 'the greeting of a Windows machine' "$REPORT_LOG"; then
        say "This is a Windows machine. Scan it with --windows:"
        say "  scripts/scan-ssh.sh --windows --port $port $host"
    elif grep -q -e 'connection refused' -e 'i/o timeout' -e 'no route to host' -e 'network is unreachable' "$REPORT_LOG"; then
        say "The machine could not be reached. Is it on, and is the address right?"
    fi
fi
if [ "$facts" = yes ]; then
    step "Store what the scanner reads from $user@$entry"
    set --
    for file in "$DATA_DIR"/content/detections/*.json; do set -- "$@" "/detections/${file##*/}"; done
    if contained --network host --user "$(scanner_uid):$(scanner_gid)" \
        --mount "type=bind,source=$DATA_DIR/ssh/id_ed25519,target=/ssh/id_ed25519,readonly" \
        --mount "type=bind,source=$known,target=/ssh/known_hosts,readonly" \
        --mount "type=bind,source=$DATA_DIR/content/detections,target=/detections,readonly" \
        "$SCANNER_IMAGE" facts --target "$scheme://$user@$address:$port" --ssh-key /ssh/id_ed25519 --known-hosts /ssh/known_hosts \
        --without-values --for "$@" >"$DATA_DIR/reports/$REPORT_NAME.facts.json" 2>>"$REPORT_LOG"; then
        chmod 0600 "$DATA_DIR/reports/$REPORT_NAME.facts.json"
        say "Stored: $DATA_DIR/reports/$REPORT_NAME.facts.json"
    else
        rm -f -- "$DATA_DIR/reports/$REPORT_NAME.facts.json"
        say "Nothing could be read. The messages say why: $REPORT_LOG"
    fi
fi
exit "$code"
