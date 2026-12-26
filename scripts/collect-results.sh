#!/bin/sh
# Packs reports and messages into one file, to send back when something is wrong.
#
#   scripts/collect-results.sh
#   scripts/collect-results.sh --last 5 --note "step 4.3: no finding after the update"
#
#   --last N      take the newest N reports of the scan scripts (default: 20)
#   --note TEXT   one line in your own words: what you did and what was wrong
#   --yes         answer yes to the question
#   --help        this text
#
# In the file: the reports, the messages of the scanner, the output of
# check-machine.sh, the state of the detection content, and what this machine
# looks like: system, kernel, Docker, free space, failed services, open ports,
# and what the scanner itself reads here: which settings there are, and not their
# values. The last two are there to compare.
#
# Never in the file: private keys, the signing key, tokens, the list of known
# host keys, the data and the setup token of the console. Before the file is
# made, everything in it is searched for text that looks like a key or a
# token, and a file with such text is left out.
#
# THE REPORTS DESCRIBE YOUR MACHINES: names, addresses, installed programs and
# their flaws. Send the file only to somebody you trust with that, and not over
# a public place such as an issue in a public repository.
#
# Exit code 0: the file is there. 2: something failed or the answer was no.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

last=20
note=
while [ "$#" -gt 0 ]; do
    case $1 in
        --last) option_value "$1" "$#"; last=$2; shift ;;
        --note) option_value "$1" "$#"; note=$2; shift ;;
        --yes) ASSUME_YES=yes ;;
        -h | --help) help; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
    shift
done
case $last in '' | *[!0-9]*) usage_error "--last needs a number" ;; esac
refuse_sudo
data_path_ok
[ -e "$DATA_DIR/$DATA_MARK" ] || fail "There is no data directory $DATA_DIR yet, so there is nothing to collect."

new_temp
name=provaset-results-$(stamp)
out=$TEMP_DIR/$name
mkdir -p "$out/reports" "$out/logs" "$out/background-reports"

# keep writes the output of a command to a file. A command that fails leaves
# its message there.
keep() {
    file=$out/$1
    shift
    { "$@" 2>&1 || printf '(failed with exit code %s)\n' "$?"; } | plain >"$file"
}

step "Collect"
{
    say "Provaset results, $(date -u '+%Y-%m-%d %H:%M') UTC"
    say "Note: ${note:-none}"
    say "Revision: $(git -C "$PROJECT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
    say "Changed files in the project: $(git -C "$PROJECT_DIR" status --porcelain 2>/dev/null | wc -l)"
    say ""
    say "System:"
    uname -srmo
    grep -E '^(PRETTY_NAME|VERSION_ID|VERSION_CODENAME)=' /etc/os-release || true
    say "Started: $(uptime -s 2>/dev/null || echo unknown)"
    say "Virtual machine: $(systemd-detect-virt 2>/dev/null || true)"
    say "Processors: $(getconf _NPROCESSORS_ONLN)"
    awk '/^Mem(Total|Available):/' /proc/meminfo
    df -h / "$DATA_DIR"
    say ""
    say "Kernel that runs:  $(uname -r)"
    say "Kernels installed: $(find /boot /lib/modules -maxdepth 1 \( -name 'vmlinuz-*' -o -path '/lib/modules/*' \) -printf '%f ' 2>/dev/null)"
    if [ -e /run/reboot-required ]; then say "Restart pending: yes, for $(sort -u /run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')"; else say "Restart pending: the system does not say so"; fi
    say "AppArmor: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo 'not there')"
    say "SELinux: $(getenforce 2>/dev/null || echo 'not there')"
    say "Failed services: $(systemctl --failed --plain --no-legend 2>/dev/null | awk '{printf "%s ", $1}')"
    say "Open ports, as ss shows them:"
    ss -H -lntu 2>/dev/null | awk '{print "  " $1, $5}' | sort -u
    say ""
    say "Data directory (names only):"
    find "$DATA_DIR" -maxdepth 2 -printf '%M %10s %TY-%Tm-%Td %P\n' | sort -k4
} 2>&1 | plain >"$out/about.txt"
keep check-machine.txt "$SCRIPTS_DIR/check-machine.sh" --offline
if [ -x "$DATA_DIR/bin/provaset" ] && [ -d "$DATA_DIR/content/detections" ]; then
    "$DATA_DIR/bin/provaset" facts --target local: --without-values --for "$DATA_DIR"/content/detections/*.json >"$out/this-machine.facts.json" 2>"$out/logs/this-machine-facts.log" || true
fi
say "  what this machine looks like"

find "$DATA_DIR/reports" -maxdepth 1 -type f -name '*.json' | sort | tail -n "$last" | while IFS= read -r file; do cp -- "$file" "$out/reports/"; done
find "$DATA_DIR/logs" -maxdepth 1 -type f | sort | tail -n 200 | while IFS= read -r file; do plain <"$file" >"$out/logs/${file##*/}"; done
say "  $(find "$out/reports" -type f | wc -l) report(s) and $(find "$out/logs" -type f | wc -l) log(s) of the scan scripts"

if find_docker; then
    keep docker.txt dk version
    keep containers.txt dk ps -a --filter name=provaset --format '{{.Names}}  {{.Image}}  {{.Status}}'
    keep images.txt dk image ls --filter 'reference=provaset*'
    if have_image "$SCANNER_IMAGE"; then
        keep content-status.txt contained --network none --user "$(scanner_uid):$(scanner_gid)" --mount "$(content_mount)" "$SCANNER_IMAGE" content status --state /state
        keep version.txt contained --network none "$SCANNER_IMAGE" version
    fi
    if [ -n "$(compose_service ps -a -q 2>/dev/null)" ]; then
        keep logs/background-scanner.log compose_service logs --no-color --no-log-prefix --tail 2000 scanner
        # A tar stream, so that the files belong to this account also when
        # Docker is used through sudo.
        compose_service cp scanner:/data/reports - 2>/dev/null | tar -x -f - -C "$out/background-reports" --strip-components 1 --no-same-owner 2>/dev/null || true
        find "$out/background-reports" -type f -name '*.json' | sort | head -n -"$last" | while IFS= read -r file; do rm -f -- "$file"; done
        say "  $(find "$out/background-reports" -type f | wc -l) report(s) of the scanner in the background"
    fi
    if dk container inspect provaset-console >/dev/null 2>&1; then
        # The setup token stands alone on the line after the text that announces it.
        dk logs --tail 2000 provaset-console 2>&1 | plain | sed '/setup token/{n;s/.*/  (left out)/;}' >"$out/logs/console.log" || true
        say "  messages of the console"
    fi
else
    say "  Docker does not answer, so nothing from it is in the file"
fi
# Paths name the account of the person.
find "$out" -type f ! -name '*.json' -exec sed -i "s#$HOME#~#g" {} +

# The last net: nothing that looks like a secret leaves this machine.
grep -r -l -a -E -e 'PRIVATE KEY' -e '"private_key"' -e 'gh[pousr]_[A-Za-z0-9]{20}' -e 'provaset_[a-z0-9]{40}' -e 'github_pat_' -e 'sk-ant-' -e 'AKIA[0-9A-Z]{16}' -e '[Bb]earer [A-Za-z0-9._-]{16}' "$out" |
    while IFS= read -r file; do
        rm -f -- "$file"
        say "${file#"$out"/} was left out: it had text that looks like a key or a token." >>"$out/about.txt"
        warn "${file#"$out"/} is left out, because it has text that looks like a key or a token."
    done || true

step "This will be in the file"
(cd "$out" && find . -type f | sort | sed 's#^\./#  #')
say ""
say "The reports name your machines and their flaws. Send the file only to somebody you trust with that."
ask "Make the file?" || fail "No file was made."
mkdir -p "$DATA_DIR/outgoing"
chmod 0700 "$DATA_DIR/outgoing"
tar -c -z -f "$TEMP_DIR/$name.tar.gz" -C "$TEMP_DIR" --owner 0 --group 0 -- "$name"
chmod 0600 "$TEMP_DIR/$name.tar.gz"
mv -- "$TEMP_DIR/$name.tar.gz" "$DATA_DIR/outgoing/"
note_run "made $name.tar.gz"
say ""
say "Made: $DATA_DIR/outgoing/$name.tar.gz ($(du -h -- "$DATA_DIR/outgoing/$name.tar.gz" | cut -f1))"
say "To copy it to your own computer, type there:"
say "  scp $(id -un)@ADDRESS-OF-THIS-MACHINE:$DATA_DIR/outgoing/$name.tar.gz ."
