#!/usr/bin/env bash
# Plays the console part of docs/VM_TESTING.md, inside of the system that run.sh
# has made, as a normal user with sudo. One argument: the name of the part.
#
# Exit code 0: every step gave the expected result.
set -euo pipefail
cd "$(dirname "$0")/../.."
DATA=${HOME:?}/provaset-data
WORK=${HOME:?}/kit
OUT=$WORK/out
mkdir -p "$WORK"
# shellcheck source=api.sh
. lab/console_kit/api.sh
PASSWORD='kelp-orbit-7-lantern-quarry'

ok() { printf '  ok: %s\n' "$*"; }
bad() {
    printf 'FAILED: %s\n' "$*" >&2
    [ ! -s "$OUT" ] || sed 's/^/    | /' "$OUT" | tail -n 40 >&2
    exit 1
}
# run <expected exit code> <command...> keeps what a script says in $OUT.
run() {
    local want=$1 code=0
    shift
    "$@" >"$OUT" 2>&1 </dev/null || code=$?
    [ "$code" -eq "$want" ] || bad "$* ended with exit code $code and not $want"
}
# from_outside is run for a script that fetches images from public servers. When one of them did
# not answer, the script says so and asks to be started again. A person does that, and so does this.
from_outside() {
    local n code
    for n in 1 2 3; do
        code=0
        "$@" >"$OUT" 2>&1 </dev/null || code=$?
        [ "$code" -ne 0 ] || return 0
        grep -qE '50[0234] |unexpected status from|i/o timeout|TLS handshake timeout|connection reset|unexpected EOF|Temporary failure' "$OUT" || break
        [ "$code" -eq 2 ] && grep -qF 'start this script again' "$OUT" || break
        echo "  (a server did not answer: $(grep -m 1 -oE 'ERROR: .*' "$OUT" | cut -c1-160))"
        sleep $((n * 20))
    done
    bad "$* ended with exit code $code and not 0"
}
says() { grep -qF -- "$1" "$OUT" || bad "missing: $1"; }
says_not() { ! grep -qF -- "$1" "$OUT" || bad "must not be there: $1"; }
is() { [ "$2" = "$3" ] || { [ ! -s "$BODY" ] || head -c 600 "$BODY" >&2; bad "$1: got \"$2\" and not \"$3\""; }; }
dk() { sudo docker "$@"; }
token_shown() { grep -A6 'asks for this setup token' "$OUT" | grep -oE '^    [a-z0-9]{20,}$' | tr -d ' '; }
machine() { cat "$WORK/machine"; }
findings() { api GET "/api/v1/findings/counts?$1" | get total; }
state_of() { api GET "/api/v1/findings?machine=$(machine)&detection=$1" | get items.0.state; }
works() { is "the console answers" "$(api GET /api/v1/machines | get items.0.name)" ssh-vuln; }
scan_works() {
    local s
    s=$(scanned "$(machine)")
    is "the state of the scan" "$(get state <<<"$s")" completed
}
fingerprint_now() {
    python3 -c '
import hashlib, socket, ssl, sys
context = ssl.create_default_context()
context.load_verify_locations(sys.argv[1])
with context.wrap_socket(socket.create_connection(("127.0.0.1", 8443), 10), server_hostname="localhost") as s:
    print(":".join(f"{b:02X}" for b in hashlib.sha256(s.getpeercert(True)).digest()))' "$(ca)"
}
fingerprint_shown() { grep -oE '([0-9A-F]{2}:){31}[0-9A-F]{2}' "$OUT" | head -n 1; }
listeners() { ss -ltnH 'sport = 8443' | awk '{print $4}' | sort | tr '\n' ' '; }

part_install() {
    echo "== install"
    # A disk of its own for the data, so that it can be filled later on.
    sudo truncate -s 4G /var/lib/kit-data.img
    sudo mkfs.ext4 -q -m 0 /var/lib/kit-data.img
    for n in $(seq 0 15); do [ -e "/dev/loop$n" ] || sudo mknod "/dev/loop$n" b 7 "$n"; done
    mkdir -p "$DATA"
    echo "/var/lib/kit-data.img $DATA ext4 loop 0 0" | sudo tee -a /etc/fstab >/dev/null
    sudo mount "$DATA"
    sudo rmdir "${DATA:?}/lost+found"
    sudo chown "$(id -un):" "$DATA"

    run 0 scripts/install.sh --dry-run
    says "Nothing was changed"
    if [ -n "${KIT_IMAGES:-}" ]; then
        # Docker first, then the images from outside.
        run 2 scripts/install.sh --yes --no-build
        says "is not there"
        read -r scanner tools <<<"$KIT_IMAGES"
        dk load -q -i "$HOME/images.tar" >/dev/null
        dk tag "$scanner" provaset:dev
        dk tag "$tools" provaset-tools:dev
        dk image rm "$scanner" "$tools" >/dev/null
        rm -f "$HOME/images.tar"
        run 0 scripts/install.sh --yes --no-build
    else
        from_outside scripts/install.sh --yes
    fi
    says "Provaset is installed"
    ok "scripts/install.sh, Docker $(dk version --format '{{.Server.Version}}')"
}

part_console() {
    echo "== the first start"
    run 2 scripts/start-console.sh
    says "nobody can type one here"
    run 0 scripts/start-console.sh --dry-run
    says "would allow scans in: ${KIT_ADDRESS%.*}.0/24"
    [ ! -e "$DATA/console" ] || bad "a dry run has made something"
    run 0 scripts/start-console.sh --yes
    says "KEEP A COPY OF THE MASTER KEY"
    says "ssh -L 8443:127.0.0.1:8443 tester@$KIT_ADDRESS"
    token_shown >"$WORK/setup-token"
    [ -s "$WORK/setup-token" ] || bad "no setup token"
    is "the fingerprint" "$(fingerprint_shown)" "$(fingerprint_now)"
    ok "starts with one command, shows address, fingerprint and token"

    c=$(dk inspect provaset-console)
    is "read-only root" "$(get 0.HostConfig.ReadonlyRootfs <<<"$c")" true
    is "capabilities" "$(get 0.HostConfig.CapDrop.0 <<<"$c")$(get 0.HostConfig.CapAdd <<<"$c")" ALL
    is "new privileges" "$(get 0.HostConfig.SecurityOpt.0 <<<"$c")" no-new-privileges:true
    is "memory" "$(get 0.HostConfig.Memory <<<"$c")" 2684354560
    is "user" "$(get 0.Config.User <<<"$c")" "$(id -u):$(id -g)"
    is "restart" "$(get 0.HostConfig.RestartPolicy.Name <<<"$c")" unless-stopped
    is "listeners" "$(listeners)" "127.0.0.1:8443 "
    # What it writes is in its two directories. A volume would stay behind.
    is "volumes of Docker" "$(dk inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}} {{end}}{{end}}' provaset-console)" ""
    is "rights of the master key" "$(stat -c '%a %u' "$DATA/console/master.key")" "600 $(id -u)"
    n=0
    until [ "$(dk inspect -f '{{.State.Health.Status}}' provaset-console)" = healthy ]; do
        n=$((n + 1))
        [ "$n" -lt 60 ] || bad "Docker does not call it healthy"
        sleep 1
    done
    ok "no rights, only on 127.0.0.1, healthy"
    cp "$DATA/console/master.key" "$WORK/copy-of-the-master-key" && chmod 600 "$WORK/copy-of-the-master-key"

    echo "== the first sign-in"
    who=("dn=Anna Smith" name=admin "pw=$PASSWORD" "pw2=$PASSWORD")
    send /setup /setup token=guessed "${who[@]}"
    is "a guessed token" "$STATUS" 400
    sleep 2
    send /setup /setup "token=$(cat "$WORK/setup-token")" "${who[@]}"
    is "the setup" "$STATUS" 303
    page /setup
    is "the setup page afterwards" "$STATUS" 404
    run 0 scripts/start-console.sh
    says "The console runs already."
    says_not "$(cat "$WORK/setup-token")"
    ok "first admin made with the token, which is then gone"
    send /settings/api/tokens/new /settings/api/tokens/new name=kit role=operator
    is "a token for programs" "$STATUS" 200
    shown '(provaset_[a-z0-9]{20,})' >"$WORK/token"
    chmod 600 "$WORK/token"
}

part_work() {
    echo "== the first machine"
    from_outside scripts/start-test-targets.sh --yes ssh-vuln
    # The network of the targets is a new one for the console.
    run 0 scripts/start-console.sh --networks "${KIT_ADDRESS%.*}.0/24 172.30.77.0/24"
    page /machines
    is "the session after a restart of the console" "$STATUS" 200
    send /settings/logins/new /settings/logins/new how=new "name=fleet $(date +%s)"
    is "a key for the machines" "$STATUS" 303
    key=$(grep -oE '[a-z2-7]{26}' <<<"$NEXT" | head -n 1)
    api POST /api/v1/machines "{\"kind\":\"ssh\",\"name\":\"ssh-vuln\",\"address\":\"172.30.77.11\",\"credential_id\":\"$key\"}" | get id >"$WORK/machine"
    [ -n "$(machine)" ] || bad "the machine was not added"
    is "a machine outside of the allowed networks" "$(api POST /api/v1/machines '{"kind":"ssh","address":"198.51.100.7"}' | get id)" ""
    page "/settings/logins/$key"
    # The whole line, as a person copies it.
    run 0 scripts/start-test-targets.sh --console-key "$(shown '(restrict ssh-ed25519 [A-Za-z0-9+/=]+)')"
    says "address 172.30.77.11"
    cp "$OUT" "$WORK/host-keys"
    # A machine from the API waits until somebody asks for its host key.
    keys=/settings/logins/host-keys
    send "$keys" "$keys" "silent=$(machine)"
    is "the question for the host key" "$STATUS" 303
    n=0
    until [ "$(api GET "/api/v1/machines/$(machine)" | get host_key)" = pending ]; do
        n=$((n + 1))
        [ "$n" -lt 30 ] || bad "the machine shows no host key"
        sleep 1
    done
    page "$keys/$(machine)"
    seen=$(shown '(SHA256:[A-Za-z0-9+/]{43})')
    line=$(grep -F "$seen" "$WORK/host-keys") || bad "the console shows $seen, which is no key of the machine"
    send "$keys/$(machine)" "$keys/$(machine)/decide" do=compare "line=$line"
    is "the comparison of the host key" "$STATUS" 303
    send "$keys/$(machine)" "$keys/$(machine)/decide" do=approve
    is "the approval of the host key" "$STATUS" 303
    ok "added, host key compared"
    scan_works
    is "CVE-2024-6387" "$(state_of CVE-2024-6387)" open
    ok "scanned, CVE-2024-6387 is open"
}

part_data() {
    echo "== version data"
    if [ "$KIT_LISTS" = yes ]; then
        run 0 scripts/get-version-data.sh --for debian
        says "this data is for tests"
        says "Debian 12"
        # The button that the script names is on the page.
        button=$(sed -n 's/.*at once with "\([^"]*\)" under Settings, Detection content.*/\1/p' "$OUT")
        [ -n "$button" ] || bad "the script does not say how the console gets the data at once"
        page /settings/content
        is "the button \"$button\" under Settings, Detection content" "$(shown "($button)")" "$button"
        api POST /api/v1/content/pull >/dev/null
        is "files with rows" "$(api GET /api/v1/content | get info.bundles.0.path)" rows/debian-12.jsonl.gz
        scan_works
        n=$(findings "machine=$(machine)&state=open")
        [ "$n" -gt 50 ] || bad "only $n findings with version data"
        echo "$n" >"$WORK/findings"
        ok "$n open findings on the old Debian 12"
        # Another day without a way out: everything stays as it is.
        run 1 env HTTPS_PROXY="http://${KIT_ADDRESS%.*}.1:9" scripts/get-version-data.sh --for debian
        says "the older data stays in use"
        run 0 scripts/get-version-data.sh --for debian
        run 0 scripts/update-content.sh
        says "Version data"
        api POST /api/v1/content/pull >/dev/null
        scan_works
        is "findings after all that" "$(findings "machine=$(machine)&state=open")" "$n"
        ok "a list that cannot be read keeps the old data"
    else
        findings "machine=$(machine)&state=open" >"$WORK/findings"
        echo "  left out, because --with-lists was not given"
    fi

    echo "== backup, loss, restore"
    run 0 scripts/backup-console.sh
    backup=$(grep -oE '/[^ ]*\.tar\.gz' "$OUT")
    tar -xzOf "$backup" >"$WORK/everything"
    if grep -qaF "$(cat "$DATA/console/master.key")" "$WORK/everything" || grep -qa 'OPENSSH PRIVATE KEY' "$WORK/everything"; then bad "a secret is in the backup"; fi
    rm -f "$WORK/everything"
    run 0 scripts/stop-console.sh
    rm -rf "${DATA:?}/console"
    run 2 scripts/restore-console.sh --yes "$backup"
    says "The master key is needed"
    head -c 32 /dev/urandom | base64 >"$WORK/wrong-key"
    run 2 scripts/restore-console.sh --yes --master-key "$WORK/wrong-key" "$backup"
    says "This is not the master key of this backup"
    [ ! -e "$DATA/console" ] || bad "a refused restore has left something"
    head -c 20000 "$backup" >"$WORK/cut.tar.gz"
    run 2 scripts/restore-console.sh --yes --master-key "$WORK/copy-of-the-master-key" "$WORK/cut.tar.gz"
    run 0 scripts/restore-console.sh --yes --master-key "$WORK/copy-of-the-master-key" "$backup"
    is "the certificate" "$(fingerprint_shown)" "$(fingerprint_now)"
    works
    is "open findings after the restore" "$(findings "machine=$(machine)&state=open")" "$(cat "$WORK/findings")"
    scan_works # with the stored key
    ok "everything lost and brought back, the stored SSH key works"

    echo "== update"
    # A new version: the same program with something else next to it.
    printf 'FROM provaset:dev\nCOPY about /about\nLABEL org.opencontainers.image.version=9.9.9\n' >"$WORK/Dockerfile"
    mkdir -p "$WORK/image" && echo new >"$WORK/image/about"
    dk build -q -t provaset:dev -f "$WORK/Dockerfile" "$WORK/image" >/dev/null
    run 0 scripts/stop-console.sh
    run 2 scripts/start-console.sh
    says "scripts/update-console.sh --no-build"
    run 0 scripts/update-console.sh --no-build
    says "version 9.9.9"
    run 0 scripts/start-console.sh
    good=$(dk image inspect -f '{{.Id}}' provaset:dev)
    works
    ok "updated"
    # One that does not work, and that destroys the database.
    cp "$HOME/broken" "$WORK/image/broken"
    dk create --name kit-program provaset:dev version >/dev/null
    dk cp -q kit-program:/usr/local/bin/provaset - | tar -x -O -f - >"$WORK/image/real"
    dk rm kit-program >/dev/null
    chmod 755 "$WORK/image/broken" "$WORK/image/real"
    printf 'FROM provaset:dev\nCOPY --chown=0:0 real /usr/local/bin/provaset.real\nCOPY --chown=0:0 broken /usr/local/bin/provaset\nLABEL org.opencontainers.image.version=10.0.0\n' >"$WORK/Dockerfile"
    dk build -q -t provaset:dev -f "$WORK/Dockerfile" "$WORK/image" >/dev/null
    run 2 scripts/update-console.sh --no-build
    says "broken on purpose"
    says "The old version runs again"
    is "the image after a failed update" "$(dk image inspect -f '{{.Id}}' provaset:dev)" "$good"
    works
    is "open findings after a failed update" "$(findings "machine=$(machine)&state=open")" "$(cat "$WORK/findings")"
    ok "a version that does not work is taken back, with the data of before"
}

part_key() {
    echo "== another master key"
    run 0 scripts/change-master-key.sh --yes
    says "The console works with the new master key"
    if cmp -s "$DATA/console/master.key" "$WORK/copy-of-the-master-key"; then bad "the key is the old one"; fi
    cp "$DATA/console/master.key" "$WORK/copy-of-the-master-key"
    works
    scan_works # with an SSH key that is now encrypted with it
    run 0 scripts/backup-console.sh
    backup=$(grep -oE '/[^ ]*\.tar\.gz' "$OUT")
    run 0 scripts/restore-console.sh --yes "$backup"
    works
    ok "changed, the stored SSH key works, and a new backup fits it"
}

part_open() {
    echo "== open the port and close it again"
    run 2 scripts/start-console.sh --open 192.0.2.99
    says "does not have the address"
    run 0 scripts/start-console.sh --yes --open "$KIT_ADDRESS"
    says "ufw does NOT block it"
    says "https://$KIT_ADDRESS:8443"
    works
    cp "$(ca)" "$WORK/console.crt"
}
part_close() {
    run 0 scripts/start-console.sh --close
    is "listeners" "$(listeners)" "127.0.0.1:8443 "
    works
    ok "closed again"
}

part_faults() {
    echo "== things that go wrong"
    # Another key.
    run 0 scripts/stop-console.sh
    run 0 scripts/stop-console.sh
    says "does not run"
    cat "$WORK/wrong-key" >"$DATA/console/master.key"
    run 2 scripts/start-console.sh
    grep -qi 'master key' "$OUT" || bad "it does not say that the key is wrong"
    is "containers of a console that cannot start" "$(dk ps -aq --filter name=provaset-console | wc -l)" 0
    chmod 644 "$DATA/console/master.key"
    run 2 scripts/start-console.sh
    says "can be read"
    chmod 600 "$DATA/console/master.key"
    cat "$WORK/copy-of-the-master-key" >"$DATA/console/master.key"
    ok "a wrong master key, and one that everybody can read, are refused with the reason"

    # Another program on the port.
    python3 -c 'import socket, time; s = socket.create_server(("127.0.0.1", 8443)); time.sleep(600)' &
    other=$!
    sleep 1
    run 2 scripts/start-console.sh
    says "Port 8443 is in use on this machine by another program"
    run 0 scripts/start-console.sh --port 9443
    says "https://localhost:9443"
    BASE=https://localhost:9443
    works
    BASE=https://localhost:8443
    kill "$other"
    run 0 scripts/start-console.sh --port 8443
    works
    ok "a port that is in use"

    # A full disk.
    sudo fallocate -l "$(($(df -PB1 "$DATA" | awk 'NR == 2 {print $4}') - 65536))" "$DATA/filler"
    before=$(find "$DATA/backups" -type f | wc -l)
    run 2 scripts/backup-console.sh
    says "disk is too full"
    is "files after a backup that failed" "$(find "$DATA/backups" -type f | wc -l)" "$before"
    n=0
    until [ "$(api POST /api/v1/scans "{\"machine_ids\":[\"$(machine)\"]}" | get error.message)" = "The disk of the console is full." ]; do
        n=$((n + 1))
        [ "$n" -lt 30 ] || bad "the console does not say that its disk is full"
        sleep 1
    done
    run 2 scripts/update-console.sh --no-build
    run 0 scripts/stop-console.sh
    code=0
    scripts/start-console.sh >"$OUT" 2>&1 </dev/null || code=$?
    echo "  (a start on a full disk: exit code $code)"
    [ "$code" -eq 0 ] || sed 's/^/    | /' "$OUT"
    sudo rm -f "${DATA:?}/filler"
    run 0 scripts/start-console.sh
    works
    is "the finding after a full disk" "$(state_of CVE-2024-6387)" open
    scan_works
    ok "a full disk: the console says so, no half backup, nothing lost, works again when there is room"

    # Somebody has lost password and phone.
    run 2 scripts/reset-admin.sh nobody
    says "The admins are: admin"
    run 0 scripts/reset-admin.sh admin --phone
    once=$(sed -n 's/^    //p' "$OUT" | head -n 1)
    rm -f "$JAR"
    send /login /login name=admin "pw=$PASSWORD"
    is "the old password" "$STATUS" 401
    sleep 2
    send /login /login name=admin "pw=$once"
    is "the one-time password" "$STATUS" 303
    ok "a lost password"
}

part_after_restart() {
    n=0
    until [ "$(sudo docker inspect -f '{{.State.Health.Status}}' provaset-console 2>/dev/null)" = healthy ]; do
        n=$((n + 1))
        if [ "$n" -ge 120 ]; then
            dk logs --tail 5 provaset-console >"$OUT" 2>&1 || true
            bad "the console does not come back after a restart of the machine"
        fi
        sleep 1
    done
    works
    is "the finding" "$(state_of CVE-2024-6387)" open
    s=$(scanned "$(machine)")
    is "a scan while the target is off" "$(get state <<<"$s")" failed
    is "the finding of a machine that is off" "$(state_of CVE-2024-6387)" open
    run 0 scripts/start-test-targets.sh --yes ssh-vuln
    scan_works
    ok "the console is back by itself, and a target that is off closes nothing"
}

part_end() {
    echo "== the end"
    from_outside scripts/start-test-targets.sh --yes --updated
    scan_works
    is "CVE-2024-6387 after the update of the machine" "$(state_of CVE-2024-6387)" resolved
    run 0 scripts/collect-results.sh --yes
    file=$(grep -oE '/[^ ]*provaset-results[^ ]*\.tar\.gz' "$OUT" | head -n 1)
    tar -xzOf "$file" >"$WORK/everything"
    for secret in "$(cat "$WORK/token")" "$(cat "$WORK/setup-token")" "$(cat "$WORK/copy-of-the-master-key")" "$PASSWORD"; do
        ! grep -qaF -- "$secret" "$WORK/everything" || bad "a secret is in the file for the developers"
    done
    rm -f "$WORK/everything"
    run 0 scripts/stop-test-targets.sh
    run 0 scripts/stop-console.sh
    ok "repaired machine: resolved. No secret in the results"
}

"part_${1//-/_}"
