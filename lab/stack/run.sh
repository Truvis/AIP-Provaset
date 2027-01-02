#!/usr/bin/env bash
# Does with compose.yaml what a person does in Dockhand or Portainer: fills in the
# variables, deploys, signs in, scans a machine, deploys again, and brings a
# backup back. Nothing but "docker compose", the pages and a terminal in the
# container "backup" is used.
#
#   lab/stack/run.sh --image NAME --tag TAG    images that are here already, as
#                                              NAME:TAG and NAME:tools-TAG
#   lab/stack/run.sh                           the published ones
#
#   --data "NAMES"   version data to fetch, default "debian", which takes two
#                    minutes. "off" leaves these steps out
#   --port NUMBER    default 18443
#   --keep           leave the stack and the machine there for a look
#   --help           this text
#
# The machine that is scanned is a Debian 12 of June 2024 in a container, with the
# OpenSSH server that has CVE-2024-6387. It is reached at the address of this
# computer, as every other machine in a network. Everything has the prefix
# provaset-stack and is removed at the end. Behind a proxy on this computer that
# inspects TLS set HTTPS_PROXY and PROVASET_BUILD_CA.
#
# Exit code 0: every step gave the expected result.
set -euo pipefail
cd "$(dirname "$0")/../.."

NAME=provaset-stack image=ghcr.io/truvis/provaset tag=latest data=debian port=18443 keep=no
while [ "$#" -gt 0 ]; do
    case $1 in
        --image) image=$2; shift ;;
        --tag) tag=$2; shift ;;
        --data) data=$2; shift ;;
        --port) port=$2; shift ;;
        --keep) keep=yes ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) echo "unknown option $1. Try --help" >&2; exit 2 ;;
    esac
    shift
done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/provaset-stack.XXXXXX")
# shellcheck disable=SC2034 # api.sh
DATA=$WORK
# shellcheck source=../console_kit/api.sh
. lab/console_kit/api.sh
ca() { printf '%s' "$WORK/console.crt"; }
PASSWORD='kelp-orbit-7-lantern-quarry'
ENV=$WORK/.env
forwarder=''

ok() { printf '  ok: %s\n' "$*"; }
bad() {
    printf 'FAILED: %s\n' "$*" >&2
    for service in console sign fetch backup; do
        printf '  the log of %s:\n' "$service" >&2
        stack logs --no-log-prefix --tail 25 "$service" 2>&1 | grep -v 'setup token' | sed 's/^/    | /' >&2 || true
    done
    exit 1
}
is() { [ "$2" = "$3" ] || { [ ! -s "$BODY" ] || head -c 600 "$BODY" >&2; bad "$1: got \"$2\" and not \"$3\""; }; }
stack() { docker compose -p "$NAME" --env-file "$ENV" -f compose.yaml "$@"; }
deploy() { stack up -d "$@" >"$WORK/up.log" 2>&1 || { tail -n 20 "$WORK/up.log" >&2; bad "the stack does not start"; }; }
inside() { stack exec -T backup "$@" </dev/null; }
health() { docker inspect -f '{{.State.Health.Status}}' "$NAME-$1-1" 2>/dev/null || true; }
# until_is <seconds> <what> <wanted> <command...>
until_is() {
    local end=$((SECONDS + $1)) what=$2 want=$3
    shift 3
    while [ "$("$@" 2>/dev/null || true)" != "$want" ]; do
        [ "$SECONDS" -lt "$end" ] || bad "$what does not become \"$want\". It is \"$("$@" 2>&1 || true)\""
        sleep 2
    done
}
token_in_log() { stack logs --no-log-prefix console 2>/dev/null | grep -A1 'one-time setup token' | tail -n 1 | tr -d ' \r'; }
findings() { api GET "/api/v1/findings/counts?machine=$machine&state=open" | get total; }
machine() { printf '%s' "$machine"; }
machines() { api GET /api/v1/machines | get items.0.name; }
helper_state() { api GET /api/v1/content | get helper.state; }

clean() {
    code=$?
    trap - EXIT
    [ -z "$forwarder" ] || kill "$forwarder" 2>/dev/null || true
    if [ "$keep" = no ]; then
        docker rm -f -v "$NAME-target" >/dev/null 2>&1 || true
        docker image rm "$NAME/target" >/dev/null 2>&1 || true
        stack down --volumes --timeout 20 >/dev/null 2>&1 || true
        rm -rf "$WORK"
    else
        echo "kept: docker compose -p $NAME --env-file $ENV -f compose.yaml ps"
    fi
    exit "$code"
}
trap clean EXIT INT TERM

# ---- the machine to scan ----------------------------------------------------------

echo "== an old machine in the network"
address=$(hostname -I | awk '{print $1}')
ssh_port=$((port + 1))
build=(-q -t "$NAME/target" -f lab/fixtures/ssh-vuln/Dockerfile)
if [ -n "${HTTPS_PROXY:-}" ]; then build+=(--network host --build-arg "HTTPS_PROXY=$HTTPS_PROXY"); fi
if [ -n "${PROVASET_BUILD_CA:-}" ]; then build+=(--secret "id=lab_ca,src=$PROVASET_BUILD_CA"); fi
docker rm -f -v "$NAME-target" >/dev/null 2>&1 || true
docker compose -p "$NAME" down --volumes --timeout 20 >/dev/null 2>&1 || true # what --keep has left
docker build "${build[@]}" lab/fixtures >/dev/null
docker run -d --name "$NAME-target" --hostname old-server --memory 256m -p "$address:$ssh_port:22" "$NAME/target" >/dev/null
until_is 30 "the host key of the machine" yes sh -c "docker exec $NAME-target test -s /etc/ssh/ssh_host_ed25519_key.pub && echo yes"
ok "OpenSSH of June 2024 at $address, port $ssh_port"

# ---- nothing filled in --------------------------------------------------------------

echo "== the variables"
cp .env.example "$ENV"
if stack config -q >"$WORK/refused" 2>&1; then bad "a deploy without networks and an address is not refused"; fi
for name in PROVASET_NETWORKS PROVASET_ADDRESS; do grep -q "required variable $name is missing a value: fill it in" "$WORK/refused" || bad "nobody says that $name is missing"; done
ok "without networks and an address nothing starts, and the message says why"
fill() { NAME_OF=$1 VALUE=$2 awk 'index($0, ENVIRON["NAME_OF"] "=") == 1 { print ENVIRON["NAME_OF"] "=" ENVIRON["VALUE"]; next } { print }' "$ENV" >"$ENV.new" && mv "$ENV.new" "$ENV"; }
fill PROVASET_NETWORKS "$address 10.250.0.0/24"
fill PROVASET_ADDRESS "https://localhost:$port"
fill PROVASET_PORT "$port"
fill PROVASET_LISTEN 127.0.0.1
fill PROVASET_IMAGE "$image"
fill PROVASET_TAG "$tag"
fill PROVASET_VERSION_DATA "$data"
case ${HTTPS_PROXY:-} in
    *://127.0.0.1:*)
        # A proxy on this computer. The containers reach it at the address of their gateway.
        python3 lab/console_kit/forward.py 172.17.0.1 $((port + 2)) "${HTTPS_PROXY##*:}" &
        forwarder=$!
        fill PROVASET_HTTPS_PROXY "http://172.17.0.1:$((port + 2))" ;;
    ?*) fill PROVASET_HTTPS_PROXY "$HTTPS_PROXY" ;;
esac
if [ -n "${PROVASET_PROXY_CA_FILE:-}" ]; then fill PROVASET_PROXY_CA "$(base64 -w0 "$PROVASET_PROXY_CA_FILE")"; fi
stack config -q || bad "the file is not valid with its variables"

# ---- the first deploy ---------------------------------------------------------------

echo "== deploy"
began=$SECONDS
deploy
until_is 180 "the console" healthy health console
ok "the console is healthy after $((SECONDS - began)) seconds"
for service in console sign fetch backup; do
    is "$service runs as" "$(docker inspect -f '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{join .HostConfig.CapDrop ","}}' "$NAME-$service-1")" "65532:65532 true false ALL"
    is "folders of the machine in $service" "$(docker inspect -f '{{range .Mounts}}{{if ne .Type "volume"}}{{.Source}} {{end}}{{end}}' "$NAME-$service-1")" ""
done
if inside sh -c 'ls /key' >/dev/null 2>&1; then bad "the container backup sees the master key"; fi
ok "nobody is root, nothing of the machine is mounted"

BASE=https://localhost:$port
stack logs --no-log-prefix console >"$WORK/console.log" 2>&1
python3 - "$port" "$WORK/console.crt" "$WORK/console.log" <<'PYTHON'
import hashlib, pathlib, ssl, sys
port, target, log = sys.argv[1:]
pem = ssl.get_server_certificate(("127.0.0.1", int(port)))
print_of = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
shown = ":".join(print_of[i:i + 2] for i in range(0, 64, 2))
if shown not in pathlib.Path(log).read_text():
    sys.exit("the log does not show the fingerprint of the certificate")
pathlib.Path(target).write_text(pem)
PYTHON
grep -q 'made its master key' "$WORK/console.log" || bad "the log does not say that there is a new master key"
token=$(token_in_log)
[ -n "$token" ] || bad "the log has no setup token"
who=("dn=Anna Smith" name=admin "pw=$PASSWORD" "pw2=$PASSWORD")
send /setup /setup "token=$token" "${who[@]}"
is "the setup" "$STATUS" 303
send /settings/api/tokens/new /settings/api/tokens/new name=stack role=operator
is "a token for programs" "$STATUS" 200
shown '(provaset_[a-z0-9]{20,})' >"$WORK/token"
ok "signed in with the token from the log"

# ---- the version data ------------------------------------------------------------------

if [ "$data" != off ]; then
    echo "== version data: $data"
    case $(helper_state) in fetching | current | waiting) ;; *) bad "the page does not say that the data is being fetched: $(api GET /api/v1/content | get helper)" ;; esac
    page /settings/content
    is "the line about the version data" "$(shown '(Version data)')" "Version data"
    until_is 1500 "the version data" current helper_state
    until_is 60 "the content with rows" true sh -c "$(declare -f api get ca); WORK='$WORK' BASE='$BASE'; api GET /api/v1/content | get info.bundles.0.path | grep -q ^rows/ && echo true"
    ok "fetched, signed and in use after $((SECONDS - began)) seconds"
fi

# ---- the first scan --------------------------------------------------------------------

echo "== add the machine and scan it"
send /settings/logins/new /settings/logins/new how=new "name=fleet"
is "a key for the machines" "$STATUS" 303
key=$(grep -oE '[a-z2-7]{26}' <<<"$NEXT" | head -n 1)
page "/settings/logins/$key"
public=$(shown '(restrict ssh-ed25519 [A-Za-z0-9+/=]+)')
docker cp -q scripts/prepare-target.sh "$NAME-target:/root/prepare-target.sh"
docker exec "$NAME-target" chown -R 0:0 /etc/ssh /root/prepare-target.sh
docker exec "$NAME-target" sh /root/prepare-target.sh --yes --key "${public#restrict } stack" >"$WORK/prepare.log" 2>&1 || { cat "$WORK/prepare.log" >&2; bad "the machine could not be prepared"; }
machine=$(api POST /api/v1/machines "{\"kind\":\"ssh\",\"name\":\"old-server\",\"address\":\"$address\",\"port\":$ssh_port,\"credential_id\":\"$key\"}" | get id)
[ -n "$machine" ] || bad "the machine was not added"
refused=$(api POST /api/v1/machines '{"kind":"ssh","address":"198.51.100.7"}')
grep -q PROVASET_NETWORKS <<<"$refused" || bad "the refusal of another address does not name the variable: $refused"
keys=/settings/logins/host-keys
send "$keys" "$keys" "silent=$machine"
host_key_state() { api GET "/api/v1/machines/$machine" | get host_key; }
until_is 60 "the host key" pending host_key_state
page "$keys/$machine"
seen=$(shown '(SHA256:[A-Za-z0-9+/]{43})')
line=$(docker exec "$NAME-target" sh -c 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done' | grep -F "$seen") || bad "the console shows $seen, which is no key of the machine"
send "$keys/$(machine)" "$keys/$(machine)/decide" do=compare "line=$line"
send "$keys/$(machine)" "$keys/$(machine)/decide" do=approve
is "the approval of the host key" "$STATUS" 303
is "the scan" "$(scanned "$machine" | get state)" completed
is "CVE-2024-6387" "$(api GET "/api/v1/findings?machine=$machine&detection=CVE-2024-6387" | get items.0.state)" open
count=$(findings)
if [ "$data" != off ]; then [ "$count" -gt 50 ] || bad "only $count findings with version data"; fi
ok "scanned, $count open findings, CVE-2024-6387 is one of them"

# ---- deploy again -------------------------------------------------------------------------

echo "== deploy again, with a changed variable and as if the program were new"
inside sh -c 'echo another-version >/backups/.work/program'
fill PROVASET_NETWORKS "$address"
fill PROVASET_REQUIRE_CODES no
deploy --force-recreate
until_is 180 "the console" healthy health console
is "the machine" "$(machines)" old-server
is "the findings" "$(findings)" "$count"
is "the setup token" "$(token_in_log)" ""
page /machines
is "the session" "$STATUS" 200
inside restore >"$WORK/list"
grep -q '^provaset-before-update-' "$WORK/list" || bad "there is no backup from before the new version"
grep -q PROVASET_NETWORKS <<<"$(api POST /api/v1/machines '{"kind":"ssh","address":"10.250.0.9"}')" || bad "the changed networks do not count"
ok "everything is there, a backup was made before, and the changed variable counts"

# A backup that cannot be made keeps the new console away from the data.
inside sh -c 'echo another-version >/backups/.work/program; mv /sign/signing /sign/away'
cat >"$WORK/hurry.yaml" <<'YAML'
services:
  backup: {healthcheck: {interval: 2s, retries: 2, start_period: 10s}}
YAML
if docker compose -p "$NAME" --env-file "$ENV" -f compose.yaml -f "$WORK/hurry.yaml" up -d --force-recreate backup console >"$WORK/up.log" 2>&1; then bad "the new console starts without a backup"; fi
grep -q "$NAME-backup-1 is unhealthy" "$WORK/up.log" || { tail -n 5 "$WORK/up.log" >&2; bad "nobody says that the backup is the reason"; }
is "the new console" "$(docker inspect -f '{{.State.Status}}' "$NAME-console-1")" created
stack logs --no-log-prefix backup 2>&1 | grep -q 'Without it the new console does not start' || bad "the log of the backup does not say what to do"
inside sh -c 'mv /sign/away /sign/signing'
deploy
until_is 180 "the console" healthy health console
is "the machine after that" "$(machines)" old-server
ok "without a backup the new console does not start, and the next deploy repairs it"

# ---- a backup, and back --------------------------------------------------------------------

echo "== backup and restore"
inside backup >"$WORK/backup.log"
file=$(sed -n 's/.*Made \(provaset-[0-9TZ]*\.tar\.gz\).*/\1/p' "$WORK/backup.log")
[ -n "$file" ] || bad "no backup was made: $(cat "$WORK/backup.log")"
inside tar -xzOf "/backups/$file" >"$WORK/everything"
docker cp -q "$NAME-console-1:/key/master.key" "$WORK/master.key"
if grep -qaF -- "$(tr -d '\r\n' <"$WORK/master.key")" "$WORK/everything"; then bad "the master key is in the backup"; fi
rm -f "$WORK/everything"
api DELETE "/api/v1/machines/$machine" >/dev/null
is "a machine that was removed" "$(machines)" ""
if printf 'y\n' | stack exec -T backup restore "$file" >"$WORK/restore.log" 2>&1; then bad "a restore under a running console is not refused"; fi
grep -q 'The console runs. Stop the container console first' "$WORK/restore.log" || bad "the refusal says something else: $(cat "$WORK/restore.log")"
# A terminal of a program such as Dockhand is one, and so is this.
restore() { script -qec "docker exec -it -u ${1:-65532} $NAME-backup-1 restore $file" /dev/null <<<y >"$WORK/restore.log" 2>&1 || { cat "$WORK/restore.log" >&2; bad "the restore failed"; }; }
stack stop console >/dev/null 2>&1
restore
stack start console >/dev/null 2>&1
until_is 180 "the console" healthy health console
is "the machine after the restore" "$(machines)" old-server
is "the findings after the restore" "$(findings)" "$count"
ok "the machine and its $count findings are back"

# As root, like the terminal of Dockhand and Portainer.
docker exec -u 0 "$NAME-backup-1" reset-password admin | head -n 1 >"$WORK/once"
once=$(tr -d '\r\n' <"$WORK/once")
rm -f "$JAR"
send /login /login name=admin "pw=$once"
is "the sign-in with a one-time password" "$STATUS" 303
ok "a forgotten password is replaced in the terminal"

echo "== a new machine, with nothing but the backup and the master key"
docker cp -q "$NAME-backup-1:/backups/$file" "$WORK/$file"
stack down --volumes --timeout 40 >/dev/null 2>&1
fill PROVASET_VERSION_DATA off
deploy
until_is 180 "the console" healthy health console
chmod 0644 "$WORK/$file"
docker cp -q "$WORK/$file" "$NAME-backup-1:/backups/$file" 2>/dev/null || docker exec -i "$NAME-backup-1" sh -c "cat >/backups/$file" <"$WORK/$file"
stack stop console >/dev/null 2>&1
restore 0
grep -q 'THIS BACKUP NEEDS ANOTHER MASTER KEY' "$WORK/restore.log" || bad "the restore does not say that the key is another one"
fill PROVASET_MASTER_KEY "$(tr -d '\r\n' <"$WORK/master.key")"
deploy
until_is 180 "the console" healthy health console
is "the machine on the new machine" "$(machines)" old-server
is "a scan with the stored key" "$(scanned "$machine" | get state)" completed
is "the findings of that scan" "$(findings)" "$count"
fill PROVASET_MASTER_KEY ""
deploy
until_is 180 "the console" healthy health console
if docker inspect "$NAME-console-1" | grep -qF "$(tr -d '\r\n' <"$WORK/master.key")"; then bad "the key is still in the container"; fi
is "the machine without the variable" "$(machines)" old-server
ok "the stored logins work with the master key from the variable, and then without it"

# ---- a reverse proxy ---------------------------------------------------------------------------

echo "== behind a reverse proxy on this computer"
asked() { curl --silent --output "$BODY" --noproxy '*' --max-time 20 --write-out '%{http_code}' -H "Host: $1" -H 'X-Forwarded-For: 203.0.113.9' "http://127.0.0.1:$port/login"; }
fill PROVASET_ADDRESS https://provaset.example.com
fill PROVASET_REVERSE_PROXY docker
deploy
until_is 180 "the console" healthy health console
is "the page through the proxy" "$(asked provaset.example.com)" 200
is "another name" "$(asked other.example.com)" 421
until_is 20 "the address of the client in the log" yes sh -c "docker logs $NAME-console-1 2>&1 | grep -q 'path=/login .*client=203.0.113.9' && echo yes"
fill PROVASET_REVERSE_PROXY 192.0.2.77
deploy
until_is 180 "the console" healthy health console
is "somebody who is not the proxy" "$(asked provaset.example.com)" 403
ok "only the proxy gets an answer, and the log has the address of the client"

# ---- what the logs say ------------------------------------------------------------------------

for service in console sign fetch backup; do stack logs --no-log-prefix "$service" 2>&1; done >"$WORK/all.log"
for secret in "$(tr -d '\r\n' <"$WORK/master.key")" "$(cat "$WORK/token")" "$PASSWORD" "$once" "PRIVATE KEY"; do
    if grep -qF -- "$secret" "$WORK/all.log"; then bad "a secret is in a log"; fi
done
ok "no password and no key is in a log"
echo "everything as expected, after $((SECONDS / 60)) minutes"
