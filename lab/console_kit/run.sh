#!/usr/bin/env bash
# Runs the scripts for the web console for real, on a fresh system.
#
#   lab/console_kit/run.sh ubuntu            Ubuntu 24.04
#   lab/console_kit/run.sh debian            Debian 12
#
# The system is a container with systemd, sudo and Docker Engine inside, which
# scripts/install.sh installs. inside.sh then plays docs/VM_TESTING.md section
# 4, Console, as a normal user, with web.py in the place of a browser.
#
#   --images "SCANNER TOOLS"   take these images from the Docker of this machine
#                              and build none inside. Saves about 5 minutes
#   --with-lists               also make version data from the public lists (Debian)
#   --keep                     leave the system there for a look
#   --from PART                go on with the system that --keep has left, from
#                              this part on, and with the scripts as they are
#                              now: console work data key open close faults
#                              after-restart end
#   --to PART                  end after this part. "faults" fills a disk of 4 GB
#   --help                     this text
#
# Needs Docker, about 6 GB of disk, and rights to run a privileged container:
# Docker inside of a container does not work without. Everything has the prefix
# provaset-kit- and is removed at the end. Behind a proxy that inspects TLS set
# HTTPS_PROXY and PROVASET_BUILD_CA.
#
# Exit code 0: every step gave the expected result.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

system='' images='' lists=no keep=no from='' to=''
while [ "$#" -gt 0 ]; do
    case $1 in
        ubuntu) system=ubuntu base=ubuntu:24.04 net=10.213.7 ;;
        debian) system=debian base=debian:12 net=10.213.8 ;;
        --images) images=$2; shift ;;
        --with-lists) lists=yes ;;
        --keep) keep=yes ;;
        --from) from=$2; shift ;;
        --to) to=$2; shift ;;
        -h | --help) sed -n '2,/^[^#]/{/^#/!q;s/^# \{0,1\}//p;}' "$0"; exit 0 ;;
        *) echo "unknown option $1. Try --help" >&2; exit 2 ;;
    esac
    shift
done
[ -n "$system" ] || { echo "name a system: ubuntu or debian" >&2; exit 2; }
for given in "$from" "$to"; do
    case $given in
        '' | console | work | data | key | open | close | faults | after-restart | end) ;;
        *) echo "there is no part $given. Try --help" >&2; exit 2 ;;
    esac
done
name=provaset-kit-$system
work=$(mktemp -d "${TMPDIR:-/tmp}/provaset-kit.XXXXXX")
forwarder=''

clean() {
    code=$?
    trap - EXIT
    [ -z "$forwarder" ] || kill "$forwarder" 2>/dev/null || true
    if [ "$keep" = no ]; then
        docker rm -f -v "$name" >/dev/null 2>&1 || true
        docker volume rm "$name-docker" "$name-containerd" "$name-home" >/dev/null 2>&1 || true
        docker network rm "$name" >/dev/null 2>&1 || true
        rm -rf "$work"
    else
        echo "kept: docker exec -it -u tester -w /home/tester/provaset $name bash (without the way out over the proxy)"
    fi
    exit "$code"
}
trap clean EXIT INT TERM
in_vm() { docker exec -u tester -w /home/tester/provaset "$name" "$@"; }
booted() {
    for _ in $(seq 60); do
        case $(docker exec "$name" systemctl is-system-running 2>/dev/null || true) in running | degraded) return 0 ;; esac
        sleep 1
    done
    echo "the system does not start" >&2
    return 1
}

# ---- the system ---------------------------------------------------------------

proxy=${HTTPS_PROXY:-}
if [ -z "$from" ]; then
    docker rm -f -v "$name" >/dev/null 2>&1 || true
    docker volume rm "$name-docker" "$name-containerd" "$name-home" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    build=(--build-arg "BASE=$base")
    [ -z "$proxy" ] || build+=(--network host --build-arg "HTTPS_PROXY=$proxy")
    [ -z "${PROVASET_BUILD_CA:-}" ] || build+=(--secret "id=build_ca,src=$PROVASET_BUILD_CA")
    docker build -q "${build[@]}" -t "provaset-kit/$system" "$HERE" >/dev/null
    docker network create --subnet "$net.0/24" "$name" >/dev/null
fi
case $proxy in
    *://127.0.0.1:*)
        python3 "$HERE/forward.py" "$net.1" 3128 "${proxy##*:}" &
        forwarder=$!
        proxy=http://$net.1:3128 ;;
esac
if [ -z "$from" ]; then
    docker run -d --name "$name" --hostname "$system-vm" --privileged --cgroupns private --network "$name" --ip "$net.10" \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v "$name-docker:/var/lib/docker" -v "$name-containerd:/var/lib/containerd" -v "$name-home:/home" --memory 6g "provaset-kit/$system" >/dev/null
fi
booted

# ---- the project, as a person would copy it ----------------------------------------

docker exec "$name" mkdir -p /home/tester/provaset
git -C "$ROOT" ls-files -z --cached --others --exclude-standard | tar -C "$ROOT" --null -T - -cf - | docker exec -i "$name" tar -C /home/tester/provaset -xf -
(cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$work/broken" ./lab/console_kit/broken)
docker cp -q "$work/broken" "$name:/home/tester/broken"
settings=(-e "HTTPS_PROXY=$proxy")
if [ -n "${PROVASET_BUILD_CA:-}" ]; then
    # What the administrator of a network with such a proxy sets up on a machine.
    docker cp -q "$PROVASET_BUILD_CA" "$name:/etc/ssl/kit-proxy-ca.crt"
    settings+=(-e PROVASET_BUILD_CA=/etc/ssl/kit-proxy-ca.crt -e CURL_CA_BUNDLE=/etc/ssl/kit-proxy-ca.crt)
    docker exec -i "$name" sh -s "$proxy" <<'INSIDE'
chmod 0644 /etc/ssl/kit-proxy-ca.crt
printf 'Acquire::https::Proxy "%s";\nAcquire::https::CAInfo "/etc/ssl/kit-proxy-ca.crt";\n' "$1" >/etc/apt/apt.conf.d/99proxy
find /etc/apt \( -name '*.sources' -o -name 'sources.list' \) -exec sed -i 's#http://#https://#g' {} +
mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nEnvironment=HTTPS_PROXY=%s\nEnvironment=SSL_CERT_FILE=/etc/ssl/kit-proxy-ca.crt\n' "$1" >/etc/systemd/system/docker.service.d/proxy.conf
INSIDE
fi
docker exec "$name" chown -R tester:tester /home/tester
if [ -n "$images" ]; then
    # shellcheck disable=SC2086 # two names
    docker save $images -o "$work/images.tar"
    docker cp -q "$work/images.tar" "$name:/home/tester/images.tar"
    settings+=(-e "KIT_IMAGES=$images")
fi
settings+=(-e "KIT_LISTS=$lists" -e "KIT_ADDRESS=$net.10")

# ---- the plan ---------------------------------------------------------------------

part() { docker exec -u tester -w /home/tester/provaset "${settings[@]}" "$name" bash lab/console_kit/inside.sh "$1"; }
outside() { # another computer: nothing is open, and with --open the certificate fits the address
    if [ "$1" = shut ]; then
        if curl -sk --max-time 5 --noproxy '*' -o /dev/null "https://$net.10:8443/"; then echo "FAILED: another computer reaches the console although nobody has opened the port" >&2; exit 1; fi
        echo "  ok: another computer does not reach the console"
    else
        in_vm cat /home/tester/kit/console.crt >"$work/console.crt"
        [ "$(curl -s --max-time 10 --noproxy '*' --cacert "$work/console.crt" -o /dev/null -w '%{http_code}' "https://$net.10:8443/login")" != 000 ] || { echo "FAILED: the opened port does not answer" >&2; exit 1; }
        echo "  ok: with --open another computer reaches it, and the certificate fits the address"
    fi
}
begun=no
for name_of in install console work data key open close faults after-restart end; do
    [ "$name_of" != "${from:-install}" ] || begun=yes
    [ "$begun" = yes ] || continue
    if [ "$name_of" = after-restart ]; then
        echo "== restart the machine"
        docker restart -t 60 "$name" >/dev/null
        booted
    fi
    part "$name_of"
    case $name_of in console | close) outside shut ;; open) outside open ;; esac
    [ "$name_of" != "$to" ] || break
done
if [ -n "$from$to" ]; then
    echo "$system: the parts from ${from:-install} to ${to:-end} are as expected. That is no full run"
    exit 0
fi
echo "$system: everything as expected"
