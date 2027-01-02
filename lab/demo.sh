#!/usr/bin/env bash
# The two loops of the project, start to end, on this machine only:
#
#   parts 1 to 4  detections are signed, served, pulled, checked and used for
#                 scans, and everything that was tampered with is refused
#   parts 5 to 7  the pipeline drafts three detections from recorded model
#                 outputs, proposes them to a git repository, is stopped by
#                 the review gate, and after a simulated review the detections
#                 are released, pulled and compared with the samples
#
#   make demo                        # builds bin/provaset first
#   lab/demo.sh [--binary FILE] [--image IMAGE] [--keep]
#
# Needs Docker, the scanner image ("make docker"), git, openssl and a Python
# with the pipeline's dependencies (pip install -e "./pipeline[dev]"). Set
# PYTHON to use another interpreter.
#
# Every command that is shown was run as shown, with its real exit code. The
# script stops at the first result that is not the expected one. It works in a
# temporary directory with keys made for the run, scans only containers and
# files it makes itself, and removes all of it at the end. --keep leaves the
# work directory, the containers and the volume in place and prints the
# commands that remove them.
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
PYTHON=${PYTHON:-python3}
BIN=bin/provaset
IMAGE=provaset:dev
KEEP=0
while [ $# -gt 0 ]; do
  case $1 in
    --binary) BIN=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "demo: unknown option $1" >&2; exit 2 ;;
  esac
done

FIXTURES=ssh-vuln,ssh-fixed,ssh-vuln-lgt0,ssh-vuln-off,cups-vuln,cups-fixed,cups-vuln-off,nginx-vuln-on,nginx-vuln-off,nginx-fixed-on,nginx-backport,alpine,rpm
DETECTIONS=$(find content/detections -name "*.json" | wc -l | tr -d " ")
STARTED=$(date +%s)
CHECKS=0

fail() {
  printf '\ndemo: FAILED: %s\n' "$1" >&2
  exit 1
}

for tool in docker git openssl "$PYTHON" "$BIN"; do
  command -v "$tool" >/dev/null || { echo "demo: $tool not found" >&2; exit 2; }
done
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "demo: image $IMAGE not found, run 'make docker' first" >&2; exit 2; }
PYTHONPATH=$ROOT/pipeline "$PYTHON" -c 'import cryptography, provaforge.cli, yaml' 2>/dev/null || {
  echo "demo: $PYTHON lacks the pipeline's dependencies, run: pip install -e \"./pipeline[dev]\"" >&2; exit 2; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/provaset-demo.XXXXXX")
touch "$WORK/.provaset-demo"
# The scanner runs as uid 65532 in the container and has to reach the mounts.
chmod 0755 "$WORK"
VOLUME=provaset-demo-$$
SERVICE=provaset-demo-$$-service
SERVER=
RUN_ID=

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  [ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null || true
  if [ "$KEEP" = 1 ]; then
    echo "demo: --keep: nothing was removed. When you are done with it, remove what this run left:"
    echo "  docker rm -f $SERVICE"
    if [ -n "$RUN_ID" ]; then
      echo "  docker ps -aq --filter label=provaset.lab.run=$RUN_ID | xargs -r docker rm -f -v"
      echo "  docker network rm provaset-lab-$RUN_ID"
    fi
    echo "  docker volume rm $VOLUME"
    echo "  $PYTHON lab/demo_tools.py remove $WORK"
    exit "$code"
  fi
  if [ -n "${LAB_JOB:-}" ]; then
    kill "$LAB_JOB" 2>/dev/null || true
    wait "$LAB_JOB" 2>/dev/null || true
    RUN_ID=$(run_id 2>/dev/null) || true
  fi
  docker rm -f "$SERVICE" >/dev/null 2>&1 || true
  if [ -n "$RUN_ID" ]; then
    docker ps -aq --filter "label=provaset.lab.run=$RUN_ID" | xargs -r docker rm -f -v >/dev/null 2>&1 || true
    docker network rm "provaset-lab-$RUN_ID" >/dev/null 2>&1 || true
  fi
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  "$PYTHON" lab/demo_tools.py remove "$WORK" || true
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- running and showing commands -------------------------------------------

provaset() { "$BIN" "$@"; }
provaforge() { PYTHONPATH="$ROOT/pipeline" PROVASET_BIN="$BIN" "$PYTHON" -m provaforge.cli "$@"; }
tools() { "$PYTHON" lab/demo_tools.py "$@"; }
# The harness names its containers and its network after its run id.
run_id() { sed -n 's/.*, run id \([0-9]*\),.*/\1/p' "$WORK/lab.log"; }

# The work directory and the container names differ from run to run. They are
# shown as $WORK and <lab>.
tidy() { sed -e "s#$WORK#\$WORK#g" -e "s#${RUN_ID:+provaset-lab-}${RUN_ID:-@none@}#<lab>#g" -e "s#$SERVICE#demo-service#g" -e "s#$VOLUME#demo-data#g"; }

part() { printf '\n\n== %s   (%d s)\n' "$1" "$(($(date +%s) - STARTED))"; }
say() { printf '\n# %s\n' "$1"; }
ok() { CHECKS=$((CHECKS + 1)); printf '  [ok] %s\n' "$1"; }

# The command as somebody would type it.
shown() {
  local line="$*"
  line=${line/#pull /"SSL_CERT_FILE=$WORK/ca/ca.pem provaset content pull "}
  line=${line/#tools /"python3 lab/demo_tools.py "}
  line=${line/#"$PYTHON "/"python3 "}
  printf '%s\n' "${line/#"env SSL_CERT_FILE=$WORK/ca/ca.pem $BIN "/"SSL_CERT_FILE=$WORK/ca/ca.pem provaset "}" | tidy
}

# t <expected exit code> <lines to show> <command...>
# Shows the command, runs it, shows the first lines of its output and stops
# the demo when the exit code is another one.
t() {
  local want=$1 lines=$2 code=0 total
  shift 2
  printf '\n$ '
  shown "$@"
  "$@" >"$WORK/out" 2>&1 || code=$?
  total=$(wc -l <"$WORK/out")
  head -n "$lines" "$WORK/out" | tidy | cut -c1-600
  [ "$lines" = 0 ] || [ "$total" -le "$lines" ] || echo "... ($((total - lines)) more lines)"
  [ "$code" = 0 ] || echo "exit code $code"
  if [ "$code" != "$want" ]; then
    echo "---- full output:" >&2
    cat "$WORK/out" >&2
    fail "expected exit code $want, got $code"
  fi
}

# says <text>: the last output contains the text.
says() { grep -qF -- "$1" "$WORK/out" || fail "the output does not say: $1"; }
# is <value> <expected> <what>
is() { [ "$1" = "$2" ] || fail "$3: expected $2, got $1"; ok "$3: $1"; }

# The rest of the hardening is what examples/scanner/docker-compose.yml sets.
HARDENED=(--read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp)

echo "provaset is $BIN, provaforge is the command line of pipeline/. \$WORK is a temporary directory."

# The fixtures start in the background while the content is signed.
lab/e2e.py --dry-run --keep --modes docker --fixtures "$FIXTURES" --out "$WORK/lab" >"$WORK/lab.txt" 2>"$WORK/lab.log" &
LAB_JOB=$!

# ------------------------------------------------------------------------------
part "1. Sign the content"

say "A throwaway key. Its id starts with dev-, which is what the development override asks for."
t 0 0 provaforge keygen --out "$WORK/keys" --key-id dev-demo
t 0 0 provaforge keygen --out "$WORK/other" --key-id dev-other
mkdir -p "$WORK/content" "$WORK/trust" "$WORK/www"
cp -R content/detections "$WORK/content/detections"
cp "$WORK/keys/dev-demo.public.json" "$WORK/trust/dev-demo.json"

say "The review gate. No person has reviewed the samples, so they are not released."
t 2 3 provaforge release --content "$WORK/content" --key-file "$WORK/keys/dev-demo.private.json" --require-provaset
says "provenance.reviewed_by is empty"
[ ! -e "$WORK/content/index.json" ] || fail "a refused release wrote an index"
ok "refused, no index was written"

say "The development override. It warns, and works with a dev- key only."
t 0 5 provaforge release --content "$WORK/content" --key-file "$WORK/keys/dev-demo.private.json" --require-provaset --allow-unreviewed
says "the review gate is OFF"
cp -R "$WORK/content" "$WORK/www/older"
provaforge release --content "$WORK/content" --key-file "$WORK/keys/dev-demo.private.json" --require-provaset --allow-unreviewed >/dev/null 2>&1
cp -R "$WORK/content" "$WORK/www/content"
is "$(tools field "$WORK/www/older/index.json" content_version) $(tools field "$WORK/www/content/index.json" content_version)" "1 2" "two releases, content versions"

# ------------------------------------------------------------------------------
part "2. Pull it from a directory and over HTTPS"

t 0 8 provaset content pull --source "$WORK/www/content" --trust "$WORK/trust" --state "$WORK/state-dir"
says "$DETECTIONS loaded, 0 skipped"

# A CA for this run, and a certificate for 127.0.0.1 signed by it.
mkdir -p "$WORK/tls"
{
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=provaset-demo-ca \
    -keyout "$WORK/tls/ca.key" -out "$WORK/tls/ca.pem"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=127.0.0.1 \
    -keyout "$WORK/tls/server.key" -out "$WORK/tls/server.csr"
  printf 'subjectAltName=IP:127.0.0.1\n' >"$WORK/tls/san"
  openssl x509 -req -in "$WORK/tls/server.csr" -CA "$WORK/tls/ca.pem" -CAkey "$WORK/tls/ca.key" -CAcreateserial \
    -days 2 -extfile "$WORK/tls/san" -out "$WORK/tls/server.pem"
} >"$WORK/tls/log" 2>&1 || { cat "$WORK/tls/log" >&2; fail "openssl could not make the demo certificate"; }
mkdir "$WORK/ca"
cp "$WORK/tls/ca.pem" "$WORK/ca/ca.pem"

"$PYTHON" lab/demo_tools.py serve "$WORK/www" --cert "$WORK/tls/server.pem" --key "$WORK/tls/server.key" --port-file "$WORK/port" 2>"$WORK/server.log" &
SERVER=$!
for _ in $(seq 100); do [ ! -s "$WORK/port" ] || break; sleep 0.1; done
[ -s "$WORK/port" ] || fail "the local server did not start: $(cat "$WORK/server.log")"
BASE=https://127.0.0.1:$(cat "$WORK/port")

say "Plain http is refused by design, and so is a certificate from an unknown CA."
t 2 2 provaset content pull --source "http://127.0.0.1:$(cat "$WORK/port")/content" --trust "$WORK/trust" --state "$WORK/state"
says "plain http is not accepted"
t 2 2 provaset content pull --source "$BASE/content" --trust "$WORK/trust" --state "$WORK/state"
says "certificate"

say "With the CA of this run it works."
t 0 8 env SSL_CERT_FILE="$WORK/ca/ca.pem" "$BIN" content pull --source "$BASE/content" --trust "$WORK/trust" --state "$WORK/state"
says "$DETECTIONS loaded, 0 skipped"
# From here on every pull over HTTPS trusts that CA.
pull() { SSL_CERT_FILE="$WORK/ca/ca.pem" "$BIN" content pull "$@"; }

# ------------------------------------------------------------------------------
part "3. Scan from the pulled state, in the container"

wait "$LAB_JOB" || { tail -20 "$WORK/lab.txt" "$WORK/lab.log" >&2; LAB_JOB=; fail "the lab fixtures did not start"; }
LAB_JOB=
RUN_ID=$(run_id)
[ -n "$RUN_ID" ] || fail "the run id of the lab is not in its log"
ok "$(echo "$FIXTURES" | tr , '\n' | wc -l) lab fixtures are running and in the state they claim"

# The file system of ssh-vuln, unpacked, as an offline target.
mkdir "$WORK/rootfs"
docker create --name "provaset-lab-$RUN_ID-export" --label "provaset.lab.run=$RUN_ID" provaset-lab/ssh-vuln:lab >/dev/null
docker export "provaset-lab-$RUN_ID-export" | lab/e2e.py --unpack "$WORK/rootfs" >/dev/null

say "examples/host-rootfs/provaset.yaml with another content source. Nothing else is changed."
sed "s#^  source: .*#  source: $BASE/content#" examples/host-rootfs/provaset.yaml >"$WORK/provaset.yaml"
chmod 0644 "$WORK/provaset.yaml"
docker volume create "$VOLUME" >/dev/null

say "Before the first pull there is no content, and the health check says so."
t 2 2 docker run --rm --network none "${HARDENED[@]}" -v "$VOLUME:/data" "$IMAGE" content status --state /data/state

say "The service: pull over HTTPS, scan the mounted file system, write a report."
t 0 0 docker run -d --name "$SERVICE" --network host "${HARDENED[@]}" --health-interval 1s \
  -e SSL_CERT_FILE=/ca/ca.pem -v "$WORK/ca:/ca:ro" -v "$WORK/provaset.yaml:/config/provaset.yaml:ro" -v "$WORK/trust:/trust:ro" \
  -v "$WORK/rootfs:/host:ro" -v "$VOLUME:/data" "$IMAGE"
for _ in $(seq 150); do
  docker logs "$SERVICE" >"$WORK/service.log" 2>&1
  ! grep -q 'scan round finished' "$WORK/service.log" || break
  [ "$(docker inspect -f '{{.State.Running}}' "$SERVICE")" = true ] || break
  sleep 0.2
done
grep -q 'scan round finished' "$WORK/service.log" || { cat "$WORK/service.log" >&2; fail "the service did not finish a scan round"; }
for _ in $(seq 50); do
  HEALTH=$(docker inspect -f '{{.State.Health.Status}}' "$SERVICE")
  [ "$HEALTH" != healthy ] || break
  sleep 0.2
done
is "$HEALTH" healthy "health of the container"
docker stop "$SERVICE" >/dev/null
is "$(docker inspect -f '{{.State.ExitCode}}' "$SERVICE")" 0 "exit code after docker stop"
t 0 8 docker logs "$SERVICE"
says "stopped"
docker cp "$SERVICE:/data/reports" "$WORK/reports" >/dev/null
REPORT=$(ls "$WORK"/reports/report-*.json)
t 0 6 tools verdicts "$REPORT"
says "rootfs:/host CVE-2024-6387 exposed high"
is "$(tools field "$REPORT" content.verified) $(tools field "$REPORT" content.stale) $(tools field "$REPORT" content.content_version)" "true false 2" "report: verified, stale, content version"

say "The same state in a one-shot scan of an offline and a remote target. The state is mounted read-only."
t 1 60 docker run --rm --network "provaset-lab-$RUN_ID" "${HARDENED[@]}" -v "$VOLUME:/data:ro" -v "$WORK/rootfs:/host:ro" "$IMAGE" \
  scan --target rootfs:/host http://nginx-vuln-on --state /data/state --format table
says "potential"

# ------------------------------------------------------------------------------
part "4. What the scanner refuses"

say "The scan every refusal is followed by. It has to give the same findings each time."
t 1 4 provaset scan --target "rootfs:$WORK/rootfs" --state "$WORK/state" --output "$WORK/before.json"
tools verdicts "$WORK/before.json" | tee "$WORK/before.txt" | tidy

# The last known good set is still active and still scans.
still_good() {
  local version code=0
  version=$(provaset content status --state "$WORK/state" | "$PYTHON" -c 'import json, sys; print(json.load(sys.stdin)["active"]["content_version"])')
  [ "$version" = 2 ] || fail "content version $version is active, expected 2"
  provaset scan --target "rootfs:$WORK/rootfs" --state "$WORK/state" --output "$WORK/after.json" 2>/dev/null || code=$?
  [ "$code" = 1 ] || fail "the scan after a refusal gave exit code $code, expected 1"
  tools verdicts "$WORK/after.json" | cmp -s - "$WORK/before.txt" || fail "the findings changed after a refusal"
  ok "version 2 is still active and gives the same findings"
}
variant() { cp -R "$WORK/www/content" "$WORK/www/$1"; }

say "One byte of the index changed."
variant bad-index
t 0 1 tools flip "$WORK/www/bad-index/index.json" '"content_version": 2' '"content_version": 9'
t 3 2 pull --source "$BASE/bad-index" --trust "$WORK/trust" --state "$WORK/state"
still_good

say "Signed by a key the scanner does not trust. The index is valid otherwise."
variant other-key
cp -R "$WORK/content/detections" "$WORK/other-content"
mkdir "$WORK/other-base" && mv "$WORK/other-content" "$WORK/other-base/detections"
provaforge release --content "$WORK/other-base" --key-file "$WORK/other/dev-other.private.json" --require-provaset --allow-unreviewed >/dev/null 2>&1
cp "$WORK/other-base/index.json" "$WORK/other-base/index.json.sig" "$WORK/www/other-key/"
t 3 2 pull --source "$BASE/other-key" --trust "$WORK/trust" --state "$WORK/state"
says "not trusted"
still_good

say "The same, with the trusted key id written into the signature."
sed 's/dev-other/dev-demo/' "$WORK/other-base/index.json.sig" >"$WORK/www/other-key/index.json.sig"
t 3 2 pull --source "$BASE/other-key" --trust "$WORK/trust" --state "$WORK/state"
says "does not verify"
still_good

say "No signature."
variant no-signature
rm "$WORK/www/no-signature/index.json.sig"
t 3 2 pull --source "$BASE/no-signature" --trust "$WORK/trust" --state "$WORK/state"
says "missing"
still_good

say "An older release, correctly signed."
t 3 2 pull --source "$BASE/older" --trust "$WORK/trust" --state "$WORK/state"
says "lower than the last accepted"
still_good

say "One byte of a detection changed, so that the vulnerable openssh would pass as fixed. The index is intact. A new scanner skips that detection and says so."
variant bad-detection
t 0 1 tools flip "$WORK/www/bad-detection/detections/CVE-2024-6387.json" '"fixed": "1:9.2p1-2+deb12u3"' '"fixed": "1:9.2p1-2+deb12u2"' --after '"id": "debian-12"'
t 0 8 pull --source "$BASE/bad-detection" --trust "$WORK/trust" --state "$WORK/state-new"
says "$((DETECTIONS - 1)) loaded, 1 skipped"
t 0 6 provaset scan --target "rootfs:$WORK/rootfs" --state "$WORK/state-new" --output "$WORK/skipped.json"
says "1 detection(s) were skipped"
is "$(tools field "$WORK/skipped.json" content.detections_skipped.0.id)" CVE-2024-6387 "the report names the skipped detection"

say "A scanner that already holds that detection does not need the damaged copy."
t 0 8 pull --source "$BASE/bad-detection" --trust "$WORK/trust" --state "$WORK/state"
says "$DETECTIONS loaded, 0 skipped"
still_good

say "An expired index, with a maximum age. Correctly signed, newer version number."
variant expired
t 0 1 tools resign "$WORK/www/expired" "$WORK/keys/dev-demo.private.json" --age-days 30 --expired-days 16
t 3 2 pull --source "$BASE/expired" --trust "$WORK/trust" --state "$WORK/state" --max-content-age 240h
says "expired"
still_good

say "The same index without a maximum age is used, and every report says that it is stale."
cp -R "$WORK/state" "$WORK/state-stale"
t 0 9 pull --source "$BASE/expired" --trust "$WORK/trust" --state "$WORK/state-stale"
says "strict mode"
t 1 4 provaset scan --target "rootfs:$WORK/rootfs" --state "$WORK/state-stale" --output "$WORK/stale.json"
is "$(tools field "$WORK/stale.json" content.stale) $(tools field "$WORK/stale.json" strict)" "true true" "report: stale, strict"
t 3 2 provaset scan --target "rootfs:$WORK/rootfs" --state "$WORK/state-stale" --max-content-age 240h

# ------------------------------------------------------------------------------
part "5. The pipeline drafts three detections"

say "Recorded evidence and recorded model outputs. No network, no API key. The scanner lints and tests each result."
t 0 1 "$PYTHON" pipeline/tests/fixtures/tools/seed_cache.py "$WORK/work"
t 0 0 provaforge run --work "$WORK/work" --offline --dry-run --scope pipeline/tests/fixtures/scope.yaml \
  --backend replay --replay-dir pipeline/tests/fixtures/replay --require-provaset \
  --source ids --id CVE-2024-6387 --id CVE-2024-47176 --id CVE-2021-23017
CVES="CVE-2021-23017 CVE-2024-47176 CVE-2024-6387"
for n in 0 1 2; do
  is "$(tools field "$WORK/work/run.json" "results.$n.status") $(tools field "$WORK/work/run.json" "results.$n.provaset")" "assembled passed" \
    "$(tools field "$WORK/work/run.json" "results.$n.id"), result and scanner checks"
done

say "A bare repository stands in for GitHub. Its default branch holds no detection yet."
quiet_git() { git -c user.name=demo -c user.email=demo@localhost -c commit.gpgsign=false -c init.defaultBranch=main "$@" >/dev/null 2>&1 || fail "git $*"; }
quiet_git init --bare "$WORK/origin.git"
quiet_git clone "$WORK/origin.git" "$WORK/operator"
mkdir -p "$WORK/operator/content/detections"
cp content/README.md "$WORK/operator/content/README.md"
quiet_git -C "$WORK/operator" checkout -B main
quiet_git -C "$WORK/operator" add content
quiet_git -C "$WORK/operator" commit -m "Empty content"
quiet_git -C "$WORK/operator" push -u origin main
quiet_git -C "$WORK/operator" remote set-head origin main
MAIN=$(git -C "$WORK/origin.git" rev-parse main)
for id in $CVES; do
  t 0 0 provaforge publish --work "$WORK/work" --repo "$WORK/operator" --id "$id" --no-pr
done
t 0 6 git -C "$WORK/origin.git" for-each-ref --format '%(refname:short)' refs/heads
[ "$(grep -c '^proposals/CVE-' "$WORK/out")" = 3 ] || fail "expected three proposal branches"
ok "three proposal branches"
is "$(git -C "$WORK/origin.git" rev-parse main)" "$MAIN" "the default branch is where it was"
for id in $CVES; do
  branch=$(git -C "$WORK/origin.git" for-each-ref --format '%(refname:short)' "refs/heads/proposals/$id-*")
  is "$(git -C "$WORK/origin.git" diff --name-only main "$branch")" "content/detections/$id.json" "files the proposal changes"
done

# ------------------------------------------------------------------------------
part "6. The review gate, a simulated review, a release"

say "Merged without a review, on a scratch clone. The release step refuses."
quiet_git clone "$WORK/origin.git" "$WORK/reviewer"
quiet_git -C "$WORK/reviewer" checkout -b unreviewed
for id in $CVES; do
  quiet_git -C "$WORK/reviewer" merge --no-ff -m "Merge $id" "origin/$(git -C "$WORK/origin.git" for-each-ref --format '%(refname:short)' "refs/heads/proposals/$id-*")"
done
t 2 5 provaforge release --content "$WORK/reviewer/content" --key-file "$WORK/keys/dev-demo.private.json" --require-provaset
says "provenance.reviewed_by is empty"
[ ! -e "$WORK/reviewer/content/index.json" ] || fail "a refused release wrote an index"
ok "refused, no index was written"

say "The human step, simulated. The name goes into this scratch clone and nowhere else."
quiet_git -C "$WORK/reviewer" checkout main
for id in $CVES; do
  branch=$(git -C "$WORK/origin.git" for-each-ref --format '%(refname:short)' "refs/heads/proposals/$id-*")
  quiet_git -C "$WORK/reviewer" checkout "$branch"
  t 0 0 tools review "$WORK/reviewer/content/detections/$id.json" demo-reviewer
  quiet_git -C "$WORK/reviewer" commit -am "Review $id"
  quiet_git -C "$WORK/reviewer" checkout main
  quiet_git -C "$WORK/reviewer" merge --no-ff -m "Merge $id" "$branch"
done

say "Now the release works, without the development override."
t 0 8 provaforge release --content "$WORK/reviewer/content" --key-file "$WORK/keys/dev-demo.private.json" --require-provaset
quiet_git -C "$WORK/reviewer" add content
quiet_git -C "$WORK/reviewer" commit -m "Release"
quiet_git -C "$WORK/reviewer" push origin main
quiet_git clone --branch main "$WORK/origin.git" "$WORK/www/pipeline"
t 0 8 pull --source "$BASE/pipeline/content" --trust "$WORK/trust" --state "$WORK/state-pipeline"
says "3 loaded, 0 skipped"

# ------------------------------------------------------------------------------
part "7. The pipeline's detections against the samples, on every fixture"

TARGETS=()
for name in ${FIXTURES//,/ }; do TARGETS+=("docker:provaset-lab-$RUN_ID-$name"); done
provaset scan --target "${TARGETS[@]}" --state "$WORK/state" --output "$WORK/samples.json" &
SAMPLES_JOB=$!
code=0
provaset scan --target "${TARGETS[@]}" --state "$WORK/state-pipeline" --output "$WORK/pipeline.json" || code=$?
is "$code" 1 "exit code of the scan with the pipeline's detections"
code=0
wait "$SAMPLES_JOB" || code=$?
is "$code" 1 "exit code of the scan with the samples"
is "$(tools field "$WORK/samples.json" targets.0.findings.0.reviewed) $(tools field "$WORK/pipeline.json" targets.0.findings.0.reviewed)" "false true" "reviewed, sample and pipeline finding"
t 0 200 tools compare --bin "$BIN" --samples "$WORK/content" --pipeline "$WORK/www/pipeline/content" \
  --sample-report "$WORK/samples.json" --pipeline-report "$WORK/pipeline.json" --run-id "$RUN_ID"

say "A case that no fixture covers: nginx.org's own package on Debian 12. Its name is also the name of Debian's source package."
cat >"$WORK/nginx-org.json" <<'EOT'
{"os": {"id": "debian", "version_id": "12", "family": "debian"},
 "pkg": {"nginx": {"version": "1.20.0-1~bookworm", "source": "nginx", "manager": "dpkg", "arch": "amd64"}},
 "product": {"nginx": {"version": "1.20.0"}},
 "nginx": {"version": "1.20.0", "modules": [], "directives": [{"name": "resolver", "args": ["127.0.0.11"], "context": "http"}]}}
EOT
t 1 0 provaset eval --detection "$WORK/content/detections/CVE-2021-23017.json" --facts "$WORK/nginx-org.json"
is "$(tools field "$WORK/out" verdict)" exposed "the sample, which has a product row and rows on nginx-common"
t 0 0 provaset eval --detection "$WORK/www/pipeline/content/detections/CVE-2021-23017.json" --facts "$WORK/nginx-org.json"
is "$(tools field "$WORK/out" verdict)" version_unknown "the pipeline's detection does not take it for Debian's"

printf '\n\ndemo: passed, %d checks in %d s\n' "$CHECKS" "$(($(date +%s) - STARTED))"
