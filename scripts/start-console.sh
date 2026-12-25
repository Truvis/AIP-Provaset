#!/bin/sh
# Starts the web console of Provaset.
#
#   scripts/start-console.sh
#
# THIS SCRIPT IS PREPARED FOR A LATER VERSION. When the console is not part of
# this build yet, the script says so and leaves nothing behind.
#
# What it does: it makes a directory for the console with its own master key,
# starts the console in a container and prints how to open it. The console
# listens on 127.0.0.1 only, so no other machine can reach it. From your own
# computer you open it through SSH, and the script prints the command.
#
# The first page asks for a setup token. It is shown here and works once.
#
#   --help   this text
#
# Exit code 0: the console runs. 2: it did not start. 4: this build has no
# console yet.
set -eu
SCRIPTS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPTS_DIR/lib/common.sh"

case ${1:-} in
    '') ;;
    -h | --help) help; exit 0 ;;
    *) usage_error "unknown option $1" ;;
esac
refuse_sudo
need_install

container=provaset-console
console_dir=$DATA_DIR/console
user=$(scanner_uid):$(scanner_gid)
made=no

no_console() {
    dk rm -f -v "$container" >/dev/null 2>&1 || true
    if [ "$made" = yes ]; then rm -rf -- "$DATA_DIR/console"; fi
    note_run "this build has no console"
    say ""
    say "THIS BUILD HAS NO CONSOLE YET. $1"
    say "Nothing was left behind. Everything else works from the command line: see docs/VM_TESTING.md."
    exit 4
}
log() { dk logs "$container" 2>&1 | plain; }
how_to_open() {
    say ""
    say "The console runs. It can be reached from this machine only: https://localhost:8443"
    say "To open it on your own computer, type this there and leave the window open:"
    say "  ssh -L 8443:127.0.0.1:8443 $(id -un)@ADDRESS-OF-THIS-MACHINE"
    say "Then open https://localhost:8443 in the browser. It warns about the certificate, because the"
    say "console made it itself. Compare the fingerprint before you go on."
    say ""
    log | sed -n -e '/fingerprint in the browser/{p;n;p;}' -e '/setup token/{p;n;p;}'
    say ""
    say "Stop it with scripts/stop-console.sh. Its data stays in $console_dir."
}

if [ "$(dk container inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = true ]; then
    say "The console runs already."
    how_to_open
    exit 0
fi
contained --network none "$SCANNER_IMAGE" console --help >/dev/null 2>&1 || no_console "The scanner does not know the command \"console\"."

if [ ! -e "$console_dir/console.yaml" ]; then
    step "Make the directory of the console"
    [ ! -e "$console_dir" ] || [ -z "$(ls -A -- "$console_dir")" ] || fail "$console_dir is not complete." "Move it away and start this script again."
    made=yes
    mkdir -p "$console_dir"
    chmod 0700 "$console_dir"
    give_to_scanner "$console_dir"
    # The console sees the directory as /console, and the configuration that it
    # writes names that path.
    contained --network none --user "$user" --mount "type=bind,source=$console_dir,target=/console" \
        "$SCANNER_IMAGE" console init --dir /console >/dev/null || no_console "It cannot make its configuration."
    [ "$(grep -c '^  source: ' "$console_dir/console.yaml")" -eq 1 ] || no_console "Its configuration is not the one that this script knows."
    sed -i 's#^  source: .*#  source: /content#' "$console_dir/console.yaml"
    cp -- "$DATA_DIR"/trust/*.json "$console_dir/trust/"
    give_to_scanner "$console_dir"
    say "Made $console_dir. The file master.key in it protects the stored SSH keys: keep a copy in a safe place."
fi

step "Start the console"
dk rm -f -v "$container" >/dev/null 2>&1 || true
# The container shares the network of this machine, like a scan over SSH. The
# configuration makes the console listen on 127.0.0.1 only.
dk run -d --name "$container" --restart unless-stopped --network host --no-healthcheck \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 2560m --pids-limit 512 --tmpfs /tmp \
    --log-opt max-size=10m --log-opt max-file=3 --user "$user" \
    --mount "type=bind,source=$console_dir,target=/console" \
    --mount "type=bind,source=$DATA_DIR/content,target=/content,readonly" \
    "$SCANNER_IMAGE" console --config /console/console.yaml >/dev/null

tries=0
until log | grep -q 'is ready at '; do
    tries=$((tries + 1))
    if [ "$tries" -ge 30 ] || [ "$(dk container inspect -f '{{.State.Running}}' "$container")" != true ]; then
        log | tail -n 5 | sed 's/^/  /'
        dk rm -f -v "$container" >/dev/null
        note_run "the console did not start"
        fail "The console did not start, for the reason above."
    fi
    sleep 1
done
sleep 1
missing=$(log | sed -n 's/.*this build is not complete.* parts="\{0,1\}\([^"]*\).*/\1/p' | tail -n 1)
case ", $missing," in
    *", Setup,"* | *", Auth,"*) no_console "The program is prepared for it, and nobody can sign in, because these parts are not built: $missing." ;;
esac
[ -z "$missing" ] || warn "This console is not complete. These parts answer with an error: $missing"
note_run "started"
how_to_open
