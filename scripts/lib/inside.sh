# shellcheck shell=sh disable=SC2034,SC2154 # the scripts use the names set here, and set the others
# common.sh reads this file last when the scripts run inside the helper image
# (compose.yaml), where there is no Docker. It does nothing by itself.
#
# get-version-data.sh and update-content.sh are the same on a machine and in
# the image. On a machine each tool runs in a container of its own with the
# mounts that it needs. Here "contained" reads the same options, puts the real
# path in the place of each mount, and calls the tool. What those options keep
# apart, compose.yaml keeps apart: the container with a way to the internet has no
# key, and the container with the key that signs has no network.

GET_DATA='The container fetch'
ACCEPT_DATA='accept          in a terminal of the container fetch'
SIGN_AGAIN='It is signed again every day.'
CUT_OFF='When the container is stopped, the next start goes on there.'
PUBLISHED=${PROVASET_PUBLISHED:-/published}

refuse_sudo() { :; }
need_docker() { :; }
need_install() { :; }
have_image() { :; }
version_data_too_old() { :; } # the next run is a day away at most

# inside_path <text> puts the real path in the place of one below a mount.
inside_path() {
    found=$1
    while IFS=' ' read -r target source; do
        [ -n "$target" ] || continue
        case $1 in
            "$target") found=$source ;;
            "$target"/*) found=$source/${1#"$target"/} ;;
        esac
    done <<PLACES
$places
PLACES
    printf '%s' "$found"
}

contained() {
    places='' settings=''
    while [ "$#" -gt 0 ]; do
        case $1 in
            --mount)
                target=$(printf '%s' "$2" | sed -n 's/.*target=\([^,]*\).*/\1/p') source=$(printf '%s' "$2" | sed -n 's/.*source=\([^,]*\).*/\1/p')
                if [ -n "$source" ]; then places="$places$target $source
"; fi
                shift ;;
            --env) settings="$settings$2
"; shift ;;
            --network | --user) shift ;;
            -i) ;;
            "$SCANNER_IMAGE") shift; set -- provaset "$@"; break ;;
            "$TOOLS_IMAGE") shift; break ;;
            *) fail "scripts/lib/inside.sh does not know the option $1." ;;
        esac
        shift
    done
    left=$#
    while [ "$left" -gt 0 ]; do
        set -- "$@" "$(inside_path "$1")"
        shift
        left=$((left - 1))
    done
    (
        while IFS= read -r setting; do
            [ -n "$setting" ] || continue
            value=$(inside_path "${setting#*=}")
            export "${setting%%=*}=$value"
        done <<SETTINGS
$settings
SETTINGS
        exec "$@"
    )
}

# sign_version_data hands the new data over to the container that can sign, and
# waits for its answer.
sign_version_data() {
    request=$(date +%s)-$$
    say ""
    say "The container sign takes over: it checks the data and signs it."
    printf '%s\n' "$request" >"$DATA_DIR/request.new"
    mv -- "$DATA_DIR/request.new" "$DATA_DIR/request"
    waited=0 answered='' code=''
    until [ "$answered" = "$request" ]; do
        [ "$waited" -lt "${PROVASET_SIGN_WAIT:-3600}" ] || fail "The container sign has not answered for an hour. Does it run?" "What was in use stays in use."
        sleep 2
        waited=$((waited + 2))
        if [ -s "$PUBLISHED/status/answer" ]; then read -r answered code <"$PUBLISHED/status/answer" || true; fi
    done
    [ "$code" = 0 ] || fail "The new version data was not signed. What was in use stays in use." "The log of the container sign says why."
    say "Signed. The console takes it within a minute."
}
