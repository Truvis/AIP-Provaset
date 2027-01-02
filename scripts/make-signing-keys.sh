#!/bin/sh
# Makes the two keys with which content is signed, and gives GitHub the one that
# may only add. For the owner of the repository, once, on their own computer.
#
#   scripts/make-signing-keys.sh OWNER/REPO
#
#   release-YEAR-MONTH   signs what persons have read and approved. Scanners
#                        believe everything that it signs. GitHub does not get it
#                        here: its private half stays on your computer.
#   add-YEAR-MONTH       signs what a program has made and nobody has read.
#                        Scanners take from it what adds something, and nothing
#                        that hides a flaw. GitHub gets its private half.
#
# The private halves lie in ~/provaset-keys, for a disk that you keep offline.
# The public halves are written to content/keys, and a person puts them into the
# repository. GitHub gets a private half with the program gh, when it is there and
# signed in, into an environment that only the default branch can use. Nobody can
# read it there.
#
# Before the first release that persons have read:
#
#   scripts/make-signing-keys.sh --send release --run-as ACCOUNT OWNER/REPO
#
#   --send release|add     give GitHub the newest key of this kind that lies here.
#                          The key for releases goes only where a person has to let
#                          each use through. The script asks GitHub whether that is
#                          so, and sends nothing when it is not
#   --run-as ACCOUNT       with --send release: the account with which the daily run
#                          works. It may not be one that lets releases through.
#                          "none" when there is no daily run
#   --rotate release|add   make a new key beside the one that is there, and say in
#                          which order it is taken into use
#   --no-github            only make the keys, and say what has to be pasted where
#   --help                 this text
#
# It never replaces a key that is there, here or at GitHub, without --rotate and
# --send. Exit code 0: all is done. 2: it is not, and the message says what is
# missing.
set -eu
umask 077
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

repo='' github=yes send='' rotate='' run_as=''
while [ "$#" -gt 0 ]; do
    case $1 in
        --send | --rotate)
            case ${2:-} in release | add) ;; *) fail "$1 needs release or add" ;; esac
            if [ "$1" = --send ]; then send=$2; else rotate=$2; fi
            shift ;;
        --run-as) [ -n "${2:-}" ] || fail "--run-as needs the name of an account, or none"; run_as=$2; shift ;;
        --no-github) github=no ;;
        -h | --help) sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 0 ;;
        -*) fail "unknown option $1" ;;
        *) [ -z "$repo" ] || fail "One repository, and not \"$repo\" and \"$1\""; repo=$1 ;;
    esac
    shift
done
case $repo in
    */*/* | */ | /* | *[!A-Za-z0-9._/-]*) fail "$repo is not of the form OWNER/REPO" ;;
    */*) ;;
    *) fail "Name the repository: scripts/make-signing-keys.sh OWNER/REPO" ;;
esac
case ${run_as%'[bot]'} in *[!A-Za-z0-9_-]*) fail "$run_as is no name of an account" ;; esac
if [ -n "$send" ] && [ -n "$rotate" ]; then fail "--rotate first, and --send when every scanner has the new public half"; fi
command -v openssl >/dev/null 2>&1 || fail "openssl is not installed."
if [ "$github" = yes ] && ! { command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; }; then
    say "The program gh is not here or not signed in."
    github=no
fi
if [ -n "$send" ] && [ "$github" = no ]; then fail "--send needs the program gh, signed in."; fi

month=$(date -u +%Y-%m)
keep=$HOME/provaset-keys
mkdir -p "$keep" "$root/content/keys/only-add"
chmod 0755 "$root/content/keys/only-add"
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
trap 'exit 2' HUP INT TERM

# Of each kind: where the public halves lie, the secret and the environment of GitHub.
public_dir() { if [ "$1" = release ]; then say "$root/content/keys"; else say "$root/content/keys/only-add"; fi; }
secret_of() { if [ "$1" = release ]; then say PROVAFORGE_SIGNING_KEY; else say PROVAFORGE_ADDING_KEY; fi; }
place_of() { if [ "$1" = release ]; then say content-release; else say content-added; fi; }

# newest <kind>: the id of the last key of this kind of which anything is here.
newest() {
    for file in "$(public_dir "$1")/$1"-*.json "$keep/$1"-*.private.json; do
        if [ -e "$file" ]; then basename "$file" .json | sed 's/\.private$//'; fi
    done | sort -u | tail -n 1
}

# both_halves <kind> <id> stops when one half is missing.
both_halves() {
    public=$(public_dir "$1")/$2.json private=$keep/$2.private.json
    if [ ! -e "$public" ] || [ ! -e "$private" ]; then
        fail "Of the key $2 only one half is here: $private and $public belong together. Nothing was made and nothing was sent. Bring the other half back, or make another key with --rotate $1."
    fi
}

# make_key <kind> <id>. Nothing is written before the pair has signed a line.
make_key() {
    openssl genpkey -algorithm ed25519 -outform DER -out "$work/made.der" || fail "openssl made no key."
    # The last 32 bytes of both forms are the key itself. The private half is put together
    # again from what goes into the file, and the public one is taken from that.
    seed=$(tail -c 32 "$work/made.der" | openssl base64 -A)
    { printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'; printf '%s' "$seed" | openssl base64 -A -d; } >"$work/private.der"
    openssl pkey -inform DER -in "$work/private.der" -pubout -outform DER -out "$work/public.der" || fail "openssl cannot read the key that it made."
    tail -c 32 "$work/public.der" >"$work/public"
    if [ "$(wc -c <"$work/private.der")" -ne 48 ] || [ "$(wc -c <"$work/public.der")" -ne 44 ]; then fail "openssl made a key of another length than one has to have. Is the disk full?"; fi
    say "a line to sign" >"$work/line"
    if ! openssl pkeyutl -sign -rawin -in "$work/line" -keyform DER -inkey "$work/private.der" -out "$work/signature" ||
        ! openssl pkeyutl -verify -rawin -in "$work/line" -pubin -keyform DER -inkey "$work/public.der" -sigfile "$work/signature" >/dev/null; then
        fail "The two halves of the new key do not belong together. This needs OpenSSL 3, and here is: $(openssl version)"
    fi
    public=$(public_dir "$1")/$2.json
    printf '{"key_id": "%s", "algorithm": "ed25519", "private_key": "%s"}\n' "$2" "$seed" >"$keep/$2.private.json"
    printf '{"key_id": "%s", "algorithm": "ed25519", "public_key": "%s"}\n' "$2" "$(openssl base64 -A <"$work/public")" >"$public"
    chmod 0644 "$public"
    say "Made $2. Fingerprint: $(openssl dgst -sha256 -r "$work/public" | cut -c1-64)"
}

# ask <path> <filter>: what GitHub says. Exit code 1 when there is no such thing. Every
# other answer stops, because "not known" is not "not there".
ask() {
    if gh api "repos/$repo$1" --jq "$2" 2>"$work/error"; then return 0; fi
    if grep -q 'HTTP 404' "$work/error"; then return 1; fi
    fail "GitHub did not answer about $repo$1: $(tail -n 1 "$work/error")"
}

# has_secret <kind>: whether the environment has one.
has_secret() {
    secret=$(secret_of "$1") code=0
    names=$(ask /actions/secrets '.secrets[].name') || code=$?
    [ "$code" -lt 2 ] || exit 2
    if [ "$code" -eq 0 ] && printf '%s\n' "$names" | grep -qxF "$secret"; then
        fail "GitHub has $secret for the whole repository, where every workflow can read it. Take it out (gh secret delete $secret --repo $repo), and make another key with --rotate $1."
    fi
    code=0
    names=$(ask "/environments/$(place_of "$1")/secrets" '.secrets[].name') || code=$?
    [ "$code" -lt 2 ] || exit 2
    [ "$code" -eq 0 ] && printf '%s\n' "$names" | grep -qxF "$secret"
}

# prepare <kind> makes the environment when there is none, and asks back who and what can
# use it. One that is there is not changed: the request would take its reviewers away.
prepare() {
    place=$(place_of "$1") reviewers='' code=0
    branch=$(ask '' .default_branch) || fail "GitHub knows no repository $repo."
    ask "/environments/$place" .name >/dev/null || code=$?
    [ "$code" -lt 2 ] || exit 2
    if [ "$code" -eq 1 ]; then
        if [ "$1" = release ]; then
            me=$(gh api user --jq .id) || fail "GitHub does not say who you are."
            reviewers=", \"reviewers\": [{\"type\": \"User\", \"id\": $me}]"
        fi
        printf '{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}%s}' "$reviewers" |
            gh api -X PUT "repos/$repo/environments/$place" --input - >/dev/null || fail "GitHub did not make the environment $place."
        gh api -X POST "repos/$repo/environments/$place/deployment-branch-policies" -f "name=$branch" >/dev/null || fail "GitHub did not keep the environment $place to the branch $branch."
    fi
    limits=$(ask "/environments/$place" '.deployment_branch_policy.custom_branch_policies') || fail "GitHub has no environment $place."
    branches=''
    if [ "$limits" = true ]; then branches=$(ask "/environments/$place/deployment-branch-policies" '.branch_policies[].name') || branches=''; fi
    if [ "$limits" != true ] || [ "$branches" != "$branch" ]; then
        fail "The environment $place has to let the branch $branch in and no other. Now it lets in: $(printf '%s' "${branches:-others}" | tr '\n' ' '). No key was sent. Settings, Environments, $place, Deployment branches and tags: choose \"Selected branches and tags\" with $branch alone. Then start this again."
    fi
}

# a_person_in_front stops when nobody has to let a release through, or when the daily run
# could do it itself.
a_person_in_front() {
    people=$(ask /environments/content-release '.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[] | "\(.type) \(.reviewer.login // .reviewer.slug)"') || people=''
    if [ -z "$people" ]; then
        more=''
        if has_secret release; then more=" GitHub has a key for releases there already. Count it as known to others: make another one with --rotate release."; fi
        fail "Nobody has to let a use of the environment content-release through, so whoever can merge a pull request could take the key. No key was sent. Settings, Environments, content-release, Required reviewers: put yourself in. Then start this again.$more"
    fi
    if printf '%s\n' "$people" | grep -q '^Team '; then fail "A team lets releases through, and nobody can see here who is in it. Name persons in the environment content-release. No key was sent."; fi
    case $run_as in none | *'[bot]') return 0 ;; esac # an app cannot be a reviewer
    if printf '%s\n' "$people" | grep -qixF "User $run_as"; then
        fail "$run_as lets releases through, and a run with this account could do it by itself. Give the run an account of its own (docs/RUNBOOK.md section 7.3). No key was sent."
    fi
    may=$(ask "/collaborators/$run_as/permission" .permission) || fail "GitHub knows no account $run_as in $repo. No key was sent."
    if [ "$may" = admin ]; then
        fail "$run_as may change every setting of $repo, also who lets releases through. Give the run an account that may write and no more (docs/RUNBOOK.md section 7.3). No key was sent."
    fi
}

# give <kind> <id>
give() {
    gh secret set "$(secret_of "$1")" --env "$(place_of "$1")" --repo "$repo" <"$keep/$2.private.json" || fail "GitHub did not take the secret $(secret_of "$1")."
    say "GitHub has $(secret_of "$1") in the environment $(place_of "$1"): the key $2."
}

if [ -n "$rotate" ]; then
    id=$rotate-$month n=1
    while [ -e "$keep/$id.private.json" ] || [ -e "$(public_dir "$rotate")/$id.json" ]; do
        n=$((n + 1))
        id=$rotate-$month-$n
    done
    make_key "$rotate" "$id"
    with=''
    if [ "$rotate" = release ]; then with=' --run-as ACCOUNT'; fi
    say ""
    say "The old key is still in use. In this order (docs/RUNBOOK.md section 4.1):"
    say "  1. Put the new public half into the repository: $(public_dir "$rotate" | sed "s#^$root/##")/$id.json"
    say "  2. Give it to every scanner. One that does not have it refuses everything that the new key signs"
    say "  3. scripts/make-signing-keys.sh --send $rotate$with $repo"
    say "  4. When every scanner has taken something that the new key has signed: take the old public half out of the repository and off the scanners"
    say "After a theft the old public half goes first, everywhere (docs/RUNBOOK.md sections 4.2 and 7.3)."
    exit 0
fi

if [ -n "$send" ]; then
    id=$(newest "$send")
    [ -n "$id" ] || fail "There is no key $send-... here yet. scripts/make-signing-keys.sh $repo makes one."
    both_halves "$send" "$id"
    if [ "$send" = release ] && [ -z "$run_as" ]; then
        fail "Name with --run-as the account with which the daily run works. When that is yours, the run can let a release through by itself, and then this key must not go to GitHub (docs/RUNBOOK.md section 7.3). Without a daily run: --run-as none. No key was sent."
    fi
    prepare "$send"
    if [ "$send" = release ]; then a_person_in_front; fi
    if has_secret "$send"; then say "The secret that is there is replaced."; fi
    give "$send" "$id"
    exit 0
fi

# Nothing is made when a key of the kind is anywhere already and not whole here.
for kind in release add; do
    id=$(newest "$kind")
    if [ -n "$id" ]; then
        both_halves "$kind" "$id"
    elif [ "$github" = yes ] && has_secret "$kind"; then
        fail "GitHub has a key in the environment $(place_of "$kind") already, and no half of it is here. Nothing was made and nothing was sent. Bring ~/provaset-keys and the public half back, or make another key with --rotate $kind."
    fi
done
for kind in release add; do
    id=$(newest "$kind")
    if [ -n "$id" ]; then say "$id is there already. It stays."; else make_key "$kind" "$kind-$month"; fi
done
release=$(newest release) add=$(newest add)
say ""
if [ "$github" = yes ]; then
    prepare add
    # Nobody can read there which one it is. After --rotate the newest here is not the one in use.
    if has_secret add; then
        say "GitHub has a key that may only add already. It stays. With --send add it gets the newest one from here: $add"
    else
        give add "$add"
    fi
else
    say "Paste it yourself: Settings, Environments, content-added (only the default branch), new secret PROVAFORGE_ADDING_KEY: the whole text of $keep/$add.private.json"
fi
say "GitHub does not get the key $release here."
say ""
say "Left to do:"
say "  1. Put the public halves into the repository: content/keys/$release.json and content/keys/only-add/$add.json"
say "  2. Move $keep to a disk that you keep offline. Whoever has the release key can sign anything"
say "  3. Hold main: python -m provaforge.daily rule --make in pipeline/ (docs/RUNBOOK.md section 7.3). Without the rule the daily run merges nothing"
say "  4. Switch the daily signing on: gh variable set PROVAFORGE_ADDED_ENABLED --body true --repo $repo. Then start it once: gh workflow run content-added --repo $repo"
say "  5. When that is green, on the computer with the console: git pull, then scripts/take-daily-checks.sh"
say "  6. Before the first release that persons have read: give the daily run an account of its own (docs/RUNBOOK.md section 7.3). Then: scripts/make-signing-keys.sh --send release --run-as ACCOUNT $repo"
