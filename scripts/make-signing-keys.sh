#!/bin/sh
# Makes the two keys with which GitHub signs content, and gives GitHub the
# private halves. For the owner of the repository, once, on their own computer.
#
#   scripts/make-signing-keys.sh OWNER/REPO
#
#   release-YEAR-MONTH   signs what persons have read and approved. Scanners
#                        believe everything that it signs.
#   add-YEAR-MONTH       signs what a program has made and nobody has read.
#                        Scanners take from it what adds something, and nothing
#                        that hides a flaw.
#
# The private halves go to GitHub with the program gh, when it is there and
# signed in: each into an environment of its own that only the default branch
# can use. Nobody can read them there. A copy stays in ~/provaset-keys, for a
# disk that you keep offline. The public halves are written to content/keys, and
# a person puts them into the repository.
#
#   --no-github   only make the keys, and say what has to be pasted where
#   --help        this text
#
# It never replaces a key that is there. Exit code 0: all is done. 2: it is not, and
# the message says what is missing.
set -eu
umask 077
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

repo='' github=yes
while [ "$#" -gt 0 ]; do
    case $1 in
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
command -v openssl >/dev/null 2>&1 || fail "openssl is not installed."
if [ "$github" = yes ] && ! { command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; }; then
    say "The program gh is not here or not signed in, so you paste the private halves yourself."
    github=no
fi

month=$(date -u +%Y-%m)
keep=$HOME/provaset-keys
mkdir -p "$keep" "$root/content/keys/only-add"
chmod 0755 "$root/content/keys/only-add"

# make_key <id> <file of the public half in the repository>
make_key() {
    private=$keep/$1.private.json
    if [ -e "$private" ] || [ -e "$2" ]; then
        if [ ! -e "$private" ] || [ ! -e "$2" ]; then fail "Of the key $1 only one half is here: $private and $2 belong together."; fi
        say "$1 is there already. It stays."
        return
    fi
    openssl genpkey -algorithm ed25519 -outform DER -out "$keep/$1.der"
    # The last 32 bytes of both forms are the key itself.
    seed=$(tail -c 32 "$keep/$1.der" | openssl base64 -A)
    public=$(openssl pkey -inform DER -in "$keep/$1.der" -pubout -outform DER | tail -c 32 | openssl base64 -A)
    rm -f -- "$keep/$1.der"
    printf '{"key_id": "%s", "algorithm": "ed25519", "private_key": "%s"}\n' "$1" "$seed" >"$private"
    printf '{"key_id": "%s", "algorithm": "ed25519", "public_key": "%s"}\n' "$1" "$public" >"$2"
    chmod 0644 "$2"
    say "Made $1. Fingerprint: $(printf '%s' "$public" | openssl base64 -A -d | openssl dgst -sha256 -r | cut -c1-64)"
}

# give <key id> <name of the secret> <environment>
give() {
    if [ "$github" = no ]; then
        say "  Settings, Environments, $3 (only the default branch), new secret $2: the whole text of $keep/$1.private.json"
        return
    fi
    printf '{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}' |
        gh api -X PUT "repos/$repo/environments/$3" --input - >/dev/null || fail "GitHub did not make the environment $3."
    branch=$(gh api "repos/$repo" --jq .default_branch)
    gh api "repos/$repo/environments/$3/deployment-branch-policies" --jq '.branch_policies[].name' | grep -qxF "$branch" ||
        gh api -X POST "repos/$repo/environments/$3/deployment-branch-policies" -f "name=$branch" >/dev/null || fail "GitHub did not keep the environment $3 to the branch $branch."
    gh secret set "$2" --env "$3" --repo "$repo" <"$keep/$1.private.json" || fail "GitHub did not take the secret $2."
    say "GitHub has $2 in the environment $3."
}

make_key "release-$month" "$root/content/keys/release-$month.json"
make_key "add-$month" "$root/content/keys/only-add/add-$month.json"
say ""
give "release-$month" PROVAFORGE_SIGNING_KEY content-release
give "add-$month" PROVAFORGE_ADDING_KEY content-added
say ""
say "Left to do:"
say "  1. Put the public halves into the repository: content/keys/release-$month.json and content/keys/only-add/add-$month.json"
say "  2. Move $keep to a disk that you keep offline. Whoever has the release key can sign anything"
say "  3. Switch the daily signing on: gh variable set PROVAFORGE_ADDED_ENABLED --body true --repo $repo"
say "  4. Before the first release that persons have read: put yourself as a required reviewer into the environment content-release (docs/RUNBOOK.md section 1)"
