#!/bin/bash
# Runs the whole test suite of a branch on GitHub's machines (free, 4 processors per job, all jobs side by side).
# Use: ci.sh BRANCH [--start|--wait]     without a word: start and wait. Exit 0 = all green, 1 = something red, 2 = not started.
# It pushes the last COMMIT of the branch. What is not committed is not tested.
b=$1; how=${2:-both}; repo=Truvis/AIP-Provaset
cd /home/user/vscan || exit 2
sha=$(git rev-parse -q --verify refs/heads/$b) || { echo "no branch $b"; exit 2; }
if [ "$how" != --wait ]; then
  bad='WRITE THE PRIVATE WORDS HERE' # addresses, names of machines and people
  new=$(git log -p --no-merges --format='commit %h%n%an %ae%n%B' $sha --not --remotes=origin)
  hit=$(printf '%s\n' "$new" | grep -a '^+\|^ *[A-Za-z]' | grep -a -n -i -E "$bad" | head -3)
  key=$(printf '%s\n' "$new" | grep -a '^+' | grep -a -c -E '^\+(-----BEGIN [A-Z ]*PRIVATE KEY-----)$')
  if [ -n "$hit" ] || [ "$key" -gt 0 ]; then echo "NOT pushed, a private word: $hit keys:$key"; exit 2; fi
  git push -q origin $sha:refs/heads/$b || { echo "push refused"; exit 2; }
  git fetch -q origin +refs/heads/$b:refs/remotes/origin/$b
  gh api -X POST repos/$repo/actions/workflows/ci.yml/dispatches -f ref=$b || exit 2
  echo "started for $b at ${sha:0:8}"
  sleep 12
  [ "$how" = --start ] && exit 0
fi
id=
for i in $(seq 1 10); do
  id=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?branch=$b&head_sha=$sha&per_page=1" --jq '.workflow_runs[0].id // empty'); [ -n "$id" ] && break; sleep 6
done
[ -z "$id" ] && { echo "no run found for $b at ${sha:0:8}"; exit 2; }
echo "https://github.com/$repo/actions/runs/$id"
end=$((SECONDS+${CI_WAIT:-3000}))
while [ $SECONDS -lt $end ]; do
  s=$(gh api repos/$repo/actions/runs/$id --jq '.status+" "+(.conclusion // "")' 2>/dev/null)
  case "$s" in completed*) break;; esac; sleep 25
done
gh api "repos/$repo/actions/runs/$id/jobs?per_page=50" --jq '.jobs[]|[.conclusion // .status,.name,.id]|@tsv'
case "$s" in "completed success") exit 0;; completed*) ;; *) echo "still running, ask again with --wait"; exit 1;; esac
for j in $(gh api "repos/$repo/actions/runs/$id/jobs?per_page=50" --jq '.jobs[]|select(.conclusion=="failure")|.id'); do
  echo "== job $j"; gh api repos/$repo/actions/jobs/$j/logs 2>/dev/null | sed 's/^[0-9TZ:.-]* //' | grep -a -E -A12 '^\s*--- FAIL|^FAIL|panic:|^FAILED|^E  |##\[error\]|DATA RACE' | head -${CI_LINES:-120}
done
exit 1
