#!/bin/bash
# usage: gitstats.sh <bare repo> [path...]
R=$1; shift
echo "== $R paths: $*"
echo "first commit: $(git -C $R log --reverse --format='%ad' --date=short -- "$@" | head -1)  last: $(git -C $R log -1 --format='%ad' --date=short -- "$@")"
echo "total commits: $(git -C $R rev-list --count HEAD -- "$@")"
for y in 2022 2023 2024 2025 2026; do
  c=$(git -C $R rev-list --count --since="$y-01-01" --until="$y-12-31T23:59:59" HEAD -- "$@")
  a=$(git -C $R log --since="$y-01-01" --until="$y-12-31T23:59:59" --format='%aN' -- "$@" | sort | uniq -c | sort -rn)
  na=$(echo "$a" | grep -c . )
  nh=$(echo "$a" | grep -v -i -E 'bot|dependabot|renovate|github-actions|actions-user' | grep -c .)
  n10=$(echo "$a" | grep -v -i -E 'bot|dependabot|renovate|github-actions|actions-user' | awk '$1>=10' | grep -c .)
  botc=$(echo "$a" | grep -i -E 'bot|dependabot|renovate|github-actions|actions-user' | awk '{s+=$1} END{print s+0}')
  echo "$y: commits=$c authors=$na human_authors=$nh humans_ge10=$n10 bot_commits=$botc"
done
echo "top 2026 authors:"; git -C $R log --since="2026-01-01" --format='%aN' -- "$@" | sort | uniq -c | sort -rn | head -12
