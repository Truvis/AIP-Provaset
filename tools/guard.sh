#!/bin/bash
# Keeps room on the disk. Clears only build cache that can be made again. Ends (and so reports) when that is not enough.
free() { df --output=avail -m / | tail -1 | tr -d ' '; }
cache() { find /root/.cache/go-build -type f -mmin +$1 -delete 2>/dev/null; }
end=$((SECONDS+7000)); last=-9999
while [ $SECONDS -lt $end ]; do
  f=$(free)
  if [ "$f" -lt 5000 ] && [ $((SECONDS-last)) -gt 300 -o "$f" -lt 2500 ]; then
    last=$SECONDS
    cache 120; [ "$(free)" -lt 5000 ] && cache 90
    [ "$(free)" -lt 5000 ] && docker builder prune -f --filter until=60m >/dev/null 2>&1
    [ "$(free)" -lt 2500 ] && cache 65
    echo "$(date -u +%H:%M) had $f MB, now $(free) MB"
    if [ "$(free)" -lt 2000 ]; then echo "NOT ENOUGH: $(free) MB free"; du -sm /root/.cache/go-build /var/lib/docker /tmp/Test* /tmp/claude-0/s/972188543131/scratchpad/* 2>/dev/null | sort -n | tail -8; exit 2; fi
  fi
  sleep 30
done
echo "$(date -u +%H:%M) time is up, $(free) MB free"
