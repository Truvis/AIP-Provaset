#!/bin/bash
# usage: fetchmany.sh name url [name url ...]
S=/tmp/claude-0/s/972188543131/scratchpad/gap-06-23-collection-layer-discovery-and-credentialed-col
while [ $# -gt 1 ]; do
  n=$1; u=$2; shift 2
  ( python3 -I /home/user/cve-scanner-research/tools/fetch_text.py "$u" --max 60000 > $S/pages/$n.txt 2>&1; echo "$n: $(head -1 $S/pages/$n.txt | cut -c1-100) size=$(wc -c < $S/pages/$n.txt)" ) &
done
wait
