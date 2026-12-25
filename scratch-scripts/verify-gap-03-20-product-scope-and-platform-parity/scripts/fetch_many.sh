#!/bin/bash
# usage: fetch_many.sh outdir name url [name url ...]
out="$1"; shift
while [ $# -gt 1 ]; do
  n="$1"; u="$2"; shift 2
  ( python3 -I /home/user/cve-scanner-research/tools/fetch_text.py "$u" --max 400000 > "$out/$n.txt" 2> "$out/$n.err" ) &
done
wait
for f in "$out"/*.err; do echo "$(basename $f): $(head -1 $f)"; done
