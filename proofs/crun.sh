#!/bin/bash
# crun.sh <image> <test> [more docker arguments]: runs guest/c-<test>.sh in a fresh container, keeps out/<image>-<test>.txt
cd "$(dirname "$0")"; i=$1; t=$2; shift 2; n=$(echo $i | tr ':/' '--'); o=out/$n-$t.txt; d=$(mktemp -d); cp guest/lib.sh guest/ask.py guest/c-$t.sh "$d/"; cp /root/.ccr/ca-bundle.crt "$d/ca.crt" 2>/dev/null
timeout ${AP_LIMIT:-900} docker run --rm --name provaset-ap-c-$n-$t -v "$d:/ap" "$@" $i nice -n 15 sh /ap/c-$t.sh > $o 2> ${o%.txt}.err; rm -rf "$d"
echo "$i $t: $(grep -c '^A|' $o) answers, $(grep -c '^@@' $o) states, $(tail -1 $o | cut -c1-80)"
