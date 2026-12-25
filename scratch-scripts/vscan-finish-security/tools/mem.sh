#!/bin/bash
# name memMB timeout targets...
S=/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-security
n=$1; m=$2; t=$3; shift 3
start=$(date +%s)
timeout $t docker run --name vsec-$n --memory ${m}m --memory-swap ${m}m --cpus 2 --user 0 --network none --tmpfs /tmp -v $S/vscan-static:/v:ro -v $S:/s:ro -v ${CONTENT:-/home/user/vscan/content}:/c:ro alpine:3.19.1 /v scan "$@" --content /c --allow-unsigned --format table > $S/out.$n 2> $S/err.$n
rc=$?; end=$(date +%s)
echo "== $n rc=$rc secs=$((end-start)) oom=$(docker inspect -f '{{.State.OOMKilled}} exit={{.State.ExitCode}} running={{.State.Running}}' vsec-$n)"
docker stats --no-stream --format 'cpu={{.CPUPerc}} mem={{.MemUsage}}' vsec-$n 2>/dev/null
docker rm -f vsec-$n >/dev/null; wc -c < $S/out.$n; tail -3 $S/err.$n | cut -c1-300
