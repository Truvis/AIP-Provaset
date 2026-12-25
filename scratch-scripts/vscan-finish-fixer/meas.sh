/tmp/claude-0/s/972188543131/scratchpad/vscan-t facts --target rootfs:$1 >/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-fixer/o.json &
p=$!
max=0
while kill -0 $p 2>/dev/null; do for c in $(pgrep -f vscan-rpmdb-reader); do r=$(awk '/VmHWM/{print $2}' /proc/$c/status 2>/dev/null); d=$(awk '/VmData/{print $2}' /proc/$c/status 2>/dev/null); [ "${r:-0}" -gt $max ] && max=$r; echo "$r $d"; done; done | sort -n | tail -1
