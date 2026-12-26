# lib.sh: the few words the proofs are written in. Lines it prints are read by ../read.py:
#   @@|condition|state|open or shut|what was done to get there     a new state
#   F|command|what the machine showed (the facts a scanner would read)
#   A|who|question|in or no|detail                                  a harmless call and its answer
# who: plain = an ordinary account, no extra group. lab = the first account of the installer with its groups.
#      box = root of a container with the rights Docker gives by default. boxall = root of a --privileged container. root = root.
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH LC_ALL=C PYTHONDONTWRITEBYTECODE=1
D=/run/ap
st() { echo "@@|$1|$2|$3|$4"; }
fact() { o=$(timeout 60 sh -c "$1" 2>&1 | head -c 900 | tr '\n' '~'); echo "F|$1|$o"; }
BOX=chown,dac_override,fowner,fsetid,kill,setgid,setuid,setpcap,net_bind_service,net_raw,sys_chroot,mknod,audit_write,setfcap
as() { w=$1; shift
 case $w in
  root) timeout 120 python3 -SsE $D/ask.py "$@";;
  box) timeout 120 setpriv --bounding-set "-all,+$(echo $BOX | sed 's/,/,+/g')" --inh-caps -all python3 -SsE $D/ask.py "$@";;
  boxall) timeout 120 unshare -m -n -p -f python3 -SsE $D/ask.py "$@";;
  *) timeout 120 runuser -u $w -- python3 -SsE $D/ask.py "$@";;
 esac 2>&1 | sed "s/^/A|$w|/"; }
mods() { cut -d' ' -f1 /proc/modules | sort; }
hostdo() { echo "HOST|$1"; sleep "${2:-6}"; udevadm settle -t 60 2>/dev/null; }
