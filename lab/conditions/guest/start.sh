. /run/ap/lib.sh
chmod 755 /run/ap; chmod 644 /run/ap/*
udevadm settle -t 120
echo "BEGIN|$(uname -r)|$(uname -v)|$(uname -m)|$(. /etc/os-release; echo $PRETTY_NAME)|$(cat /proc/cmdline)"
t=$(sed -n 's/.*aptest=\([a-z0-9-]*\).*/\1/p' /proc/cmdline)
. /run/ap/t-$t.sh
echo "END|$(cut -d' ' -f1 /proc/uptime)"
