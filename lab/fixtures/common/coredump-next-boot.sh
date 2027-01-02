#!/bin/sh
# Prints what the next boot would set for the two kernel settings that decide
# CVE-2025-4598. "systemd-sysctl --cat-config" shows the files in the order in
# which systemd reads them, and the last assignment wins. It changes nothing.
for tool in /usr/lib/systemd/systemd-sysctl /lib/systemd/systemd-sysctl; do
    [ -x "$tool" ] && break
done
if [ ! -x "$tool" ]; then
    echo "no systemd-sysctl"
    exit 0
fi
"$tool" --cat-config | awk -F= '
    /^[[:space:]]*[#;]/ || NF < 2 { next }
    {
        key = $1
        gsub(/[[:space:]]/, "", key)
        sub(/^-/, "", key)
        gsub("/", ".", key)
        value = substr($0, index($0, "=") + 1)
        sub(/^[[:space:]]+/, "", value)
        set[key] = value
    }
    END {
        dumpable = ("fs.suid_dumpable" in set) ? set["fs.suid_dumpable"] : "not set"
        pattern = ("kernel.core_pattern" in set) ? set["kernel.core_pattern"] : "not set"
        if (pattern ~ /systemd-coredump/) pattern = "systemd-coredump"
        print "suid_dumpable: " dumpable ", core_pattern: " pattern
    }'
