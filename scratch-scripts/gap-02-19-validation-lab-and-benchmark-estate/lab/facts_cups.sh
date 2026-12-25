echo "pkg=$(dpkg-query -W -f='${Version}' cups-browsed)"
echo "conf=$(grep -E '^[[:space:]]*BrowseRemoteProtocols' /etc/cups/cups-browsed.conf | tr '\n' ';')"
echo "conf_commented_default=$(grep -E '^#[[:space:]]*BrowseRemoteProtocols' /etc/cups/cups-browsed.conf | head -2 | tr '\n' ';')"
echo "svc_before=$(pgrep -c cups-browsed)"
/usr/sbin/cupsd >/dev/null 2>&1; sleep 1
(/usr/sbin/cups-browsed >/tmp/cb.log 2>&1 &) ; sleep 3
echo "svc_running=$(pgrep -c cups-browsed)"
echo "udp631=$(ss -H -lunp 2>/dev/null | grep ':631 ' | awk '{print $4" "$6}' | tr '\n' ';')"
echo "log=$(head -3 /tmp/cb.log | tr '\n' '|' | cut -c1-200)"
