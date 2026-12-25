echo "pkg=$(dpkg-query -W -f='${Version}' openssh-server)"
mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1
echo "effective_logingracetime=$(/usr/sbin/sshd -T 2>/dev/null | awk '/^logingracetime/{print $2}')"
/usr/sbin/sshd; sleep 0.5
exec 3<>/dev/tcp/127.0.0.1/22; IFS= read -r -t 3 b <&3; echo "banner=$b"
