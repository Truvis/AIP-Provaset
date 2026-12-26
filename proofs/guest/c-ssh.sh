# sshd: every switch once off, once on, and the places where a scanner that only runs "sshd -T" would not see it.
. /ap/lib.sh; D=/ap
if command -v apt-get >/dev/null; then printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d; apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server openssh-client openssh-sftp-server iproute2 procps >/dev/null 2>&1
else dnf -q -y --setopt=sslcacert=/ap/ca.crt install openssh-server openssh-clients iproute procps-ng >/dev/null 2>&1; fi
mkdir -p /run/sshd; ssh-keygen -A >/dev/null; for u in lab plain; do id $u >/dev/null 2>&1 || useradd -m $u; done
ssh-keygen -q -t ed25519 -N '' -f /root/k; for u in lab plain; do mkdir -p /home/$u/.ssh; cp /root/k.pub /home/$u/.ssh/authorized_keys; chown -R $u /home/$u/.ssh; chmod 700 /home/$u/.ssh; done
echo "BEGIN|$( (dpkg-query -W openssh-server || rpm -q openssh-server) 2>/dev/null | tr '\t' ' ')|container|$(uname -m)|$(. /etc/os-release; echo $PRETTY_NAME)|"
C=/etc/ssh/sshd_config; cp $C /root/conf; S="ssh -F none -i /root/k -p 2200 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5"
up() { /usr/sbin/sshd -p 2200 -E /tmp/log "$@"; sleep 0.5; }
down() { pkill -x sshd; sleep 0.3; : > /tmp/log; }
offers() { m=$($S -v -o PreferredAuthentications=none $1@127.0.0.1 true 2>&1 | sed -n 's/.*Authentications that can continue: //p' | head -1); case ",$m," in *$2*) r=in;; *) r=no;; esac; echo "A|network|login as $1 with $2|$r|offered: $m"; }
T() { fact "/usr/sbin/sshd -T 2>/dev/null | grep -iE '^($1) '"; }
G='gssapiauthentication|kbdinteractiveauthentication|gssapikeyexchange|usepam'
st sshd-kerberos-login default shut "the file as the package brings it"; up; T "$G"; fact "grep -rhiE '^[[:space:]]*(GSSAPIAuthentication|KbdInteractive|ChallengeResponse)' $C /etc/ssh/sshd_config.d 2>/dev/null"; offers lab gssapi; offers lab keyboard-interactive; down
st sshd-kerberos-login on open "GSSAPIAuthentication yes and KbdInteractiveAuthentication yes in the file"; (printf 'GSSAPIAuthentication yes\nKbdInteractiveAuthentication yes\n'; cat /root/conf) > $C; up; T "$G"; offers lab gssapi; offers lab keyboard-interactive; down
st sshd-kerberos-login off shut "both no at the head of the file"; (printf 'GSSAPIAuthentication no\nKbdInteractiveAuthentication no\n'; cat /root/conf) > $C; up; T "$G"; offers lab gssapi; offers lab keyboard-interactive; down
st sshd-kerberos-login match-block open "no for all, yes in a Match block for one account"; (printf 'GSSAPIAuthentication no\nKbdInteractiveAuthentication no\n'; cat /root/conf; printf '\nMatch User lab\n GSSAPIAuthentication yes\n KbdInteractiveAuthentication yes\n') > $C; up; T "$G"; fact "/usr/sbin/sshd -T -C user=lab,host=x,addr=127.0.0.1 | grep -E '^(gssapiauth|kbdint)'"; offers lab gssapi; offers plain gssapi; down
st sshd-kerberos-login start-option open "the file says no, the program was started with -o GSSAPIAuthentication=yes (SSHD_OPTS)"; (printf 'GSSAPIAuthentication no\n'; cat /root/conf) > $C; up -o GSSAPIAuthentication=yes; T "$G"; fact "ps -o args= -C sshd | head -1"; offers lab gssapi; down
st sshd-kerberos-login old-process open "the file says no since a moment ago, sshd was not started again"; (printf 'GSSAPIAuthentication yes\n'; cat /root/conf) > $C; up; sleep 1.5; (printf 'GSSAPIAuthentication no\n'; cat /root/conf) > $C; T "$G"; fact "echo file \$(stat -c %Y $C) process \$(stat -c %Y /proc/\$(pgrep -xo sshd))"; offers lab gssapi; down
st sshd-kerberos-login second-sshd open "a second sshd with a file of its own"; cp $C /root/conf2; (printf 'GSSAPIAuthentication yes\nPidFile /tmp/p2\n'; cat /root/conf) > /root/conf2; up -f /root/conf2; T "$G"; fact "ps -o args= -C sshd | head -1"; offers lab gssapi; down; cp /root/conf $C

tun() { m=$($S -v -w any:any $1@127.0.0.1 true 2>&1 | grep -iE 'rejected|prohibited|open failed|free: tun' | head -1 | cut -c1-120); r=$(grep -iE 'tun_open|refused tun' /tmp/log | tail -1 | cut -c1-140); case "$m$r" in *sys_tun_open*) a=in;; *) a=no;; esac; echo "A|$1|ssh -w any:any (ask for a tunnel)|$a|client: $m; server: ${r:-does not touch the tunnel device}"; }
for v in default no yes point-to-point ethernet; do case $v in default|no) s=shut;; *) s=open;; esac
st sshd-tunnel $v $s "PermitTunnel $v"; (echo "LogLevel DEBUG1"; [ $v = default ] || echo "PermitTunnel $v"; cat /root/conf) > $C; up; T permittunnel; tun lab; down; done
st sshd-tunnel match-block open "PermitTunnel yes only in a Match block"; (echo "LogLevel DEBUG1"; cat /root/conf; printf '\nMatch User lab\n PermitTunnel yes\n') > $C; up; T permittunnel; tun lab; tun plain; down
st sshd-tunnel disable-forwarding open "DisableForwarding yes together with PermitTunnel yes"; (printf 'LogLevel DEBUG1\nDisableForwarding yes\nPermitTunnel yes\n'; cat /root/conf) > $C; up; T 'permittunnel|disableforwarding'; tun lab; down; cp /root/conf $C

sf() { ( sleep 2; echo quit ) | sftp -F none -i /root/k -P 2200 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -b - $1@127.0.0.1 >/dev/null 2>&1 & sleep 1; p=$(ps -u $1 -o args= | grep -iE 'sftp|sshd' | tr '\n' ';' | cut -c1-140); wait; case "$p" in *sftp-server*) a=no;; *) a=in;; esac; echo "A|$1|sftp: is the built-in internal-sftp used|$a|programs: $p"; }
st sshd-internal-sftp default shut "the file as the package brings it"; up; T 'subsystem|forcecommand'; sf lab; down
st sshd-internal-sftp subsystem open "Subsystem sftp internal-sftp"; (echo 'Subsystem sftp internal-sftp'; grep -v '^Subsystem' /root/conf) > $C; up; T 'subsystem|forcecommand'; sf lab; down
st sshd-internal-sftp match-block open "ForceCommand internal-sftp in a Match block"; (cat /root/conf; printf '\nMatch User lab\n ForceCommand internal-sftp\n') > $C; up; T 'subsystem|forcecommand'; sf lab; sf plain; down; cp /root/conf $C
st sshd-internal-sftp key-line open "command=\"internal-sftp\" in authorized_keys of an account"; sed -i 's/^/command="internal-sftp" /' /home/lab/.ssh/authorized_keys; up; T 'subsystem|forcecommand'; sf lab; down; cp /root/k.pub /home/lab/.ssh/authorized_keys
st sshd-none-in-match default shut "no Match block"; T 'banner|authorizedprincipalsfile|trustedusercakeys'; fact "grep -ciE '^[[:space:]]*Match' $C; grep -rciE '^[[:space:]]*Match' /etc/ssh/sshd_config.d"
b() { : > /tmp/log; up -o LogLevel=DEBUG3; $S $1@127.0.0.1 true 2>/dev/null; l=$(grep -E 'auth2_read_banner' /tmp/log | tail -2 | tr '\n' ';' | cut -c1-200); case "$l" in *anner*) a=in;; *) a=no;; esac; echo "A|$1|a login: does sshd take the word none as a file|$a|log: $l"; down; }
b lab
st sshd-none-in-match on open "Match User lab with Banner none and AuthorizedPrincipalsFile none"; (cat /root/conf; printf '\nMatch User lab\n Banner none\n AuthorizedPrincipalsFile none\n') > $C; T 'banner|authorizedprincipalsfile'; fact "/usr/sbin/sshd -T -C user=lab,host=x,addr=127.0.0.1 | grep -E '^(banner|authorizedprincipalsfile)'"; b lab; cp /root/conf $C
st sshd-redhat-kerberos-code build shut "the option GSSAPIIndicators, only known where the code is built in"; fact "grep -c -i indicator /usr/lib/openssh/sshd-session /usr/lib/openssh/sshd-auth /usr/sbin/sshd /usr/libexec/openssh/sshd-session 2>/dev/null"
m=$(/usr/sbin/sshd -T -o "GSSAPIIndicators x" 2>&1 | grep -iE 'indicators' | head -1); case "$m" in *"Bad conf"*) a=no;; *) a=in;; esac; echo "A|root|sshd -T -o GSSAPIIndicators=x|$a|$m"
echo "END|"
