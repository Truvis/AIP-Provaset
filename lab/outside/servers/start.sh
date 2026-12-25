#!/bin/sh
# Starts what is there, each on a port of its own, with the setting of the
# distribution where possible. HIDE=yes switches the talkative greetings off.
mkdir -p /run/sshd /run/nginx /etc/dropbear /run/lighttpd /srv/www /run/mysqld /run/apache2 /run/proftpd
ssh-keygen -A >/dev/null
[ "${HIDE:-}" = yes ] && command -v apt-get >/dev/null && echo "DebianBanner no" >>/etc/ssh/sshd_config
/usr/sbin/sshd
command -v dropbear >/dev/null && dropbear -R -p 2222

openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/key.pem -out /tmp/cert.pem -days 30 -subj "/O=Example/CN=lab.example.internal" 2>/dev/null
rm -f /etc/nginx/sites-enabled/* /etc/nginx/http.d/*
mkdir -p /etc/nginx/conf.d /etc/nginx/http.d
tokens=on; [ "${HIDE:-}" = yes ] && tokens=off
site="server_tokens $tokens; server { listen 80 default_server; listen 443 ssl default_server; ssl_certificate /tmp/cert.pem; ssl_certificate_key /tmp/key.pem; root /srv/www; }"
grep -v server_tokens /etc/nginx/nginx.conf >/tmp/n && cp /tmp/n /etc/nginx/nginx.conf
if grep -q 'http.d' /etc/nginx/nginx.conf; then echo "$site" >/etc/nginx/http.d/lab.conf; else echo "$site" >/etc/nginx/conf.d/lab.conf; fi
nginx

if [ -d /etc/apache2/conf-enabled ]; then
	sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/ports.conf
	[ "${HIDE:-}" = yes ] && echo "ServerTokens Prod" >/etc/apache2/conf-enabled/zz.conf
	apachectl start
elif command -v httpd >/dev/null; then
	sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/httpd.conf
	[ "${HIDE:-}" = yes ] && sed -i 's/^ServerTokens .*/ServerTokens Prod/' /etc/apache2/httpd.conf
	httpd
fi 2>/dev/null
tag=""; [ "${HIDE:-}" = yes ] && tag='server.tag = ""'
printf 'server.port = 8081\nserver.document-root = "/srv/www"\n%s\n' "$tag" >/tmp/lighttpd.conf
command -v lighttpd >/dev/null && lighttpd -f /tmp/lighttpd.conf

mkdir -p /var/run/vsftpd/empty /tmp/ftp
printf 'listen=YES\nlisten_ipv6=NO\nanonymous_enable=NO\nlocal_enable=YES\nseccomp_sandbox=NO\nsecure_chroot_dir=/var/run/vsftpd/empty\n' >/tmp/vsftpd.conf
command -v vsftpd >/dev/null && { chown root /tmp/vsftpd.conf; vsftpd /tmp/vsftpd.conf & }
if command -v proftpd >/dev/null; then
	conf=$(ls /etc/proftpd/proftpd.conf /etc/proftpd.conf 2>/dev/null | head -n 1)
	sed -i 's/^Port.*/Port 2121/' "$conf"
	grep -q '^Port' "$conf" || echo 'Port 2121' >>"$conf"
	proftpd -c "$conf" >/dev/null 2>&1
fi

if command -v postfix >/dev/null; then
	postconf -e inet_interfaces=all inet_protocols=ipv4 2>/dev/null
	postfix start >/dev/null 2>&1
fi
command -v exim >/dev/null && ! command -v apt-get >/dev/null && exim -bd -oX 25 & # it does not fork below process 1
if command -v dovecot >/dev/null; then
	mkdir -p /run/dovecot
	echo 'listen = *' >>/etc/dovecot/dovecot.conf
	dovecot >/dev/null 2>&1
fi

if command -v mariadbd >/dev/null || command -v mysqld >/dev/null; then
	[ -d /var/lib/mysql/mysql ] || mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null 2>&1
	chown -R mysql /run/mysqld /var/lib/mysql
	$(command -v mariadbd || command -v mysqld) --user=mysql --bind-address=0.0.0.0 --skip-networking=0 --skip-name-resolve --datadir=/var/lib/mysql >/dev/null 2>&1 &
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		# A server without an account for our address says no version. The
		# account has no password that anybody knows.
		mariadb -e "CREATE USER IF NOT EXISTS lab@'%' IDENTIFIED BY '$(head -c 18 /dev/urandom | base64)'" 2>/dev/null && break
	done
fi
if command -v ippeveprinter >/dev/null; then
	mkdir -p /run/dbus
	dbus-daemon --system
	avahi-daemon -D --no-drop-root --no-chroot 2>/dev/null
	sleep 1
	# It wants IPv6. record.py brings a library where the machine has none.
	[ -e /noipv6.so ] && export LD_PRELOAD=/noipv6.so
	ippeveprinter -p 631 -M "Example Maker" -m "LaserThing 400" -f application/pdf lab >/dev/null 2>&1 &
	unset LD_PRELOAD
	sleep 1
fi
touch /tmp/ready
exec sleep 3600
