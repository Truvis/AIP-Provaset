#!/bin/sh
# Installs the servers. A package that a release does not have is left out, and
# record.py then makes no recording of it.
set -eu
if command -v apk >/dev/null; then
	cat /run/lab/ca.crt >>/etc/ssl/certs/ca-certificates.crt
	apk add --no-cache openssl
	for p in openssh dropbear nginx apache2 lighttpd vsftpd proftpd exim dovecot dovecot-pop3d mariadb mariadb-client; do
		apk add --no-cache "$p" || echo "no $p"
	done
else
	export DEBIAN_FRONTEND=noninteractive
	printf 'Acquire::https::CAInfo "/run/lab/ca.crt";\nAPT::Install-Recommends "false";\n' >/etc/apt/apt.conf.d/99lab
	printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
	chmod 755 /usr/sbin/policy-rc.d
	# The way out of the lab passes encrypted requests only.
	find /etc/apt -name '*.list' -o -name '*.sources' | xargs sed -i 's|http://|https://|g'
	apt-get update -q
	echo "postfix postfix/main_mailer_type select Local only" | debconf-set-selections
	apt-get install -qy openssl
	for p in openssh-server dropbear-bin nginx-light apache2 lighttpd proftpd-core postfix dovecot-pop3d dovecot-imapd mariadb-server cups-ipp-utils avahi-daemon; do
		apt-get install -qy "$p" || echo "no $p"
	done
	rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99lab
fi
