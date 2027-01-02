#!/bin/sh
# Prints how Webmin itself reads passwd_mode, for the state assertions:
#
#   value [2] on
#   value [0] off
#   absent off
#
# get_miniserv_config is Webmin's own reader of /etc/webmin/miniserv.conf, and
# "== 2" is the comparison of its password scripts. Nothing is started.
set -eu
for root in /usr/libexec/webmin /usr/share/webmin; do
    if [ -r "$root/WebminCore.pm" ]; then break; fi
done
export WEBMIN_CONFIG=/etc/webmin WEBMIN_VAR=/var/webmin MINISERV_CONFIG=/etc/webmin/miniserv.conf PERLLIB="$root"
cd "$root"
exec perl -I"$root" -e '
    use WebminCore;
    get_miniserv_config(\%m);
    $v = $m{"passwd_mode"};
    print defined($v) ? "value [$v]" : "absent", $v == 2 ? " on\n" : " off\n";'
