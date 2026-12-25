#!/bin/sh
# Prints what Samba itself makes of its configuration. The state assertions in
# fixtures.yaml compare this output. It only reads files.
#
# usage: lab-samba-effective [testparm argument]...
#
# testparm uses the parser of smbd, "samba-tool testparm" the one of the
# domain controller daemon. Where both are there and disagree, both answers
# are printed. samba-tool refuses a file when the NetBIOS name is too long. The
# packaged files name none, so it would be the host name, which in the lab is
# the long name of the fixture. The option sets a short one.
role=$(testparm -s "$@" 2>&1 | sed -n 's/^Server role: //p')
echo "role=${role:-refused}"
for name in "server schannel" "wins support" "wins hook"; do
    smbd=$(testparm -s --parameter-name="$name" "$@" 2> /dev/null)
    dc=$smbd
    if [ "$#" -eq 0 ] && command -v samba-tool > /dev/null 2>&1; then
        dc=$(samba-tool testparm --suppress-prompt --option="netbios name=LAB1" --parameter-name="$name" 2> /dev/null) || dc=refused
    fi
    if [ "$smbd" = "$dc" ]; then
        echo "$name=[$smbd]"
    else
        echo "$name=[$smbd] samba-tool=[$dc]"
    fi
done
