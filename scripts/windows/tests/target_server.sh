#!/bin/sh
# Runs in the container of target.Dockerfile and plays a Windows machine after the set-up. The settings of the SSH server, the
# list of keys and the two programs are those that Prepare-ProvasetTarget.ps1 wrote (/set). Only four things are played: the
# machine that the reader asks (/set/machine.json), the name of the server, the program powershell.exe, and the question who
# may change an open file, which Linux answers from the owner and the rights of the real file.
set -eu
mkdir -p /run/sshd /var/empty /played "/home/provaset/__PROGRAMDATA__/ssh"
adduser -D -h /home/provaset -s /bin/sh provaset 2>/dev/null
echo 'provaset:the-right-password' | chpasswd 2>/dev/null
chown -R root:root /home/provaset
cp /set/provaset_authorized_keys /home/provaset/__PROGRAMDATA__/ssh/
chmod 644 /home/provaset/__PROGRAMDATA__/ssh/provaset_authorized_keys
cp /set/ssh_host_ed25519_key /played/host_key
chmod 600 /played/host_key

# A shell of Unix takes the \ out of C:\Windows\system32\...\powershell.exe and looks for the rest as one name.
name='C:Windowssystem32WindowsPowerShellv1.0powershell.exe'
cat >"/usr/bin/$name" <<'P'
#!/bin/sh
env >/tmp/environment 2>/dev/null
for last; do :; done
case $last in
    'C:\Program Files\Provaset\Send-ProvasetFacts.ps1') exec pwsh -NoLogo -NoProfile -NonInteractive -File /played/Send-ProvasetFacts.ps1 ;;
esac
echo "another program was started: $*"
P
chmod 755 "/usr/bin/$name"

# The reader with the played machine behind it, as run.ps1 does it. The program that saves is the real one.
cp /set/Save-ProvasetFacts.ps1 /played/
sed 's|^function Get-PvoRights .*|. /src/tests/rights.ps1|' /set/Send-ProvasetFacts.ps1 >/played/Send-ProvasetFacts.ps1
grep -q '^\. /src/tests/rights\.ps1$' /played/Send-ProvasetFacts.ps1
sed 's|^# endregion PROVASET READER$|&\n. /src/tests/fakes.ps1|' /src/Read-ProvasetFacts.ps1 >/played/Read-ProvasetFacts.ps1
cat >/played/task.sh <<'T'
#!/bin/sh
# What the task of Windows does. New files take over that only root may write, as from the folder on Windows
umask 022
PVS_MACHINE=/set/machine.json exec pwsh -NoLogo -NoProfile -NonInteractive -File /played/Save-ProvasetFacts.ps1
T
chmod 755 /played/task.sh
exec /usr/sbin/sshd -D -e -f /set/sshd_config -h /played/host_key -o 'VersionAddendum OpenSSH_for_Windows_9.5' -o PidFile=none
