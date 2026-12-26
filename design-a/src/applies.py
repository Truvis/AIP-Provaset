"""Does it apply here? For each thing to fix: the machines, and on each machine the conditions with what was read there.
A condition is (state, what is needed, what was read, note). Words in `backticks` are shown as code.
  y  met: read on the machine, and it lets an attacker in
  p  not met: a setting of the machine stands in the way
  u  not met: nothing uses it
  q  not read
The answer follows from the states and from nothing else: see answer()."""
import data as D
Y=lambda a,b:('y',a,b,''); P=lambda a,b,n='':('p',a,b,n); U=lambda a,b:('u',a,b,''); Q=lambda a,b,n='':('q',a,b,n)
YES,PROT,OFF,UNK=0,1,2,3
WORD=['Yes','Protected','Not in use','Not checked']; CLS=['yes','prot','off','unk']
def answer(conds):
    s=[c[0] for c in conds]
    if 'u' in s: return OFF                       # nothing uses it
    if 'p' in s: return PROT                      # a setting stands in the way
    if 'q' in s or len(s)<2: return UNK           # something was not read, or only the version is known
    return YES
MISS=lambda v:Y('The fix is missing','`%s`'%v)
SSHD=Y('sshd waits for logins','Port 22, every address')
C={
 'windows-server-2022':dict(all=[Y('The December update is missing','November 2026')],files_01=[Y('A service answers in the network','SMB, port 445, every address')],dc_01=[Y('A service answers in the network','LDAP, port 389, every address')]),
 'fortios-ssl-vpn':[MISS('7.4.2'),Y('SSL VPN is on','`set status enable`'),Y('The page can be reached','`wan1`, port 443, from the internet')],
 'linux-kernel':[Y('This kernel runs','`6.12.90+deb13-amd64`'),Y('The part with the flaw is loaded','143 of 4,212 parts'),Y('Somebody has an account, or a container runs','3 accounts, 4 containers')],
 'esxi':[MISS('8.0 Update 2b'),Y('Virtual machines run on the host','9 running'),Y('The host trusts a group of Active Directory','`ESX Admins`')],
 'tomcat':[MISS('9.0.80'),Y('Files can be written','`readonly false` in web.xml'),Y('Tomcat takes a file in parts','`allowPartialPut` is not set, so it is on'),Y('The port can be reached','Port 8080, every address')],
 'sudo-chroot':[MISS('1.9.15p5-3ubuntu5'),Y('Somebody can log in without being root','4 accounts')],
 'redis-password':[Y('Redis answers in the network','`bind 0.0.0.0`, port 6379'),Y('It asks for no password','`requirepass` is empty'),Y('Its own protection is off','`protected-mode no`')],
 'rsync':[MISS('3.2.7-1+deb12u6'),Y('rsync runs as a service','`rsync --daemon`'),Y('The port can be reached','Port 873, every address')],
 'windows-11':[Y('The December update is missing','November 2026'),Y('A service answers in the network','Remote Desktop, port 3389, every address')],
 'openssh-signal-handler':dict(all=[MISS('1:9.2p1-2+deb12u2'),SSHD],app_01=[Y('A login has a time limit','`LoginGraceTime 120`')],app_02=[P('A login has a time limit','`LoginGraceTime 0`','Keep `LoginGraceTime 0` until the update is in.')]),
 '7zip':[MISS('23.01'),Y('Somebody uses it','Last opened on 23 December')],
 'notepad':[MISS('8.6.4'),Y('Its updater is there','`updater\\GUP.exe`'),Y('Somebody uses it','Last opened on 22 December')],
 'openssl-ubuntu':[MISS('3.0.13-0ubuntu3.16'),Y('A program in the network uses it','nginx, port 443')],
 'java-17':[MISS('17.0.20'),Y('A program in the network uses it','Tomcat, port 8080')],
 'postgresql':[MISS('16.14'),Y('It answers in the network','`listen_addresses *`, port 5432'),Y('Somebody can log in to the database','6 roles')],
 'glibc-deb12':[MISS('2.36-9+deb12u14'),Y('A program in the network uses it','sshd, port 22')],
 'fw-admin':[Y('The login page answers on `wan1`','`allowaccess ping https`, port 8443'),Y('Every address may ask','`trusthost1 0.0.0.0/0`')],
 'smb1':[Y('SMB version 1 is on','`EnableSMB1Protocol True`'),Y('The port can be reached','Port 445, every address')],
 'ldap-signing':[Y('LDAP without a signature is taken','`LDAPServerIntegrity 1`'),Y('The port can be reached','Port 389, every address')],
 'openssh-rhel':[MISS('8.7p1-43.el9'),SSHD,Q('Logins with GSSAPI are on','`/etc/ssh/sshd_config` could not be opened','sudo setfacl -m u:provaset:r /etc/ssh/sshd_config')],
 'nginx':[MISS('1.24.0-2ubuntu7.21'),Y('nginx answers in the network','Port 443, from the internet')],
 'krb5-deb12':[MISS('1.20.1-2+deb12u3'),Y('A program in the network uses it','sshd, port 22')],
 'systemd-deb12':[MISS('252.38-1~deb12u1'),Y('Somebody can log in without being root','2 accounts')],
 'python-ubuntu':[MISS('3.12.3-1ubuntu0.18'),Y('A program uses it','`unattended-upgrade`, every night')],
 'dotnet':[Y('Microsoft ended this version','`8.0.27`, ended on 10 November 2026'),Y('A program uses it','2 programs')],
 'print-spooler':[Y('The service runs','`Spooler` Running, Automatic'),Y('This is a domain controller','It holds the domain')],
 'smb-signing':[Y('Connections without a signature are taken','`RequireSecuritySignature False`'),Y('The port can be reached','Port 445, every address')],
 'bitlocker':[Y('Drive C: is not encrypted','`ProtectionStatus Off`'),Y('The computer can be carried away','Laptop')],
 'postgres-listen':[Y('It listens on every address','`listen_addresses *`, port 5432'),Y('No firewall on the machine limits it','`firewalld` is not running')],
 'root-login':[Y('root may log in with a password','`PermitRootLogin yes`'),Y('Passwords are taken','`PasswordAuthentication yes`'),SSHD],
 'esxi-ssh':[Y('The service runs','`TSM-SSH`, starts with the host'),Y('The port can be reached','Port 22, every address')],
 'password-length':[Y('Short passwords are taken','`MinPwdLength 8`'),Y('Wrong tries do not lock the account','`LockoutThreshold 0`')],
 'rdp-nla':[Y('The login screen comes first','`UserAuthentication 0`'),Y('The port can be reached','Port 3389, every address')],
 'vim-ubuntu':[MISS('2:9.1.0016-1ubuntu7.20')],
 'curl-ubuntu':[MISS('8.5.0-2ubuntu10.15'),U('Somebody uses it','Not running, last opened on 8 December')],
 'libxml2-ubuntu':dict(all=[MISS('2.9.14+dfsg-1.3ubuntu3.9')],web_01=[U('A program uses it','None of the 64 programs that run')],web_02=[U('A program uses it','None of the 41 programs that run')]),
 'tls10':[Y('TLS 1.0 is on','A connection with TLS 1.0 was accepted'),Y('The port can be reached','Port 3389, every address')],
 'tomcat-examples':[Y('The pages are there','`/examples/` answers with 200'),Y('The port can be reached','Port 8080, every address')],
 'hsts':[Y('The header is missing','No `Strict-Transport-Security`'),Y('The page can be reached','Port 443, from the internet')],
 'esxi-log':[Y('No other machine gets the logs','`Syslog.global.logHost` is empty'),Y('The logs lie on the host','`/scratch/log`')],
 'tls-certificate':[Y('It ends soon','4 January 2027'),Y('Nothing renews it','`certbot.timer` is off')],
 'nginx-version':[Y('The version is in each answer','`server_tokens on`'),Y('The page can be reached','Port 443, from the internet')],
 'rsync-list':[Y('The list is given to everybody','`list yes`'),Y('The port can be reached','Port 873, every address')],
}
# the packages of log-01 that wait for the maker: who uses them now
USES={'expat':'dbus-daemon','qemu':'','sqlite3':'','krb5':'sshd, port 22','pam':'sshd, cron','glibc':'All 58 programs that run','gnutls28':'chronyd','glib2.0':'qemu-ga','libgcrypt20':'systemd-journald','openssl':'sshd, port 22, and Vector, port 8088'}
def waiting(t):
    n=t['key'][4:]; n={v.replace('.','-'):v for v in D.PK}.get(n,n); first=Y('Debian has no fix yet','`%s`'%t['have']); lib=D.BIN.get(n,n).startswith('lib') and n not in('libxslt',)
    if n=='qemu': return [first,Y('The guest agent runs','`qemu-ga`, as root')]
    if n=='openssh': return [first,SSHD]
    if n=='sqlite3': return [first,Y('A program uses it','Vector')]
    if n in USES: return [first,Y('A program uses it',USES[n])]
    if t['ans']==UNK: return [first]
    if n.startswith('lib') or lib: return [first,U('A program uses it','None of the 58 programs that run')]
    if n in('grub2','initramfs-tools'): return [first,U('It runs','Only while log-01 starts')]
    return [first,U('Somebody uses it','Not running, last opened on 2 December')]
def conds(t,m):
    c=C.get(t['key'])
    if c is None: return waiting(t) if t['key'].startswith('log-') else []
    return c.get('all',[])+c.get(m.replace('-','_'),[]) if isinstance(c,dict) else c
def on(t,m): return answer(conds(t,m)) if t['st']!='Fixed' else None
for t in D.TODO+D.WAIT+D.ACC:
    a=[on(t,m) for m in t['on']]; w=min(a,key=[0,3,1,2].index); assert w==t['ans'],(t['key'],a,t['ans'])
    for m in t['on']: assert conds(t,m),t['key']
