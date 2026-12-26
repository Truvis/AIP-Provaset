"""The sample estate. Names, people and addresses are invented. CVE numbers and their titles are public data."""
import json,re,hashlib,os
HERE=os.path.dirname(os.path.abspath(__file__))
RAW=json.load(open(HERE+'/other_raw.json')); KRAW=json.load(open(HERE+'/kernel_raw.json')); TRX=json.load(open(HERE+'/trixie.json'))
SEV=['Critical','High','Medium','Low','Info']
h=lambda s:int(hashlib.md5(s.encode()).hexdigest()[:8],16)

MACHINES=[ # name, system, address, team, icon, minutes of the last scan
 ('log-01','Debian 13','10.20.0.57','Platform','server','05:06'),
 ('web-01','Ubuntu 24.04','10.20.0.11','Web','server','05:02'),
 ('web-02','Ubuntu 24.04','10.20.0.12','Web','server','05:02'),
 ('db-01','RHEL 9','10.20.0.21','Data','server','05:04'),
 ('app-01','Debian 12','10.20.0.31','Web','server','05:03'),
 ('app-02','Debian 12','10.20.0.32','Web','server','05:03'),
 ('files-01','Windows Server 2022','10.20.0.41','Office IT','server','05:09'),
 ('dc-01','Windows Server 2022','10.20.0.5','Office IT','server','05:10'),
 ('pc-17','Windows 11','10.20.4.17','Office IT','desktop','05:12'),
 ('fw-01','FortiOS 7.4','10.20.0.1','Network','wall','05:01'),
 ('vm-host-01','ESXi 8.0','10.20.0.9','Platform','layers','05:07'),
 ('backup-01','Debian 12','10.20.0.61','Platform','server',None),
]
PEOPLE={'JH':'J. Hale','TN':'T. Nakamura','LC':'L. Costa','RA':'R. Adeyemi','MB':'M. Brandt'}

# ---- the kernel ----
LOADED=r'^(kernel|mm|block|io_uring|ipc|init|lib|include)/|^net/(sched|xfrm|tls|core|ipv4|ipv6|netfilter|bridge|unix|packet|netlink|vmw_vsock|ethernet|8021q|key|ethtool|devlink|psample|llc|802)/|^fs/(fuse|ext4|jbd2|overlayfs|proc|sysfs|kernfs|iomap|notify|configfs|autofs|crypto|quota|debugfs|tracefs|pstore|nls|[a-z_-]+\.c)|^drivers/(net/(virtio_net|veth|loopback|tun|vxlan)|block/(virtio|loop)|char/(tpm|hw|random|mem|virtio)|virtio|base|acpi|pci/[a-z]+\.c|usb/core|hid/hid-(core|input|generic)|input/(input|evdev|mouse|keyboard|serio)|gpu/drm/(drm_|ttm|virtio)|tty/(vt|tty|n_tty|pty)|scsi/(scsi|sd|sg|virtio)|ata|cpufreq|cpuidle|dma-buf|connector)|^arch/x86/(kernel|mm|events|entry|lib|include)|^security/(apparmor|keys|commoncap|integrity|security|landlock)|^crypto/|^certs'
SECOND=r'kvm|bluetooth|ipvs|hugetlb|sched/ext|ceph|rdma|infiniband|iommufd|wifi|mac80211|cfg80211|selinux|sound|tdx|xprt|nvme|sctp|mlx|bcm|qcom|enet|srpt|damon|kasan|test_|selftest'
ABSENT=r'^arch/(arm|arm64|riscv|s390|powerpc|mips|parisc|loongarch|sparc|sh|alpha|m68k|um|xtensa|arc|csky|hexagon|microblaze|openrisc|nios2)/|^drivers/(s390|staging|soc|clk|pinctrl|remoteproc|mailbox|regulator|iio|slimbus|soundwire|hwtracing|comedi|gpio|spi|phy|mtd|firmware/arm|gpu/drm/(panthor|vc4|v3d|msm|mediatek|imagination|tegra|rockchip|etnaviv|lima|panfrost|exynos|omap|sti|stm|sun4i|imx|bridge|renesas|xlnx|logicvc|arm)|media/(platform|i2c)|dma/|irqchip|memory|bus|perf|power|reset|nvmem|i3c|w1|thermal|interconnect|tee|crypto/(caam|hisi|inside|marvell|allwinner|stm|starfive|atmel)|net/(dsa|can)|video/fbdev|usb/(dwc|musb|chipidea|cdns|gadget)|pci/controller|rtc|watchdog|input/(touchscreen|misc)|mfd|accel)|^sound/soc|^net/(ieee802154|mac802154|nfc|caif|hsr)|^fs/(ocfs2|gfs2|nilfs2|jfs|orangefs|ubifs|jffs2|ntfs/)|^Documentation|^samples|^tools|^rust'
ANYONE=re.compile(r'^kernel/bpf/') # flaws that need the right to load a BPF program
def part_of(f):
    p=f.split('/'); n=lambda x:re.sub(r'\.[cSh]$','',x)
    if f.startswith('drivers/gpu/drm/'): return {'amd':'amdgpu','radeon':'radeon'}.get(p[3],n(p[3]))
    if f.startswith('drivers/net/wireless/'): return n(p[4]) if len(p)>5 else n(p[-1])
    if f.startswith('drivers/net/ethernet/'): return n(p[5]) if len(p)>6 else n(p[-1])
    if f.startswith('drivers/net/'): return n(p[2]) if len(p)>3 else n(p[-1])
    if f.startswith('arch/x86/kvm'): return 'kvm'
    if f.startswith('fs/smb/server'): return 'ksmbd'
    if f.startswith('fs/smb/client'): return 'cifs'
    if f.startswith('drivers/infiniband/'): return n(p[3])
    if f.startswith('drivers/'): return n(p[2]) if len(p)>3 else n(p[-1])
    if f.startswith(('fs/','net/')): return n(p[1])
    if f.startswith('sound/'): return 'sound'
    return n(p[1]) if len(p)>1 else n(p[0])
def kernel():
    rows=[]
    for i,v in KRAW.items():
        f=v['f'][0] if v['f'] else ''
        use=3 if not f else 0 if re.search(LOADED,f) else 2 if re.search(ABSENT,f) else 1
        s=max(v['s']) if v['s'] else 0
        if s: sev=0 if s>=9 else 1 if s>=7 else 2 if s>=4 else 3
        else:
            r=h(i)%100; sev=1 if r<16 else 2 if r<90 else 3
        t=v['t'] or 'Flaw in the Linux kernel'
        if use==0 and re.search(SECOND,f+' '+t): use=1
        rows.append([i,re.sub(r'\s+',' ',t).strip().rstrip('.'),sev,s,use,1 if v['fx'] else 0,1 if v['k'] else 0,v['d'],f])
    # the proportions of the real machine: 7,977 flaws, 7,200 closed by the update, 1,894 / 3,948 / 1,601 / 534 by use
    rows.sort(key=lambda r:(-r[6],h(r[0])))
    fx=[r for r in rows if r[5]]; op=[r for r in rows if not r[5]]
    take=fx[:7200]; take+=op[:777]
    want=[1894,3948,1601,534]
    by=[[r for r in take if r[4]==k] for k in range(4)]
    for r in take:
        if r[6]: r[4]=0
    by=[[r for r in take if r[4]==k] for k in range(4)]

    def move(a,b,n):
        cand=[r for r in by[a] if not r[6]][-n:]
        for r in cand: r[4]=b; by[a].remove(r); by[b].append(r)
    for a in range(4):
        while len(by[a])>want[a]:
            b=max(range(4),key=lambda k:want[k]-len(by[k])); move(a,b,min(len(by[a])-want[a],want[b]-len(by[b])))
    assert [len(b) for b in by]==want and len(take)==7977 and sum(r[5] for r in take)==7200 and sum(r[6] for r in take)==3
    take.sort(key=lambda r:(-r[6],r[4]==3 and 9 or r[4],r[2],-r[3],r[0]))
    return take
KERNEL=kernel()
PLAIN=set('core host target serial usb x86 net pci intel wireless netfilter rc common lib mm kernel test-drivers block sched md dma input'.split())
def kernel_words():
    for r in KERNEL:
        f=r.pop()
        p=part_of(f) if f else ''; w='' if r[4] in(0,3) else ('Not loaded' if p in PLAIN else p+' is not loaded') if r[4]==1 else 'Not in this kernel'
        if r[4]==0 and ANYONE.match(f) and not r[6]: r[4]=9; w='unprivileged_bpf_disabled 2'
        r.append(w)
kernel_words()

FACT=json.load(open(HERE+'/facts.json')); FC=FACT['cve']; FL=FACT['lists']
UBU=json.load(open(HERE+'/facts/ubuntu.json')); DEB=json.load(open(HERE+'/facts/deb12.json'))
clean=lambda t:re.sub(r'\s+',' ',t).strip()
def short(t,n=104):
    t=clean(t).rstrip('.'); return t if len(t)<=n else t[:n-3].rsplit(' ',1)[0].rstrip(',;:')+'...'
def forti(d):
    a=re.sub(r'(?i)^(an?|the)\s+|\s*\[CWE-\d+\]|\s*\(CWE-\d+\)|\s*\(\'.*?\'\)|\s*vulnerabilit(y|ies)','',re.split(r'(?i) in fortinet|vulnerabilit| affecting',d)[0]).strip(); a=a[:1].upper()+a[1:].lower()
    m=re.search(r'(?i)allows?\s+(an?\s+)?([^,]*?attackers?)[^,]*?\s+to\s+([^.,]*)',d)
    if not m: return a
    w=m[2].lower().replace('a remote','remote'); w=('an ' if w[0] in 'aeiou' else 'a ')+w if not w.endswith('s') else w
    return a+' lets '+w+' '+m[3]
def title(i,v,key):
    t=v['t']; d=v['d']
    if key=='esxi': t={'CVE-2024-37085':'Login bypass through a group of Active Directory','CVE-2025-22224':'Heap overflow in VMCI: a virtual machine can run code on the host'}.get(i,t); t=re.sub(r'^(VMware ESXi|ESX) (contains an? )?','',t); t=t[:1].upper()+t[1:]
    if key=='fortios-ssl-vpn': t=forti(d)
    elif key.startswith('java'):
        m=re.search(r'component: ([^)]+)\)',d); t='Java, component '+(m[1] if m else 'Libraries')
    elif not t: t=d
    return short(re.sub(r'^Qemu-kvm: |^Apache Tomcat: | [Vv]ulnerability$','',clean(t)))
def rate(s,unk=2): return (0 if s>=9 else 1 if s>=7 else 2 if s>=4 else 3) if s else unk
# In use for each CVE: 0 in use, 1 not in use, 2 not there (kernel only), 3 not known. The first pattern that fits wins.
IN=r'.'
PART={
 'fortios-ssl-vpn':[(0,r'(?i)ssl.?vpn|sslvpn|web portal|bookmark|\bgui\b|https? request|web interface|administrative|single sign|sso|saml|login|\bcli\b|super-admin|crafted packets|crafted requests|daemon'),(1,r'(?i)bgp|ospf|capwap|wireless|fortilink|fortianalyzer|fgfm|sip |ips engine|zebos|ipsec|radius|explicit|proxy|fabric|dhcp|wad|vpn cli|tcl|csf|fsso|node\.?js'),(3,IN)],
 'tomcat':[(1,r'(?i)ajp|http/?2|websocket|cluster|encryptinterceptor|jmx|example|cgi|rewrite|windows|ffm|native|ocsp|client.?cert|digest|webdav|jakarta auth|jaspic|lockout|ldap|jndi|certificate|manager|host name|saml|datasourcerealm|installer|proxy'),(0,IN)],
 'postgresql':[(1,r'(?i)pg_dump|pg_basebackup|pg_rewind|psql|libpq|pgcrypto|ltree|intarray|refint|\bcontrib|pg_upgrade|pg_restore|oauth|ecpg|pg_trgm|hstore|postgres_fdw|dblink|xml2|earthdistance|fuzzystrmatch|makefile'),(0,IN)],
 'openssh-signal-handler':[(0,r'(?i)regresshion|\bsshd\b|authorized_keys|PubkeyAccepted|GSSAPI'),(1,IN)],
 'openssh-rhel':[(0,r'(?i)\bsshd\b|authorized_keys|PubkeyAccepted|GSSAPI|denial-of-service in openssh'),(1,IN)],
 'rsync':[(0,r'(?i)daemon|module|chroot|auth users|access control|handshake|hash_search|read_args|proxy protocol|zero-length|max-alloc|thread|io_timeout'),(1,r'(?i)rrsync|--temp-dir|--remove-source|--relative|malicious file|partial-dir|ssl/openssl|files-from|name-converter|multiple code'),(3,IN)],
 'glibc-deb12':[(1,r'(?i)iconv|nscd|iso-2022|charset'),(0,IN)],
 'krb5-deb12':[(0,IN)],'systemd-deb12':[(1,r'(?i)nspawn|registermachine'),(0,IN)],
 'java-17':[(1,r'2D|AWT|JavaFX|Swing|Sound|Deploy|Install|Beans|Compiler'),(0,IN)],
 'nginx':[(1,r'mp4|dav|mail|grpc|uwsgi|scgi'),(0,IN)],'openssl-ubuntu':[(1,r'(?i)cms|dane|pkcs|ts_'),(0,IN)],
 'curl-ubuntu':[(1,IN)],'libxml2-ubuntu':[(1,IN)],'vim-ubuntu':[(1,IN)],
 'python-ubuntu':[(0,r'(?i)tempfile|socket|write\(\) method|elementpath|http\.client|integers'),(1,IN)],
 'sudo-chroot':[(1,r'logsrvd|(?i:intercept|tz env)'),(0,IN)],'esxi':[(0,IN)],
 '7zip':[(0,IN)],'notepad':[(0,IN)],
}
WHYNOT={'hyper-v':'Hyper-V is off','virtuali[sz]ation':'Hyper-V is off','internet information|^iis':'IIS is not installed','fax':'Fax is not installed','biometric':'No reader for fingerprints','dhcp server':'No DHCP server here','routing and remote|rras':'Routing is not installed','telephony':'Telephony is not running','storage spaces':'Storage Spaces is off','print spooler|printer':'Spooler is not running','failover':'No cluster','message queu|msmq':'Message Queuing is off','iscsi':'iSCSI is not running','nfs':'NFS is not installed','bluetooth':'No Bluetooth here','wi-?fi|wlan|wireless':'No wireless network','camera|sensor':'No camera or sensor','usb':'No such USB device','quic':'QUIC is off','sql':'No SQL Server','openssh':'OpenSSH is not installed','deployment':'Deployment is not installed','upnp':'UPnP is not running','multipoint':'MultiPoint is off','cd-rom':'No CD drive','http\\.sys':'No web server here','active directory|ldap|netlogon':'No domain controller',
 'proxy':'No proxy rule','fabric|csf':'Security Fabric is off','bgp|ospf':'No dynamic routing','capwap|fortilink':'No access points','fortianalyzer':'No FortiAnalyzer','radius':'No RADIUS server',
 'websocket':'No program uses WebSocket','http/?2':'HTTP/2 is off','rewrite':'No rewrite rules','ajp':'AJP is off','encryptinterceptor|cluster':'No cluster','jndi|ldap':'No login through LDAP','jakarta auth|jaspic':'Jakarta login is off','digest':'No digest login','cgi':'CGI is off','webdav':'WebDAV is off','client.?cert|certificate':'No client certificates','example':'','lockout':'No lockout realm','native|ffm':'No native library','installer|windows':'Not on Windows','manager':'The manager is off',
 'mp4':'No mp4 module','logsrvd':'sudo_logsrvd is not running','intercept':'intercept is not set','tz env':'No rule with a time','cms':'Nobody uses CMS','dane':'Nobody uses DANE','nspawn|registermachine':'No nspawn container','charset|iso-2022|iconv':'Nobody converts this charset','pg_restore|pg_dump|pg_basebackup|psql|ecpg|pg_upgrade|pg_rewind':'A tool that is not running','dblink|refint|fuzzystrmatch|pgcrypto|pg_trgm|hstore|ltree|intarray|xml2|postgres_fdw':'The extension is not there','rrsync|--temp-dir|--relative|--remove-source|files-from|name-converter|ssl/openssl|malicious file':'Not used by the service','compiler|2d|awt|sound|swing|beans':'Tomcat does not use it'}
WIN=[(1,r'(?i)hyper-v|fax|routing and remote|rras|internet information|iis\b|message queu|msmq|media|bluetooth|update services|wsus|failover|iscsi|nfs|openssh|telephony|wi-?fi|wireless|wlan|odbc|sql|usb|printer|print spooler|dhcp server|sensor|camera|push|storage spaces|biometric|virtuali[sz]ation|multipoint|cd-rom|tablet|speech|miracast|xbox|remote desktop licen|deployment|certificate services|federation|migration|upnp|device host|quic'),
 (0,r'(?i)kernel|win32k|ntfs|smb|kerberos|ntlm|dns|ldap|active directory|tcp/ip|\bole\b|\bcom\b|com\+|graphics|gdi|dwm|desktop window|defender|installer|task|event|lsa|local security|secure|boot|clfs|common log|ancillary|winsock|registry|rpc|remote desktop|crypt|schannel|http\.sys|netlogon|group policy|csrss|run-time|services and|powershell|update stack|shell|error reporting|firewall|storage port|ndis|cabinet|credential|time|wmi|management'),(3,IN)]
def part(key,t):
    P=PART.get(key) or (WIN if key.startswith('windows') else [(0,IN)])
    if key=='windows-11': P=[(1,r'(?i)http\.sys|active directory|ldap|netlogon')]+P
    for u,p in P:
        m=re.search(p,t)
        if m: return u,(next((w for q,w in WHYNOT.items() if re.search('(?i)'+q,m[0])),'') if u==1 and len(m[0])>1 else '')
    return 3,''
def cves(key,ids):
    out=[]
    for i,f in ids:
        v=FC.get(i)
        if not v: continue
        t=title(i,v,key); u,w=part(key,v['t']+' '+v['d'][:260] if key in('fortios-ssl-vpn','tomcat','rsync','openssh-signal-handler','openssh-rhel') else t)
        if v['k'] and key in('fortios-ssl-vpn','esxi','tomcat') and re.search('24813|21762|59718|24858|23113|37085|22224|41709',i): u,w=0,''
        out.append([i,t,rate(v['s']),v['s'],u,f,1 if v['k'] else 0,v['k'],w])
    out.sort(key=lambda r:(r[4]!=0,-r[6],r[2],-r[3],r[0])); return out
def upto(lst,have): # flaws that the update after this version closes
    import subprocess
    return [(i,1) for i,f in lst if f and i.startswith('CVE') and subprocess.run(['dpkg','--compare-versions',have,'lt',f]).returncode==0]

# ---- things to fix that are not packages of log-01 ----
U,S='update','setting'
def T(key,title,kind,fix,on,found,ids=(),who='',st='Open',desc='',cmd='',steps=(),link=None,have='',why='',res='',sev=None,closed=None,by='',net=0,avail=None):
    c=cves(key,ids); return dict(key=key,sev=sev,title=title,kind=kind,fix=fix,on=on.split(),cves=c,who=who,st=st,desc=desc,cmd=cmd,steps=list(steps),link=link,have=have,why=why,restart=res,fd=found,closed=closed,by=by,net=net,avail=avail)
d_=lambda m,d,y=2026:__import__('datetime').date(y,m,d)
deb=lambda p,have:upto([(f[0],f[1]) for f in DEB[p]['fixed']],have); ubu=lambda p,have:upto(UBU[p],have)
APT='sudo apt update\nsudo apt install --only-upgrade '
pg=[x for x in FL['postgresql'] if FC[x[0]]['p']>='2026-08']
TH=[
 T('windows-server-2022','Windows Server 2022 is out of date',U,'Install the December update','files-01 dc-01',d_(12,9),FL['windows-server-2022'],who='MB',have='November 2026',res='files-01 and dc-01',avail=d_(12,16),
   desc='files-01 and dc-01 miss the security update of 8 December. Some of the flaws can be used over the network without a login.',steps=['Install the December update on files-01 and restart it','Check that the shares work','Do the same on dc-01'],link=('Microsoft, December 2026','https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec'),why='Build number and list of installed updates'),
 T('fortios-ssl-vpn','FortiOS can be taken over from the internet',U,'Update to 7.4.13','fw-01',d_(12,19),FL['fortios-ssl-vpn'],who='RA',st='In progress',have='7.4.2',res='fw-01',net=2,
   desc='Anybody who reaches the VPN page of fw-01 can run a program on the firewall, no account is needed. The page is open to the internet.',steps=['Turn off SSL VPN until the update is in','Save the configuration','Follow the upgrade path from 7.4.2 to 7.4.13'],link=('Fortinet, upgrade path','https://docs.fortinet.com/upgrade-tool'),why='SSL VPN is on, port 443 on wan1'),
 T('esxi','VMware ESXi is out of date',U,'Update to 8.0 Update 3m','vm-host-01',d_(12,22),FL['esxi'],who='TN',have='8.0 Update 2b',res='vm-host-01',
   desc='An administrator of one virtual machine can break out of it and take over the whole host. Ransomware groups use this to encrypt every machine at once.',steps=['Move the virtual machines to another host or shut them down','Turn on maintenance mode','Install Update 3m with vSphere Lifecycle Manager'],link=('Broadcom, security advisory','https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39937'),why='Build 23305546, joined to Active Directory'),
 T('tomcat','Apache Tomcat is out of date',U,'Update to 9.0.125','app-02',d_(12,23),FL['tomcat'],who='LC',have='9.0.80',net=1,
   desc='Somebody who may upload a file to this Tomcat can turn it into a running program. Tomcat 9.0.80 is more than three years old.',steps=['Save the folders conf and webapps of /opt/tomcat','Unpack 9.0.125 beside it and copy both folders over','Point /opt/tomcat to the new folder and start Tomcat'],link=('Apache Tomcat, security page','https://tomcat.apache.org/security-9.html'),why='server.info says 9.0.80, java process of user tomcat'),
 T('sudo-chroot','sudo lets every user become root',U,'Update to 1.9.15p5-3ubuntu5.24.04.5','web-01 web-02',d_(12,24),FL['sudo-chroot'],who='LC',have='1.9.15p5-3ubuntu5',
   desc='Each account on web-01 and web-02 can become root with one command. The package is on hold, so the nightly updates leave it out.',cmd='sudo apt-mark unhold sudo\n'+APT+'sudo',why='dpkg, sudo is on hold'),
 T('redis-password','Redis lets everybody in without a password',S,'Set a password for Redis','web-01',d_(12,26),sev=0,net=1,
   desc='Each machine in the network can read and change what the shop keeps in Redis.',steps=['Set requirepass in /etc/redis/redis.conf','Give the password to the programs that use Redis','Restart redis-server'],link=('Redis, security','https://redis.io/docs/latest/operate/oss_and_stack/management/security/'),why='bind 0.0.0.0, protected-mode no, requirepass is empty'),
 T('rsync','rsync is out of date',U,'Update to 3.5.0+ds1-0+deb12u1','app-01',d_(12,18),deb('rsync','3.2.7-1+deb12u6'),who='LC',have='3.2.7-1+deb12u6',net=1,cmd=APT+'rsync\nsudo systemctl restart rsync',why='rsync runs as a service on port 873',desc='app-01 offers folders with rsync to the network. The version misses 34 fixes, and some of the flaws need no login.'),
 T('windows-11','Windows 11 is out of date',U,'Install the December update','pc-17',d_(12,21),FL['windows-11'],who='MB',have='November 2026',res='pc-17',desc='pc-17 misses the security update of 8 December. It was switched off until 21 December.',steps=['Open Settings, Windows Update','Install the update and restart pc-17'],link=('Microsoft, December 2026','https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec'),why='Build number and list of installed updates'),
 T('openssh-signal-handler','OpenSSH can be taken over before the login',U,'Update to 1:9.2p1-2+deb12u10','app-01 app-02',d_(12,14),FL['openssh-signal-handler'],who='LC',have='1:9.2p1-2+deb12u2',st='In progress',net=1,
   desc='An attacker who keeps opening connections to port 22 can become root without an account.',cmd='sudo apt-mark unhold openssh-server\n'+APT+'openssh-server',why='sshd -T says logingracetime 120, sshd listens on every address'),
 T('7zip','7-Zip is out of date',U,'Update to 26.06','pc-17',d_(12,24),FL['7zip'],who='MB',have='23.01',
   desc='A prepared archive can start a program on pc-17 without the usual warning of Windows. It is enough that a person opens the file inside.',cmd='winget upgrade --id 7zip.7zip',why='7zFM.exe 23.01, last opened on 23 December'),
 T('notepad','Notepad++ is out of date',U,'Update to 8.9.4','pc-17',d_(12,24),FL['notepad'],who='MB',have='8.6.4',desc='The updater of this version takes any file that it is given. Attackers have used it to send a changed installer.',cmd='winget upgrade --id Notepad++.Notepad++',why='notepad++.exe 8.6.4, last opened on 22 December'),
 T('openssl-ubuntu','OpenSSL is out of date',U,'Update to 3.0.13-0ubuntu3.18','web-01 web-02',d_(12,26),ubu('openssl','3.0.13-0ubuntu3.16'),have='3.0.13-0ubuntu3.16',net=2,cmd=APT+'openssl libssl3t64\nsudo systemctl restart nginx'),
 T('java-17','Java 17 is out of date',U,'Update to 17.0.21.1','app-02',d_(12,18),deb('openjdk-17','17.0.20+8-1~deb12u1'),who='LC',have='17.0.20',cmd=APT+'openjdk-17-jre-headless\nsudo systemctl restart tomcat',net=1),
 T('postgresql','PostgreSQL 16 is out of date',U,'Update to 16.16','db-01',d_(12,5),pg,who='TN',have='16.14',net=1,cmd='sudo dnf upgrade postgresql16-server\nsudo systemctl restart postgresql-16'),
 T('glibc-deb12','GNU C library is out of date',U,'Update to 2.36-9+deb12u15','app-01 app-02',d_(12,3),deb('glibc','2.36-9+deb12u14'),who='LC',have='2.36-9+deb12u14',res='app-01 and app-02',cmd=APT+'libc6'),
 T('fw-admin','The firewall login is open to the internet',S,'Take HTTPS out of allowaccess on wan1','fw-01',d_(12,19),who='RA',sev=1,net=2,cmd='config system interface\n  edit wan1\n    set allowaccess ping\n  next\nend',why='HTTPS answers on wan1, port 8443'),
 T('smb1','SMB version 1 is switched on',S,'Remove the feature SMB1Protocol','files-01',d_(12,1),who='MB',sev=1,net=1,res='files-01',cmd='Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart',why='Get-SmbServerConfiguration says EnableSMB1Protocol True'),
 T('ldap-signing','The domain controller accepts unsigned LDAP',S,'Require signed LDAP','dc-01',d_(12,10),sev=1,net=1,steps=['Look in the event log for 2889, it names the clients that do not sign','Set "LDAP server signing requirements" to "Require signing" in the group policy of the domain controllers'],link=('Microsoft, LDAP signing','https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing'),why='LDAPServerIntegrity is 1'),
 T('openssh-rhel','OpenSSH is out of date',U,'Update to 8.7p1-49.el9_7','db-01',d_(12,12),FL['openssh-rhel'],who='TN',have='8.7p1-43.el9',net=1,cmd='sudo dnf upgrade openssh-server'),
 T('nginx','nginx is out of date',U,'Update to 1.24.0-2ubuntu7.23','web-01 web-02',d_(12,8),ubu('nginx','1.24.0-2ubuntu7.21'),who='LC',have='1.24.0-2ubuntu7.21',net=2,cmd=APT+'nginx'),
 T('krb5-deb12','Kerberos library is out of date',U,'Update to 1.20.1-2+deb12u5','app-01 app-02',d_(11,20),deb('krb5','1.20.1-2+deb12u3'),have='1.20.1-2+deb12u3',cmd=APT+'libkrb5-3'),
 T('systemd-deb12','systemd is out of date',U,'Update to 252.39-1~deb12u2','app-01 app-02',d_(11,27),deb('systemd','252.38-1~deb12u1'),have='252.38-1~deb12u1',res='app-01 and app-02',cmd=APT+'systemd'),
 T('python-ubuntu','Python 3.12 is out of date',U,'Update to 3.12.3-1ubuntu0.19','web-01 web-02',d_(12,11),ubu('python3.12','3.12.3-1ubuntu0.18'),have='3.12.3-1ubuntu0.18',cmd=APT+'python3.12'),
 T('dotnet','.NET 8 gets no more updates',U,'Move to .NET 10','files-01',d_(11,17),who='MB',have='.NET 8.0.27',sev=2,desc='Microsoft ended .NET 8 on 10 November 2026. New flaws in it stay open.',steps=['Install the .NET 10 runtime','Test the programs that use .NET 8','Remove .NET 8'],link=('Microsoft, .NET support policy','https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core'),why='Microsoft.NETCore.App 8.0.27'),
 T('print-spooler','Print Spooler runs on the domain controller',S,'Stop and disable the service Spooler','dc-01',d_(11,20),who='MB',sev=2,net=1,cmd='Stop-Service Spooler\nSet-Service Spooler -StartupType Disabled'),
 T('smb-signing','SMB signing is not required',S,'Set RequireSecuritySignature to 1','files-01',d_(11,20),sev=2,net=1,cmd='Set-SmbServerConfiguration -RequireSecuritySignature $true'),
 T('bitlocker','The disk of pc-17 is not encrypted',S,'Turn on BitLocker for C:','pc-17',d_(11,24),who='MB',sev=2,steps=['Save the recovery key in Active Directory','Turn on BitLocker for C:']),
 T('postgres-listen','PostgreSQL listens on every network',S,'Set listen_addresses to 10.20.0.21','db-01',d_(11,18),who='TN',sev=2,net=1,cmd="sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = '10.20.0.21'\"\nsudo systemctl restart postgresql-16"),
 T('root-login','root may log in with a password',S,'Set PermitRootLogin to no','app-01 app-02',d_(11,25),sev=2,net=1,steps=['Check that another administrator can log in and use sudo','Set PermitRootLogin no in /etc/ssh/sshd_config.d/00-root.conf','Reload ssh on app-01 and app-02']),
 T('esxi-ssh','SSH is always on at the ESXi host',S,'Stop the service TSM-SSH','vm-host-01',d_(12,22),who='TN',sev=2,net=1,cmd='vim-cmd hostsvc/stop_ssh\nvim-cmd hostsvc/disable_ssh'),
 T('password-length','Passwords may be shorter than 12 characters',S,'Set the minimum to 14 characters','dc-01',d_(11,10),who='MB',st='Accepted',sev=2),
 T('rdp-nla','Remote Desktop opens before the login',S,'Turn on network level authentication','pc-17',d_(11,24),who='MB',sev=2,net=1,cmd="Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' UserAuthentication 1"),
 T('vim-ubuntu','vim is out of date',U,'Update to 2:9.1.0016-1ubuntu7.22','web-01',d_(11,28),ubu('vim','2:9.1.0016-1ubuntu7.20'),have='2:9.1.0016-1ubuntu7.20',cmd=APT+'vim'),
 T('curl-ubuntu','curl is out of date',U,'Update to 8.5.0-2ubuntu10.17','web-01 web-02',d_(12,4),[x for x in ubu('curl','8.5.0-2ubuntu10.15') if FC.get(x[0],{}).get('s',0)<9],have='8.5.0-2ubuntu10.15',cmd=APT+'curl'),
 T('libxml2-ubuntu','libxml2 is out of date',U,'Update to 2.9.14+dfsg-1.3ubuntu3.10','web-01 web-02',d_(12,4),ubu('libxml2','2.9.14+dfsg-1.3ubuntu3.9'),have='2.9.14+dfsg-1.3ubuntu3.9',cmd=APT+'libxml2'),
 T('tls10','TLS 1.0 is still accepted',S,'Turn off TLS 1.0 and 1.1','files-01 dc-01',d_(10,14),sev=3,net=1,steps=['Check that no old program needs TLS 1.0','Turn it off with the group policy for Schannel','Restart both machines in a quiet hour']),
 T('tomcat-examples','The example pages of Tomcat are installed',S,'Remove webapps/examples','app-02',d_(10,20),who='LC',sev=3,net=1,cmd='sudo rm -r /opt/tomcat/webapps/examples'),
 T('hsts','web-02 does not insist on HTTPS',S,'Add the header Strict-Transport-Security','web-02',d_(10,9),sev=3,net=2,cmd='add_header Strict-Transport-Security "max-age=31536000" always;'),
 T('esxi-log','The ESXi host keeps its logs only on itself',S,'Send the logs to a log server','vm-host-01',d_(12,22),sev=3,steps=['Open a port for logs on your log server','Set Syslog.global.logHost in the advanced settings of the host']),
 T('tls-certificate','The TLS certificate of web-02 ends in 9 days',S,'Renew the certificate','web-02',d_(12,26),who='LC',sev=4,net=2,cmd='sudo systemctl enable --now certbot.timer\nsudo certbot renew --cert-name web-02',why='Valid until 4 January 2027, the timer of certbot is off'),
 T('nginx-version','nginx tells everybody its version',S,'Set server_tokens to off','web-01 web-02',d_(10,9),sev=4,net=2,cmd='server_tokens off;'),
 T('rsync-list','rsync lists its folders to everybody',S,'Set list = no in rsyncd.conf','app-01',d_(10,22),sev=4,net=1,cmd='list = no'),
 # fixed: seen as gone by a later scan
 T('openssl-rhel','OpenSSL is out of date',U,'Update to 3.5.10-1.el9_9','db-01',d_(12,12),who='TN',have='3.5.9-1.el9_9',st='Fixed',sev=1,closed=d_(12,26),why='rpm says 3.5.10-1.el9_9'),
 T('fw-snmp','SNMP answers to the name public',S,'Remove the community public','fw-01',d_(12,19),who='RA',st='Fixed',sev=1,closed=d_(12,26),why='No answer to the name public'),
 T('git-folder','The folder .git of web-01 is open',S,'Block .git in nginx','web-01',d_(12,22),who='LC',st='Fixed',sev=1,closed=d_(12,26),why='The page answers with 404'),
 T('share-public','Everybody can write to the share Public',S,'Take write access from Everyone','files-01',d_(11,20),who='MB',st='Fixed',sev=1,closed=d_(12,24),why='Only the group Office can write'),
 T('postgres-trust','PostgreSQL trusts its own network',S,'Replace trust in pg_hba.conf','db-01',d_(12,12),who='TN',st='Fixed',sev=0,closed=d_(12,24),why='A login without a password is refused'),
 T('tomcat-manager','The Tomcat manager has a known password',S,'Change the password of the manager','app-02',d_(12,14),who='LC',st='Fixed',sev=0,closed=d_(12,23),why='The known password is refused'),
 T('guest','The account Guest is switched on',S,'Turn off the account Guest','dc-01',d_(12,1),who='MB',st='Fixed',sev=2,closed=d_(12,23),why='The account is off'),
 T('web-backup','web-02 shows the folder backup',S,'Turn off autoindex','web-02',d_(12,8),who='LC',st='Fixed',sev=2,closed=d_(12,22),why='The page answers with 403'),
 T('vector-old','Vector is out of date',U,'Update to 0.56.0','log-01',d_(12,4),who='TN',have='0.55.0',st='Fixed',sev=2,closed=d_(12,19),why='vector says 0.56.0'),
 T('rsync-open','rsync lets everybody read /srv',S,'Set auth users in rsyncd.conf','app-01',d_(12,1),who='LC',st='Fixed',sev=1,closed=d_(12,17),why='The folder srv asks for a login'),
 T('autorun','AutoRun starts programs from a USB stick',S,'Turn off AutoRun','pc-17',d_(11,24),who='MB',st='Fixed',sev=2,closed=d_(12,15),why='NoDriveTypeAutoRun is 255'),
 T('openssl-web','OpenSSL is out of date',U,'Update to 3.0.13-0ubuntu3.16','web-01 web-02',d_(11,28),who='LC',have='3.0.13-0ubuntu3.15',st='Fixed',sev=1,closed=d_(12,10),why='dpkg says 3.0.13-0ubuntu3.16'),
]
DESC={
 'fw-admin':'Everybody in the internet can try passwords at the administration page of fw-01. Only the network of the office needs it.','smb1':'files-01 still speaks the first version of SMB, which has no protection against changed data. Windows does not need it since 2016.','ldap-signing':'dc-01 accepts LDAP without a signature. An attacker in the network can pass on the login of an administrator and use it.','print-spooler':'The print service runs on dc-01, where nobody prints. It has been a way to take over domain controllers more than once.','smb-signing':'files-01 accepts connections without a signature. An attacker in the network can pass on a login of another person.','bitlocker':'The disk of pc-17 can be read by anybody who takes the computer. BitLocker is there and switched off.','postgres-listen':'PostgreSQL on db-01 answers in every network. Only app-01 and app-02 need it.','root-login':'root can log in with a password over SSH on app-01 and app-02. Attackers try exactly this account all day.','esxi-ssh':'SSH on vm-host-01 is always on. It is meant for repairs only.','password-length':'The domain accepts passwords of 8 characters. Such a password is found in hours.','rdp-nla':'pc-17 shows its login screen to everybody in the network. With network level authentication only known users reach it.','tls10':'files-01 and dc-01 still accept TLS 1.0. All current programs can speak TLS 1.2 or newer.','tomcat-examples':'The example pages of Tomcat are reachable on app-02. They are made for learning and not for a server in use.','hsts':'A browser may open web-02 without encryption at the first visit. The header closes this.','esxi-log':'The logs of vm-host-01 are only on the host itself. After a break-in they are gone.','tls-certificate':'The certificate of web-02 is valid until 4 January 2027. After that browsers show a warning to every visitor.','nginx-version':'web-01 and web-02 send the version of nginx with every answer. That helps only an attacker.','rsync-list':'app-01 tells every caller which folders it offers. That helps only an attacker.',
 'fw-snmp':'Everybody in the network could read the configuration of fw-01 with the name public.','git-folder':'Everybody in the internet could download the source code of the shop.','share-public':'Every account of the domain could change the files of the office.','postgres-trust':'Every machine in 10.20.0.0/24 could open the database without a password.','tomcat-manager':'The manager had a password that stands in the manual.','guest':'Guest can log in to the domain controller without a password.','web-backup':'Everybody in the internet could see the files in the folder backup.','rsync-open':'Every machine in the network could read the folder srv.','autorun':'A USB stick could start a program on pc-17 by itself.'}
for t in TH: t['desc']=t['desc'] or DESC.get(t['key'],'')

# ---- log-01: the kernel and 50 packages that wait for the maker ----
NUM={'qemu':54,'sqlite3':48,'curl':43,'busybox':36,'python3.13':24,'openssh':20,'grub2':18,'libxml2':16,'expat':13,'perl':11,'krb5':10}
PK='qemu sqlite3 curl busybox python3.13 openssh grub2 libxml2 expat perl krb5 glibc vim gnutls28 git cryptsetup wget elfutils util-linux systemd patch glib2.0 openldap gnupg2 cpio gawk coreutils openssl libxslt sudo tcpdump shadow pam p11-kit ncurses libpng1.6 libgcrypt20 cyrus-sasl2 less nano unzip bzip2 iputils apt slang2 initramfs-tools lvm2 jq iptables tar'.split()
assert len(PK)==50,len(PK)
NICE={'qemu':'QEMU guest agent','sqlite3':'SQLite','busybox':'BusyBox','python3.13':'Python 3.13','openssh':'OpenSSH','grub2':'GRUB','perl':'Perl','krb5':'Kerberos library','glibc':'GNU C library','gnutls28':'GnuTLS','git':'Git','cryptsetup':'cryptsetup','wget':'Wget','glib2.0':'GLib','openldap':'OpenLDAP library','gnupg2':'GnuPG','openssl':'OpenSSL','pam':'PAM','ncurses':'ncurses','libpng1.6':'libpng','libgcrypt20':'Libgcrypt','cyrus-sasl2':'SASL library','gawk':'GNU awk','lvm2':'LVM','util-linux':'util-linux','coreutils':'GNU core tools','shadow':'shadow (login tools)','elfutils':'elfutils','libxslt':'libxslt'}
BIN={'openssl':'libssl3t64','qemu':'qemu-guest-agent','sqlite3':'libsqlite3-0','openssh':'openssh-server','grub2':'grub-common','krb5':'libkrb5-3','glibc':'libc6','gnutls28':'libgnutls30t64','glib2.0':'libglib2.0-0t64','openldap':'libldap2','gnupg2':'gpgv','pam':'libpam0g','ncurses':'libncursesw6','libpng1.6':'libpng16-16t64','cyrus-sasl2':'libsasl2-2','shadow':'passwd','expat':'libexpat1','libxslt':'libxslt1.1','p11-kit':'libp11-kit0','elfutils':'libelf1t64','slang2':'libslang2','vim':'vim-tiny','iputils':'iputils-ping'}
# which flaws of a package concern the part that is in use on log-01
LP={'qemu':[(0,r'(?i)guest-agent|\bqga|guest_exec'),(1,IN)],'openssh':[(1,r'musl|^ssh-agent|^In ssh-agent|ssh-keygen|^In ssh in|^ssh in|^In sftp in|^scp|GSSAPI'),(0,IN)],
 'sqlite3':[(1,r'(?i)\bcli\b|sqldiff|\.recover|zipfile|sha1|session|changeset|qrfEscape'),(3,r'(?i)fts[35]|r-tree'),(0,IN)],'systemd':[(1,IN)],'glibc':[(1,r'(?i)iconv|cp1255|catopen'),(0,IN)],
 'openssl':[(1,r'(?i)3779'),(0,IN)],'krb5':[(1,r'(?i)kdc|kadmind|kdb|account loc'),(3,r'(?i)two-component|realm'),(0,IN)],'expat':[(1,r'xmlwf'),(0,IN)],
 'libgcrypt20':[(1,r'(?i)elgamal|dilithium'),(0,IN)],'gnutls28':[(1,r'(?i)rsa-psk|SSL protocol'),(0,IN)],'pam':[(0,IN)],'glib2.0':[(0,IN)],'p11-kit':[(1,r'(?i)rpc'),(0,IN)],'ncurses':[(1,r'(?i)infocmp|tic |parse_entry'),(0,IN)],'util-linux':[(3,IN)],'shadow':[(3,IN)]}
ver=lambda p:TRX[p][0] if p in TRX else ''
OPEN=json.load(open(HERE+'/open_trixie.json'))
KDESC='A person with an ordinary account on log-01, or a program in one of its containers, can take over the whole machine. The kernel is seven months old.'
KCMD='sudo apt update\nsudo apt install linux-image-amd64'
for r in KERNEL: assert len(r)==9; r[7]=''
LOG=[dict(key='linux-kernel',sev=None,title='Linux kernel is out of date',kind=U,fix='Update to 6.12.122',on=['log-01'],cves=KERNEL,who='TN',st='Open',desc=KDESC,cmd=KCMD,steps=[],link=None,have='6.12.90',why='',restart='log-01',fd=d_(12,4),avail=d_(12,21),closed=None,by='',net=0)]
TT={'CVE-2019-12247':'Guest agent: integer overflow in the file commands','CVE-2019-12929':'Guest agent: command injection through guest_exec'}
LATER={'sqlite3':26,'python3.13':17,'curl':11,'libxml2':24,'gnutls28':23}
for n in PK:
    ids=[i for i in RAW['src'][n] if i in RAW['cve'] and (n in NUM or i in OPEN[n])]; k=NUM.get(n) or max(1,min(len(ids),{'glibc':11,'vim':11,'gnutls28':9,'git':8,'cryptsetup':8,'wget':7,'elfutils':7}.get(n,1+h(n)%6)))
    b=BIN.get(n,n); c=[]
    for i in ids[:k]:
        v=RAW['cve'][i]; s=max(v['s']) if v['s'] else 0; t=TT.get(i) or short(re.sub(r'^Qemu-kvm: ','',v['t'] or v['d']))
        u=next((u for u,p in LP.get(n,[(1,IN)]) if re.search(p,clean(v['t'] or v['d']))),1)
        if i not in OPEN[n] and u==0 and n!='qemu': u=1
        c.append([i,t,rate(s),s,u,0,1 if v['k'] else 0,'',''])
    c.sort(key=lambda r:(r[4]!=0,-r[6],r[2],-r[3],r[0])); m=len(c)
    LOG.append(dict(key='log-'+n.replace('.','-'),sev=None,title=NICE.get(n,n)+(' has a known flaw' if m==1 else ' has %d known flaws'%m),kind='none',fix='No update from Debian yet',on=['log-01'],cves=c,who='',st='Open',desc='',cmd='',steps=[],link=None,have=ver(b),why='dpkg, '+b+' '+ver(b),restart='',pkg=b,fd=d_(12,LATER.get(n,4)),avail=None,closed=None,by='',net=1 if n=='openssh' else 0))
ALL=TH+LOG
# ---- one rule for the severity: the worst CVE that is in use. Nothing in use: one step lower than the worst.
MAP={0:0,9:1,1:2,2:2,3:3} # from here on: 0 yes, 1 protected by a setting, 2 not in use, 3 not checked
SSHSET={'CVE-2026-3497':(1,'GSSAPIKeyExchange no'),'CVE-2025-32728':(2,'DisableForwarding is not used'),'CVE-2026-35414':(2,'No key with principals'),'CVE-2026-35387':(2,'No list of algorithms is set')}
FORCE={'vim-ubuntu':3,'openssh-rhel':(0,3)}
for t in ALL:
    c=t['cves']; t['sevwhy']=''
    for r in c:
        r[4]=MAP[r[4]]; f=FORCE.get(t['key'])
        if t['key']=='openssh-signal-handler' and r[0] in SSHSET: r[4],r[8]=SSHSET[r[0]]
        if f==3 or (f and r[4]==f[0]): r[4]=3; r[8]='' if f==3 else 'sshd_config was not readable'
    c.sort(key=lambda r:({0:0,3:1,1:2,2:3}[r[4]],-r[6],r[2],-r[3],r[0])) if t['key']!='linux-kernel' else None
    t['use']=[sum(1 for r in c if r[4]==k) for k in range(4)] if c else None
    if c:
        on=[r[2] for r in c if r[4] in(0,3)]; w=min(r[2] for r in c)
        if on: t['sev']=min(on); t['sevwhy']=('' if t['sev']==w else 'The worst flaw that applies is %s. A %s one does not apply here.'%(SEV[t['sev']],SEV[w]))
        else: t['sev']=min(w+1,3); t['sevwhy']='One step below its worst flaw, because none applies here.' if w<3 else ''
    t['ans']=0 if not c or t['use'][0] else 3 if t['use'][3] else 1 if t['use'][1] else 2
    t['att']=sum(1 for r in c if r[6] and r[4] in(0,3))
import datetime as D
TODAY=D.date(2026,12,26); RULE=[14,30,45,90,None]; ATT=7
fmt=lambda d:'Today' if d==TODAY else '%d %s'%(d.day,d.strftime('%b')) if d.year==2026 or d.month<7 else d.isoformat()
for t in ALL:
    t['found']=fmt(t['fd']); r=ATT if t['att'] else RULE[t['sev']]
    t['dd']=max(t['fd'],t['avail'] or t['fd'])+D.timedelta(r) if r and t['kind']!='none' else None
    if t['key']=='tls-certificate': t['dd']=D.date(2027,1,4)
    if t['st'] in('Accepted','Fixed'): t['dd']=None
    t['due']=fmt(t['dd']) if t['dd'] else ''; t['late']=(TODAY-t['dd']).days if t['dd'] and t['dd']<TODAY else 0
    t['live']=t['st'] not in('Accepted','Fixed'); t['todo']=t['live'] and t['kind']!='none'; t['wait']=t['live'] and t['kind']=='none'
# ---- one order for the dashboard, the lists and the reports: late, severity, used in attacks, reachable from the internet, due
ALL.sort(key=lambda t:(t['kind']=='none',-min(t['late'],1),t['sev'],0 if t['att'] else 1,0 if t['net']==2 else 1,t['dd'] or D.date(2099,1,1),-(t['use'][0] if t['use'] else 0),t['title']))
by={t['key']:t for t in ALL}
TODO=[t for t in ALL if t['todo']]; WAIT=[t for t in ALL if t['wait']]; ACC=[t for t in ALL if t['st']=='Accepted']; FIXED=sorted([t for t in ALL if t['st']=='Fixed'],key=lambda t:t['closed'],reverse=True)
FIRST=TODO[:5]
def of(m): return [t for t in ALL if m in t['on']]
def sevs(ts):
    r=[0]*5
    for t in ts: r[t['sev']]+=t['todo']
    return r
MACH=[dict(name=a,system=b,addr=c,team=d,icon=e,at=f,things=of(a),s=sevs(of(a)),wait=sum(t['wait'] for t in of(a))) for a,b,c,d,e,f in MACHINES]
TOTAL=sevs(ALL)

# ---- one story: when a machine was added, when a person was there, who took what and when
import datetime as DT
def t_(d,hm): a,b=hm.split(':'); return DT.datetime(d.year,d.month,d.day,int(a),int(b))
ADDED={m[0]:t_(D.date(2026,9,18),'10:%02d'%(5+k*2))for k,m in enumerate(MACHINES)}
ADDED.update({'log-01':t_(D.date(2026,12,4),'14:10'),'backup-01':t_(D.date(2026,12,4),'14:31'),'fw-01':t_(D.date(2026,12,18),'10:20'),'vm-host-01':t_(D.date(2026,12,21),'08:48')})
ADDBY={'fw-01':'RA','vm-host-01':'TN'}
FIRSTSCAN={m:(t_(D.date(2026,9,18),'10:40') if ADDED[m].month==9 else ADDED[m]+DT.timedelta(minutes=12)) for m in ADDED}
AT={'JH':'13:58','TN':'08:39','LC':'09:12','RA':'10:02','MB':'08:47'}; LAST={'JH':TODAY,'TN':TODAY,'LC':D.date(2026,12,25),'RA':D.date(2026,12,24),'MB':D.date(2026,12,23)}
def login(p,after): # the first login of this person after a moment
    d=after.date()
    while d<=LAST[p]:
        x=t_(d,AT[p])
        if x>=after and (d.weekday()<5 or d in(LAST[p],) or p=='JH'): return x
        d+=D.timedelta(1)
    return None
nightly=dict((m[0],m[5] or '05:00') for m in MACHINES)
def scan_time(t):
    m=t['on'][0]; first=max(FIRSTSCAN[x] for x in t['on'])
    return first if t['fd']==first.date() else t_(t['fd'],nightly[m])
for t in ALL:
    t['ft']=scan_time(t); t['taken']=None
    if t['who']:
        x=login(t['who'],max(t['ft'],t_(t['avail'],'09:00') if t['avail'] else t['ft']))
        t['taken']=(t['who'],x+DT.timedelta(minutes=1+h(t['key'])%17)) if x else ('JH',login('JH',t['ft'])+DT.timedelta(minutes=2+h(t['key'])%9))
ACCEPT={'password-length':('JH',t_(D.date(2026,12,25),'15:20'),D.date(2027,3,31),'The new login with a second factor starts in March.')}
def when(x,short=False):
    d=x.date(); n={TODAY:'Today',TODAY-D.timedelta(1):'Yesterday'}.get(d) or '%d %s'%(d.day,d.strftime('%B'))
    return n if short else n+', '+x.strftime('%H:%M')
DAYS=sorted({t['fd'] for t in ALL}|{t['closed'] for t in ALL if t['closed']})
newon=lambda d,m=None:[t for t in ALL if t['fd']==d and (not m or m in t['on'])]
fixon=lambda d,m=None:[t for t in ALL if t['closed']==d and (not m or m in t['on'])]
# ---- 12 weeks: the last two values are counted from the rows above, the ones before are the sample
WEEKS=[TODAY-D.timedelta(7*k) for k in range(12,-1,-1)]
def open_on(d): 
    r=[0]*5
    for t in ALL:
        if t['kind']!='none' and t['fd']<=d and not(t['closed'] and t['closed']<=d) and not(t['key']=='password-length' and d>=D.date(2026,12,25)): r[t['sev']]+=1
    return r
OLDX=[[11,10,12,11,9,9,8,7,6,4,2,0,0],[31,30,30,27,26,23,24,20,15,9,4,0,0],[27,27,25,26,23,22,19,15,10,7,3,0,0],[9,9,8,7,7,6,6,5,4,3,1,0,0],[5,5,5,4,4,4,3,3,2,2,1,0,0]]
TREND=[[open_on(d)[k]+OLDX[k][i] for i,d in enumerate(WEEKS)] for k in range(5)]
assert [x[-1] for x in TREND]==TOTAL,([x[-1] for x in TREND],TOTAL)
# ---- the 363 packages of log-01 ----
def packages():
    pr=[]
    import lzma
    prio={}
    for b in lzma.open(HERE+'/Packages.xz','rt').read().split('\n\n'):
        m=re.search(r'^Package: (.*)$',b,re.M)
        if m: prio[m[1]]=(re.search(r'^Priority: (.*)$',b,re.M) or [0,''])[1],(re.search(r'^Depends: (.*)$',b,re.M) or [0,''])[1],(re.search(r'^Pre-Depends: (.*)$',b,re.M) or [0,''])[1]
    want=[p for p,v in prio.items() if v[0] in('required','important','standard')]
    want+=[BIN.get(n,n) for n in PK]+'openssh-server openssh-sftp-server grub-pc grub-pc-bin grub2-common linux-image-amd64 sudo git htop tmux ca-certificates chrony jq tcpdump screen rsync libslang2 libntfs-3g89t64 systemd-resolved python3-apt python3-debian unattended-upgrades nftables apparmor gnupg xz-utils zstd strace file groff-base python3-requests python3-yaml git-man ncurses-term psmisc usbutils pciutils ethtool bridge-utils net-tools ssl-cert smartmontools sysstat iotop parted gdisk dosfstools lm-sensors wireguard-tools python3-cryptography python3-jinja2 ncdu tree pigz'.split()
    seen=[];q=list(dict.fromkeys(want))
    while q and len(seen)<900:
        p=q.pop(0)
        if p in seen or p not in TRX: continue
        seen.append(p)
        for dep in (prio[p][1]+', '+prio[p][2]).split(','):
            n=re.sub(r'[\s(:|].*','',dep.strip())
            if n and n not in seen and n in TRX: q.append(n)
    return seen
_ps=packages()
extra=[('docker-ce','5:29.1.3-1~debian.13~trixie','Docker engine'),('docker-ce-cli','5:29.1.3-1~debian.13~trixie','Docker command line'),('containerd.io','2.2.1-1~debian.13~trixie','Container runtime'),('docker-buildx-plugin','0.30.1-1~debian.13~trixie','Docker build plugin'),('docker-compose-plugin','5.0.0-1~debian.13~trixie','Docker Compose'),('vector','0.56.0-1','Log collector'),('linux-image-6.12.90+deb13-amd64','6.12.90-2','Linux kernel')]
need=[BIN.get(n,n) for n in PK]+['cron','systemd','openssh-server','dbus','chrony','udev','qemu-guest-agent']
n=363-len(extra)
_ps=[p for p in _ps if p!='linux-image-amd64']
keep=[p for p in _ps if p in need]; rest=[p for p in _ps if p not in need]
PKG=[(p,TRX[p][0],TRX[p][2]) for p in keep+rest[:n-len(keep)]]+extra
assert len(PKG)==363,len(PKG)
if __name__=='__main__':
    print(len(PK),len(ALL),TOTAL,len(_ps)); 
    for m in MACH: print(m['name'],m['s'],sum(m['s']),sum(len(t['cves']) for t in m['things']))
    from collections import Counter
    print(Counter(r[2] for r in KERNEL)); print(*KERNEL[:12],sep='\n'); print(*KERNEL[1900:1904],*KERNEL[5900:5903],*KERNEL[7600:7603],sep='\n')
    print([ (t['key'],len(t['cves'])) for t in ALL])
    print([b for b in need if b not in [p[0] for p in PKG]])
