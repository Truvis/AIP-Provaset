# the data form: a schema, the rules as code, and ten examples that go through both
T='`'
SCHEMA={"$schema":"https://json-schema.org/draft/2020-12/schema","title":"applies/<distro>-<release>.jsonl: one line","oneOf":[{"$ref":"#/$defs/head"},{"$ref":"#/$defs/condition"},{"$ref":"#/$defs/flaws"}],"$defs":{
 "text":{"type":"string","minLength":1,"maxLength":120,"pattern":"^[^\\u2014\\n]*$"},
 "proof":{"type":"object","additionalProperties":False,"required":["how","where","on"],"properties":{"how":{"enum":["lab","code"]},"where":{"type":"string"},"on":{"type":"string","format":"date"},"states":{"type":"array","items":{"type":"string"}}}},
 "source":{"type":"object","additionalProperties":False,"required":["url","says"],"properties":{"url":{"type":"string","pattern":"^https://"},"says":{"type":"string","maxLength":300},"seen":{"type":"string","format":"date"},"sha256":{"type":"string"}}},
 "head":{"type":"object","additionalProperties":False,"required":["kind","schema_version","distro","release","made"],"properties":{"kind":{"const":"applies"},"schema_version":{"const":"1.0"},"distro":{"type":"string"},"release":{"type":"string"},"made":{"type":"string"}}},
 "condition":{"type":"object","additionalProperties":False,"required":["condition","shape","asks","true","false","unread","word","sources","read_by","checked_by","proven","approved_by"],
  "properties":{"condition":{"type":"string","pattern":"^[a-z0-9-]{3,60}$"},
   "shape":{"enum":["kernel-setting","kernel-part","kernel-module","package-part","build-part","service-used","server-setting","library-used","mount","device","accounts","boot","person"]},
   "fact":{"description":"One request of the fact catalogue. Missing only for the shape person.","type":"object","required":["fact"]},
   "open":{"description":"Values that let the flaw in","type":"array"},"shut":{"description":"Values that shut it. A value in neither list is 'unread'","type":"array"},
   "asks":{"$ref":"#/$defs/text"},"shown":{"$ref":"#/$defs/text"},"true":{"$ref":"#/$defs/text"},"false":{"$ref":"#/$defs/text"},"unread":{"$ref":"#/$defs/text"},
   "word":{"description":"What the answer is called when it is proven and false","enum":["protected","not_in_use","only_if"]},"keep":{"$ref":"#/$defs/text"},"shut_by":{"$ref":"#/$defs/text"},
   "defaults":{"type":"object","additionalProperties":{"type":"string"}},
   "sources":{"type":"array","minItems":1,"items":{"$ref":"#/$defs/source"}},"read_by":{"type":"array","minItems":1,"items":{"type":"string"}},"checked_by":{"type":"array","items":{"type":"string"}},
   "proven":{"oneOf":[{"type":"null"},{"$ref":"#/$defs/proof"}]},"approved_by":{"type":["string","null"]}},
  "if":{"properties":{"shape":{"const":"person"}}},"then":{"not":{"required":["fact"]},"properties":{"word":{"const":"only_if"}}},"else":{"required":["fact","open","shut","shown"]}},
 "flaws":{"type":"object","additionalProperties":False,"required":["package","versions","ids","all","read_by","checked_by"],
  "properties":{"package":{"type":"string"},"versions":{"description":"Source versions for which this was read. Another version: the conditions of the shapes build-part and kernel-part are looked at again by code","type":"array","minItems":1,"items":{"type":"string"}},
   "ids":{"type":"array","minItems":1,"items":{"type":"string","pattern":"^(19|20)[0-9]{2}-[0-9]{4,}$"}},"all":{"description":"Every condition that has to be there. A list inside is 'one of these'","type":"array","minItems":1,"items":{"oneOf":[{"type":"string"},{"type":"array","minItems":2,"items":{"type":"string"}}]}},
   "read_by":{"type":"array","minItems":1,"items":{"type":"string"}},"checked_by":{"type":"array","items":{"type":"string"}},"note":{"$ref":"#/$defs/text"}}}}}
D='2026-12-26'
def con(id,shape,asks,true,false,unread,word,sources,proven,**k):
    c={"condition":id,"shape":shape}
    for x in('fact','open','shut'):
        if x in k: c[x]=k.pop(x)
    c.update({"asks":asks})
    if 'shown' in k: c['shown']=k.pop('shown')
    c.update({"true":true,"false":false,"unread":unread,"word":word}); by=k.pop('read_by',['reader']); ch=k.pop('checked_by',['checker']); c.update(k)
    c.update({"sources":[{"url":u,"says":s,"seen":D} for u,s in sources],"read_by":by,"checked_by":ch,"proven":proven,"approved_by":None}); return c
lab=lambda w,*s:{"how":"lab","where":w,"on":D,"states":list(s)}; code=lambda w,*s:{"how":"code","where":w,"on":D,"states":list(s)}
VM='virtual machine with linux 6.12.122-1'
VULNS='https://git.kernel.org/pub/scm/linux/security/vulns.git'
KDEB='https://deb.debian.org/debian-security/pool/updates/main/l/linux-signed-amd64/linux-image-6.12.122+deb13-amd64_6.12.122-1_amd64.deb'
C=[
 con('account-here','accounts','Somebody has an account, or a container runs','Every account can reach this part.','Nobody but root can log in, and nothing else runs.','The accounts could not be read.','protected',[(VULNS,'PR:L in the reasons of the kernel team: an ordinary account is enough')],None,fact={"fact":"accounts"},open=["some"],shut=["none"],shown='{accounts} accounts, {containers} container',checked_by=[]),
 con('ipv6-on','kernel-setting','IPv6 is on','Packets from the network alone reach this part.','IPv6 is off.','`net.ipv6.conf.all.disable_ipv6` could not be read.','protected',[(VULNS,'CVE-2026-146023.cvss: "icmpv6_rcv has no credential or capability check"')],None,fact={"fact":"sysctl","key":"net.ipv6.conf.all.disable_ipv6"},open=["0"],shut=["1"],shown='`disable_ipv6 {value}`',checked_by=[],defaults={"debian 13":"0"}),
 con('own-network-for-accounts','kernel-setting','Accounts may make a network of their own','Every account can be administrator of a network of its own.','Accounts cannot make a network of their own.','`kernel.unprivileged_userns_clone` could not be read.','protected',[('https://deb.debian.org/debian-security/pool/updates/main/l/linux/linux_6.12.122-1.debian.tar.xz','"int unprivileged_userns_clone = 1"')],lab(VM,'1: an ordinary account made one','0: refused'),fact={"fact":"sysctl","key":"kernel.unprivileged_userns_clone"},open=["1"],shut=["0"],shown='`kernel.unprivileged_userns_clone {value}`',keep='Keep `kernel.unprivileged_userns_clone 0`.',shut_by='Shut it: `kernel.unprivileged_userns_clone=0`',defaults={"debian 13":"1","ubuntu 24.04":"1, and AppArmor limits it","rhel 9":"not there"}),
 con('nf-tables-usable','kernel-module','The firewall part nf_tables can be loaded','nf_tables is loaded, or loads by itself.','nf_tables is blocked.','The list of kernel parts could not be read.','protected',[(KDEB,'modules.alias: nf_tables loads by the name of its netlink family')],None,fact={"fact":"kmod","name":"nf_tables"},open=["usable"],shut=["blocked"],shown='nf_tables is {value}',checked_by=[]),
 con('bpf-for-accounts','kernel-setting','Accounts may load BPF programs','Every account can load BPF programs.','Only root can load BPF programs.','`kernel.unprivileged_bpf_disabled` could not be read.','protected',[(KDEB,'NEWS.Debian: "unprivileged calls to bpf() are disabled by default"')],lab(VM,'2: refused for an ordinary account'),fact={"fact":"sysctl","key":"kernel.unprivileged_bpf_disabled"},open=["0"],shut=["1","2"],shown='`kernel.unprivileged_bpf_disabled {value}`',keep='Keep `kernel.unprivileged_bpf_disabled {value}`.',defaults={"debian 13":"2","ubuntu 24.04":"2","rhel 9":"2"}),
 con('kernel-has-sched-ext','kernel-part','This kernel has the part','The part is in this kernel.','Debian built this kernel without the part.','The settings of this kernel could not be read.','not_in_use',[(KDEB,'boot/config: "# CONFIG_SCHED_CLASS_EXT is not set"')],code('the package linux-image-6.12.122+deb13-amd64','the file of this build says no'),fact={"fact":"kernel_config","name":"SCHED_CLASS_EXT"},open=["y","m"],shut=["not set"],shown='`CONFIG_SCHED_CLASS_EXT` is {value}'),
 con('qemu-emulator-installed','package-part','The emulator is installed','The emulator is installed.','Only the guest agent is installed, not the emulator.','The list of packages could not be read.','not_in_use',[('https://deb.debian.org/debian/pool/main/q/qemu/','qemu-guest-agent holds one program, /usr/sbin/qemu-ga')],code('the list of files of qemu-guest-agent 1:10.0.13+ds-0+deb13u1','no file of the emulator in it'),fact={"fact":"pkg_any","names":["qemu-system-*","qemu-utils","qemu-block-extra","qemu-user*"]},open=["some"],shut=["none"],shown='{value}'),
 con('guest-agent-adds-keys','server-setting','The guest agent runs and may add SSH keys','The host may add SSH keys through the guest agent.','The guest agent may not add SSH keys.','`/etc/qemu/qemu-ga.conf` could not be read.','protected',[('https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-12080.json','"disabled by adding it to the qemu-guest-agent block list"')],None,fact={"fact":"kv","path":"/etc/qemu/qemu-ga.conf","format":"equals","key":"general.block-rpcs"},open=["not named"],shut=["guest-ssh-add-authorized-keys"],shown='`block-rpcs` {value}',shut_by='Shut it: `block-rpcs=guest-ssh-add-authorized-keys`',defaults={"debian 13":"empty"},checked_by=[]),
 con('host-adds-a-key','person','The host adds a key for a hostile account','','','','only_if',[('https://security-tracker.debian.org/tracker/CVE-2026-12080','"requires an external management layer (e.g., libvirt) to trigger"')],None,checked_by=[]),
 con('sshd-tunnels','server-setting','sshd allows tunnels','sshd allows tunnels.','sshd allows no tunnels.','The settings of sshd could not be read.','protected',[('https://www.openssh.org/releasenotes.html','10.6: "PermitTunnel, disabled by default"')],lab('container debian:13, openssh-server 1:10.0p1-7+deb13u4','not set: tunnel refused','no: tunnel refused','yes: tunnel opened'),fact={"fact":"instances","name":"sshd","keys":["permittunnel"]},open=["yes","point-to-point","ethernet"],shut=["no"],shown='`PermitTunnel {value}`',keep='Keep `PermitTunnel no`.',defaults={"debian 13":"no"}),
 con('sshd-compression','server-setting','sshd takes compression','sshd takes compressed connections.','sshd takes no compression.','The settings of sshd could not be read.','protected',[('https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html','Compression: "The default is yes"')],None,fact={"fact":"instances","name":"sshd","keys":["compression"]},open=["yes","delayed"],shut=["no"],shown='`Compression {value}`',shut_by='Shut it: `Compression no`',defaults={"debian 13":"yes"},checked_by=[]),
 con('strange-archive','person','Somebody unpacks a strange archive with tar','','','','only_if',[('https://bugzilla.redhat.com/show_bug.cgi?id=2455360','"pre-extraction inspection using tar -t ... and later extracts it using GNU tar"')],None,checked_by=[]),
 con('grub-from-the-network','boot','GRUB starts from the network, or may be told to','GRUB can use the network at the start.','GRUB starts from the disk of this machine, and Secure Boot is off.','`{path}` could not be read.','not_in_use',[('https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-113747.json','"Default local-disk boot that never enables GRUB networking does not reach this code"')],None,fact={"fact":"boot","keys":["grub_network","secure_boot"]},open=["network","secure boot on"],shut=["disk, secure boot off"],shown='{value}'),
]
for c in C:
    if c['shape']=='person': c['true']=c['asks']+'.'; c['false']='Nothing on the machine can show that nobody does it.'; c['unread']='Nothing on the machine can show it.'
FL=[("linux",["6.12.122-1"],["2026-146023"],["ipv6-on"]),("linux",["6.12.122-1"],["2026-63858"],["account-here","own-network-for-accounts","nf-tables-usable"]),("linux",["6.12.122-1"],["2026-139296"],["bpf-for-accounts"]),("linux",["6.12.122-1"],["2026-143085"],["kernel-has-sched-ext"]),
 ("qemu",["1:10.0.13+ds-0+deb13u1"],["2026-125683"],["qemu-emulator-installed"]),("qemu",["1:10.0.13+ds-0+deb13u1"],["2026-12080"],["guest-agent-adds-keys","host-adds-a-key"]),("openssh",["1:10.0p1-7+deb13u4"],["2026-106586"],["sshd-tunnels"]),("openssh",["1:10.0p1-7+deb13u4"],["2026-106585"],["sshd-compression","account-here"]),("tar",["1.35+dfsg-3.1"],["2026-5704"],["strange-archive"]),("grub2",["2.12-9+deb13u4"],["2026-113747"],["grub-from-the-network"])]
FLAWS=[{"package":p,"versions":v,"ids":i,"all":a,"read_by":["reader"],"checked_by":["checker"] if i[0] in('2026-139296','2026-143085','2026-125683','2026-106586','2026-113747') else []} for p,v,i,a in FL]
# made-up readings of the made-up server srv-01: condition -> (state, value shown)
READ={'account-here':('true',dict(accounts=3,containers=1)),'ipv6-on':('true',dict(value='0')),'own-network-for-accounts':('true',dict(value='1')),'nf-tables-usable':('true',dict(value='loaded')),'bpf-for-accounts':('false',dict(value='2')),'kernel-has-sched-ext':('false',dict(value='not set')),'qemu-emulator-installed':('false',dict(value='Only `qemu-guest-agent`')),'guest-agent-adds-keys':('true',dict(value='is empty, `qemu-ga` runs as root')),'sshd-tunnels':('false',dict(value='no')),'sshd-compression':('true',dict(value='yes')),'grub-from-the-network':('unread',dict(value='',path='/boot/grub/grub.cfg'))}
WORD={'yes':'Yes','only_if':'Only if','not_checked':'Not checked','protected':'Protected','not_in_use':'Not in use'}
def answer(all_,cond,read):
    """states of the conditions -> (answer, the condition that decides). Nothing here closes a finding."""
    st=[(cond[i],read.get(i,('person',{}))[0] if cond[i]['shape']!='person' else 'person') for i in all_]
    for c,s in st:
        if s=='false' and c['proven']: return c['word'],c
    for c,s in st:
        if s=='false': return 'only_if',c        # read by people and not proven: it may be said, and it still counts
    for c,s in st:
        if s=='unread': return 'not_checked',c
    for c,s in st:
        if s=='person': return 'only_if',c
    return 'yes',st[-1][0]
COUNTS={'yes':True,'only_if':True,'not_checked':True,'protected':False,'not_in_use':False} # counts for the severity and the number of the entry
