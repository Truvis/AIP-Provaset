import json,collections,sys,re
sys.path.insert(0,'.')
from checked import C1,C2
A='../'; u=json.load(open('universe.json')); M=u['meta']; KEV=set(u['kev'])
S=json.load(open(A+'kernel/sorted.json')); KE=json.load(open(A+'kernel/entries.json'))['entries']
F=[]
# ---------- packages other than the kernel
NOW={ # what the checks changed: cve -> (answer, why, by)
 'CVE-2026-113747':('only if','Holds only with Secure Boot off. With it on, root can switch GRUB networking on in grub.cfg: Debian\'s signed grubx64.efi holds the parts http, net and tftp.','checker 1'),
 'CVE-2026-103945':('only if','Same rule as CVE-2026-113747: the part http is in the signed grubx64.efi.','this plan, looked into the package'),
 'CVE-2026-92728':('only if','Same rule as CVE-2026-113747: the parts net and dns are in the signed grubx64.efi.','this plan, looked into the package'),
 'CVE-2026-13017':('only if','The reader wrote it himself: with Secure Boot on it is "only if", because root could add cryptomount. The state of Secure Boot is not known here.','reader, applied by this plan'),
 'CVE-2026-115872':('only if','Same rule as CVE-2026-13017: the part luks is in the signed grubx64.efi.','this plan, looked into the package'),
 'CVE-2026-106585':('open here','One yardstick for all: the kernel reader counts "needs an account" as open, because there are three accounts. The server takes compression by default, and nothing else is needed.','this plan'),
 'CVE-2024-56433':('only if','Docker is here. The user numbers of containers and their folders were not compared with /etc/subuid.','checker 2'),
}
SETTLED={'CVE-2026-60001':'Checker 2 could not open the commit. It was opened for this plan: it adds the pause in auth2-chall.c and auth2-gss.c, for keyboard-interactive and GSSAPI and for nothing else.',
 'CVE-2026-88830':'Checker 2 found the client half not shown. The maker writes in the commit of the fix (89ac8277): "All callers of pstm_montgomery_reduce() are currently in pstm_exptmod() and they all pass a preallocated temporary buffer, so the incorrect code is unreachable". The server part is not in Debian\'s busybox.'}
LONGER={'CVE-2026-13757':'The flawed code is in the library too. Closed by other facts: no program imports p11_kit_remote_serve_*, no module file has a remote: line.',
 'CVE-2026-76781':'A document can name its own catalog. Closed by another fact: the one program that reads XML here reads files of root only.',
 'CVE-2026-124738':'Compare the program file behind the process, not its mount namespace. Read units in /usr/lib/systemd/system too.','CVE-2026-157324':'Same as CVE-2026-124738.',
 **{c:'Read SSHD_OPTS in /etc/default/ssh and the command line of the running sshd too: "sshd -T" does not show them.' for c in('CVE-2026-106553','CVE-2026-106586','CVE-2026-59998','CVE-2026-60000','CVE-2026-73283')}}
def fact(e):
    p,k,c,r=e['package'].split(' ')[0],e['kind'],e['cve'],e['read']
    if c in('CVE-2026-12080','CVE-2026-54411','CVE-2025-8941','CVE-2026-148716','CVE-2026-146838','CVE-2026-3184','CVE-2026-88838','CVE-2026-31879x'): return 'etc-files'
    if c in('CVE-2026-55654','CVE-2026-121481','CVE-2026-6390','CVE-2026-73070','CVE-2026-73074','CVE-2026-78409'): return 'build'
    if c in('CVE-2026-76642','CVE-2026-78410'): return 'mounts'
    if c=='CVE-2024-56433': return 'accounts'
    if c=='CVE-2026-145112': return 'none'
    if p in('grub2','efivar'): return 'grub'
    if p=='openssh' and '(server' in e['package'] : return 'sshd'
    if c in('CVE-2026-107778','CVE-2026-144713'): return 'sshd'
    if p=='openssh': return 'account-files'
    if p in('python3.13','perl','liberror-perl','python-urllib3','requests','python-apt'): return 'script-use'
    if k=='part not installed': return 'package-files'
    if k=='part not built in': return 'build' if c!='CVE-2026-9545' else 'library-users'
    if p=='busybox' and k=='service has to run': return 'running'
    if c in('CVE-2026-127039','CVE-2026-127231'): return 'kernel-settings'
    if p=='curl' and r.startswith('File ~/.netrc') or c in('CVE-2026-155333',): return 'account-files'
    if c=='CVE-2026-18938': return 'package-files'
    if k in('only as a library for another program','service has to run') and p!='acl': return 'library-users'
    if c=='CVE-2026-146837': return 'library-users'
    return 'start-lines'
KIND={'part not installed':'the part is not installed','part not built in':'the part is not in this build','other hardware or system':'other hardware','service has to run':'the service does not run','feature off by a setting':'a setting is off','disputed or no flaw by the maker':'the maker says: not this version','only as a library for another program':'no program uses the library that way'}
OKIND={'a person has to open or start something':'somebody or a job opens something hostile','only as a library for another program':'a program uses the library in one certain way','feature off by a setting':'somebody uses an option that is off by default','local account needed':'an account on this machine attacks','administrator rights needed':'an administrator goes around Secure Boot','feature on by default':'a feature is on, and somebody uses it','part not installed':'an extra package is installed','service has to run':'an own program offers a service with it'}
for f in ['qemu-grub','curl-net','sqlite-lang','busybox-tools','ssh-xml']:
    for e in json.load(open(A+f+'/entries.json')):
        c=e['cve']; a=e['answer_here']; n=NOW.get(c)
        ans=n[0] if n else a
        k=(KIND if ans=='not here' else OKIND).get(e['kind']) 
        if c in NOW: k='an administrator goes around Secure Boot' if e['package']=='grub2' else 'every account and every program that runs here' if c=='CVE-2026-106585' else 'user numbers of containers overlap'
        if c=='CVE-2026-121481': k='the maker says: not this version'
        d=dict(cve=c,package=e['package'],before=a,answer=ans,kind=k,facts=[fact(e)],needs=e['needs'],sentence=e['sentence'],read=e['read'],source=e.get('source_long') or e['source'],sure=e['sure'],read_by=f,checked_by=('checker 1' if c[4:] in C1 else 'checker 2' if c[4:] in C2 else None))
        if n: d['changed']=n[1]; d['changed_by']=n[2]
        if c in SETTLED: d['settled']=SETTLED[c]
        if c in LONGER: d['also_read']=LONGER[c]
        F.append(d)
F.append(dict(cve='CVE-2025-8941',package='pam',before=None,answer='not known',kind='one reading only',facts=['etc-files'],needs='The module pam_namespace makes private folders inside a folder that a local user can change.',
 sentence='Not open by default: no login uses pam_namespace.',read="no line with pam_namespace in /etc/pam.d, /usr/lib/pam.d, /usr/share/pam-configs; no line but comments in /etc/security/namespace.conf and namespace.d",
 source='https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-8941.json: "Disable the `pam_namespace` module if it is not essential"; https://security-tracker.debian.org/tracker/CVE-2025-8941: "check likely RedHat specific incomplete fix"; both files looked at in a debian:13 container with 351 packages: no such line',
 sure='concluded',read_by='this plan',checked_by=None,changed='No reader had it: Debian calls it undetermined, and the scan counts it. One reading says "not here", a second one is missing.',changed_by='this plan'))
# ---------- kernel
DK={'arch':('the part is not in this build','kernel-build'),'absent':('the part is not in this build','kernel-build'),'version':('the part is not in this build','kernel-build'),'absent-src':('the part is not in this build','kernel-build'),
 'net':('packets from the network, no account','kernel-settings'),'role-net':('this machine works as a router','net-setup'),'ipsec':('not set up here','net-setup'),'hw-offload':('no such device','net-setup'),'ipvs':('every account, by a network of its own','kernel-settings'),
 'any':('every account and every program that runs here','accounts'),'mptcp':('every account and every program that runs here','kernel-settings'),'iouring':('every account and every program that runs here','kernel-settings'),'sctp':('every account, the part loads by itself','kernel-modules'),'can':('every account, the part loads by itself','kernel-modules'),'l2tp':('every account, the part loads by itself','kernel-modules'),'vsock':('every account and every program that runs here','kernel-modules'),
 'ext4-user':('every account and every program that runs here','mounts'),'overlay':('every account and every program that runs here','mounts'),'userns':('every account, by a network of its own','kernel-settings'),
 'bpf':('a setting is off','kernel-settings'),'perf':('a setting is off','kernel-settings'),'trace':('only root can open the files','accounts'),'root':('one reading only','accounts'),'gpio':('no such device','devices'),'delegated':('every account and every program that runs here','accounts'),'screen':('an account sits at the screen or is in group video','accounts'),'selinux':('a setting is off','kernel-settings'),
 'service':('not set up here','kernel-modules'),'badserver':('not set up here','mounts'),'mount':('not set up here','mounts'),'ext4-fc':('a setting is off','disk-options'),'ext4-inline':('a setting is off','disk-options'),'ext4-opt':('a setting is off','disk-options'),'ext4-image':('somebody mounts a foreign or broken disk','mounts'),'disk-event':('a disk fails','disk-options'),
 'kvmhost':('no such device','machine-type'),'hyper-kvm':('the operator of the host attacks','machine-type'),'hyper-other':('no such device','machine-type'),'cpu':('it depends on the processor','machine-type'),'hw':('no such device','kernel-modules'),'gpu':('no such device','kernel-modules'),'hw-builtin':('the device is there','devices'),'dma-fence':('the device is there','devices'),
 'sound':('no such device','devices'),'usb':('no such device','kernel-modules'),'usb-core':('a device fails or is pulled out','devices'),'gadget':('no such device','devices'),'btradio':('no such device','devices'),'wifi':('no such device','devices'),'wpan':('no such device','devices'),'raid':('not set up here','kernel-modules'),'dax':('no such device','devices'),'hugetlb':('a setting is off','kernel-settings'),'boot-table':('it depends on the processor','machine-type'),'unsorted':('nobody knows who can reach it','none'),'lsm-unclear':('nobody knows who can reach it','none')}
KA={d:(e['answer_here'],e['sentence'],e['read'],e['source'],e['sure']) for e in KE for d in e['doors']}
KA={d:v for d,v in KA.items()}
SV={} # sentences of doors that stand twice
for e in KE:
    for d in e['doors']: SV.setdefault(d,[]).append(e)
R1='Read once for this plan in the source of 6.12.122: '
ROOT={'CVE-2024-25740':'needs /dev/ubi_ctrl and flash memory','CVE-2025-40146':'needs a write to queue/nr_requests in /sys, a file of root','CVE-2026-100053':'needs /dev/ublk-control, a file of root','CVE-2026-139192':'needs the controller cpuset, which systemd does not hand to accounts','CVE-2026-139193':'needs the controller cpuset, which systemd does not hand to accounts','CVE-2026-139270':'needs the controller cpuset, which systemd does not hand to accounts','CVE-2026-143279':'needs a write to cpufreq/boost in /sys, a file of root','CVE-2026-146245':'fs/fuse/passthrough.c asks capable(CAP_SYS_ADMIN)','CVE-2026-146296':'happens when a driver for counters is loaded','CVE-2026-146300':'happens when a driver for counters is removed','CVE-2026-146349':'happens when a module with a key type is removed','CVE-2026-146391':'needs /dev/tap<N>, a file of root','CVE-2026-156718':'needs a serial device and a line type that asks for CAP_NET_ADMIN (slip.c)','CVE-2026-157418':'needs a write to efivarfs, files of root','CVE-2026-157419':'needs a driver that takes the EFI variables away (gsmi)','CVE-2026-157420':'happens only when the start of the kernel fails there','CVE-2026-157499':'needs to read the disk device itself, root or group disk','CVE-2026-157552':'needs a BPF program on the real network card','CVE-2026-157553':'team_nl.c: GENL_ADMIN_PERM','CVE-2026-157554':'dcbnl.c asks netlink_capable(CAP_NET_ADMIN)','CVE-2026-157628':'needs a BPF program on the real network card','CVE-2026-93099':'needs the file system resctrl, which root mounts, and a processor with these counters','CVE-2026-98087':'needs a program with real time rights','CVE-2026-98286':'drop_monitor.c: GENL_ADMIN_PERM','CVE-2026-98558':'happens when a processor is switched off, a file of root','CVE-2026-98747':'happens when a serial port is taken away','CVE-2026-98820':'needs commands sent straight to a disk device','CVE-2026-98972':'cgroup-v1.c: a new mount only from the first cgroup namespace and with CAP_SYS_ADMIN'}
assert len(ROOT)==28,len(ROOT)
def chg(c,x):
    d=x['door']; ch=lambda a,k,w,b,f=None:(a,k,w,b,f)
    if c=='CVE-2026-157561': return ch('open here','every account, by a network of its own','The code asks for the right inside the network namespace only (ip_vs_ctl.c, ns_capable), and the module loads by itself. Every account can make such a namespace on Debian 13. Read in the source, not tried.','checker 2, seen again for this plan')
    if c=='CVE-2026-156709': return ch('open here','every account, by a network of its own','Needs no radio card. The request is allowed for everybody (nl802154.c: "can be retrieved by unprivileged users"), and "rtnl-link-lowpan" loads the part. It tells only which numbers of network cards exist. Read in the source, not tried.','checker 2, seen again for this plan','kernel-settings')
    if c=='CVE-2026-157565': return ch('not known','nobody knows who can reach it','Socket filters of ordinary accounts are freed by the same function. The record names no right.','checker 2')
    if c in('CVE-2020-14304','CVE-2023-6238','CVE-2024-24864'): return ch('not known','no module is named','The list names no module, so nothing can be read.','checker 1')
    if c=='CVE-2026-146005': return ch('only if','the device is there','On a KVM machine of type q35 the module watchdog is loaded and accounts can read the time left.','checker 1')
    if c in('CVE-2026-139455','CVE-2026-23348'): return ch('only if','the device is there','This part of CXL is in the kernel itself and never stands in /proc/modules. Same rule as its neighbours: /sys/bus/cxl/devices.','checker 1','devices')
    if c=='CVE-2026-138833': return ch('not known','no module is named','No fact shows whether a driver maps such special pages.','checker 1')
    if c=='CVE-2023-37454': return ch('only if','somebody mounts a foreign or broken disk','The installer of Debian writes a line for the CD drive that lets every user mount a UDF disc. Tried: it worked. Read /etc/fstab and whether /dev/sr0 is there.','checker 1')
    if d=='usb' and 'xhci_hcd' in x['modules']: return ch('only if','the device is there','Many virtual machines have this USB controller. Closed only when xhci_hcd is not loaded.','checker 2')
    if c=='CVE-2024-21803': return ch('not known','nobody knows who can reach it','No source that was opened says that a Bluetooth adapter is needed, and every account can load the sockets.','checker 2')
    if c=='CVE-2026-157452': return ch('only if','an account is in group audio or at the screen','No sound card is needed. Tried: an account in group audio opened /dev/snd/seq, the part loaded by itself and answered. The installer puts the first account into audio.','checker 1','accounts')
    if d=='delegated': return ch('open here','every account and every program that runs here','One yardstick for all: systemd hands every account its own groups (user@.service: Delegate=pids memory cpu), so an account can do it. It gives a wrong list or a wrong state, no rights.','this plan')
    if c in ROOT: return ch('not known','one reading only',R1+ROOT[c]+'. The first reason "only root can" was given for the whole group and is wrong for one of them, so each needs a second reader.','checker 1')
    if c=='CVE-2026-157359': return ch('not known','one reading only',R1+'the queues stop only when the machine is put to sleep (kernel/power/process.c). A second reader is missing.','checker 1')
    if c=='CVE-2026-157690': return ch('not known','nobody knows who can reach it','The record names no right, and nobody showed who can reach it.','checker 1')
LONG={'hw-offload':'also tls-hw-tx-offload and macsec-hw-offload','badserver':'also the types smb3, 9p, afs, ceph, and /sys/class/nvme','hugetlb':'the line Hugetlb in /proc/meminfo, which counts pages of every size','bpf':'also: no container and no program without root has CAP_BPF','trace':'also programs with CAP_PERFMON, CAP_BPF, CAP_SYS_ADMIN','ext4-opt':'also nodelalloc','service':'also rtrs_client','btradio':'','raid':''}
for c,x in S.items():
    d=x['door']; es=SV[d]; e=es[0]
    if len(es)>1:
        t=' '.join(x['files']); 
        if d=='service': e=next((q for q in es if ('smb/server' in t and 'smb/server' in q['cve']) or ('nfsd' in t and 'nfsd' in q['cve']) or (('net/tipc' in t or 'net/rds' in t) and 'tipc' in q['cve'])),next(q for q in es if 'drivers/target' in q['cve']))
        if d=='badserver': e=next((q for q in es if ('fs/smb/client' in t and 'cifs' in q['cve']) or (('nvme' in t or 'blk-mq' in t) and 'nvme' in q['cve'])),next(q for q in es if 'fs/netfs' in q['cve']))
    k,fa=DK[d]; a=e['answer_here']; r=dict(cve=c,package='linux',before=a,answer=a,kind=k,facts=[fa],door=d,title=x['title'] or None,sentence=e['sentence'],read=(x['read'] or e['read']),source=e['source'],sure=e['sure'],read_by='kernel, '+{'rule':'by folder','hand':'one by one','fact':'by a fact'}.get(x['by'],x['by']),checked_by='as a group' if a=='not here' else None,fixed_upstream_in=x['fix_waits'])
    if c=='CVE-2019-16089': r['sentence']='Repaired already: this version checks the value that the flaw is about.'; r['changed']='Right answer, wrong reason. Every account can load nbd and ask it, but 6.12.122 already has the check.'; r['changed_by']='checker 1'; r['kind']='the part is not in this build'; r['facts']=['kernel-build']
    if c=='CVE-2026-80670': r['facts']=['package-files']; r['kind']='the part is not installed'; r['sentence']='The flaw is in the program perf, and linux-perf is not installed.'
    w=chg(c,x)
    if w: r['answer'],r['kind'],r['changed'],r['changed_by']=w[:4]; 
    if w and w[4]: r['facts']=[w[4]]
    if w and r['answer'] in('open here','only if'): r['sentence']=w[2]
    if LONG.get(d) and r['answer']=='not here': r['also_read']=LONG[d]
    F.append(r)
for r in F:
    m=M.get(r['cve'][4:]) or {}; r['severity']=m.get('severity') or 'unknown'; r['vector']=m.get('vector'); r['used_in_attacks']=r['cve'][4:] in KEV
    if not r.get('title'): r['title']=m.get('title')
assert len(F)==1178 and len({(r['cve'],r['package']) for r in F})==1178,len(F)
O=['open here','not here','only if','not known']
def tab(key,flt=lambda r:True):
    T=collections.defaultdict(collections.Counter)
    for r in F:
        if flt(r): T[key(r)][r['answer']]+=1
    return T
def show(T):
    for k,v in sorted(T.items(),key=lambda x:-sum(x[1].values())): print('%5d '%sum(v.values()),[v[o] for o in O],k)
if __name__=='__main__':
    print(O); show(tab(lambda r:'kernel' if r['package']=='linux' else 'other')); print('before',collections.Counter((r['before'],r['package']=='linux') for r in F))
    print('--severity'); show(tab(lambda r:r['severity'])); print('--severity kernel'); show(tab(lambda r:r['severity'],lambda r:r['package']=='linux'))
    print('--facts'); show(tab(lambda r:r['facts'][0])); print('--facts other'); show(tab(lambda r:r['facts'][0],lambda r:r['package']!='linux'))
    for a in O: print('--kinds',a); [print('  ',n,k) for k,n in collections.Counter(r['kind'] for r in F if r['answer']==a).most_common()]
    print('attacks',[r['cve'] for r in F if r['used_in_attacks']])
    op=[r for r in F if r['answer']=='open here']; print('open fixed upstream',sum(1 for r in op if r.get('fixed_upstream_in')),collections.Counter(r.get('door') for r in op)); print('moved',collections.Counter((r['before'],r['answer']) for r in F if r['before']!=r['answer']))
    print('fixed upstream all',sum(1 for r in F if r.get('fixed_upstream_in')))
    print('by package not all'); show(tab(lambda r:r['package'].split(' ')[0],lambda r:r['package']!='linux'))
    # vector against the readers
    V=collections.defaultdict(collections.Counter)
    for r in F:
        v=r['vector']
        if not v: V['no vector'][r['answer']]+=1; continue
        q=dict(x.split(':') for x in v.split('/')[1:]); V['everybody in the network, no help needed' if q['AV']=='N' and q['PR']=='N' and q['UI']=='N' else 'network, but a person or an account is needed' if q['AV']=='N' else 'on the machine or nearby'][r['answer']]+=1
    print('--vector'); show(V)
    json.dump(F,open('dl/flaws.json','w'))
