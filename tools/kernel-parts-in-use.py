import gzip,json,re,os,sys,collections,subprocess
sys.path.insert(0,'/home/user/vscan/pipeline')
ROOT='src'
# ---- config and modules of the kernel of the VM
cfg={}
for l in open('deb/boot/config-6.12.90+deb13.1-amd64'):
    m=re.match(r'(CONFIG_\w+)=(\S+)',l)
    if m: cfg[m[1]]=m[2].strip('"')
order=[re.sub(r'^kernel/','',l.strip()).rsplit('.ko',1)[0] for l in open([p for p in ['deb/usr/lib/modules/6.12.90+deb13.1-amd64/modules.order']][0])]
order=set(o[:-2] if o.endswith('.o') else o for o in order)
loaded=set("""8021q aesni_intel ata_generic ata_piix autofs4 binfmt_misc bochs bridge button cdrom cfg80211 configfs crc16 crc32c_generic crc32c_intel cryptd crypto_simd dm_mod drm drm_kms_helper drm_ttm_helper drm_vram_helper efi_pstore ehci_hcd ehci_pci evdev ext4 failover floppy garp gf128mul hid hid_generic i2c_piix4 i2c_smbus inet_diag ip_set ip_tables jbd2 joydev libata libcrc32c llc mbcache mrp net_failover nf_conntrack nf_conntrack_netlink nf_defrag_ipv4 nf_defrag_ipv6 nf_nat nfnetlink nf_tables nft_chain_nat nft_compat overlay pcspkr psmouse qemu_fw_cfg rfkill scsi_common scsi_mod sd_mod serio_raw sg sha1_ssse3 sha256_ssse3 sha512_ssse3 sr_mod stp tcp_diag ttm udp_diag uhci_hcd usb_common usbcore usbhid veth virtio_balloon virtio_net virtio_scsi vmw_vmci vmw_vsock_virtio_transport_common vmw_vsock_vmci_transport vsock vsock_loopback xfrm_algo xfrm_user x_tables xt_addrtype xt_conntrack xt_MASQUERADE xt_nat xt_set xt_tcpudp""".split())
norm=lambda s:s.replace('-','_')
# ---- the build rules: object -> how it is built
objs={}        # 'dir/file' -> set of ('y'|'m'|'n', module or '')
def val(sym):
    if sym in('y','m'): return sym
    m=re.match(r'\$\((CONFIG_\w+)\)$',sym)
    if m: return {'y':'y','m':'m'}.get(cfg.get(m[1],''),'n')
    return '?'
def parse(d,state,seen=set()):
    if (d,state) in seen or not state: return
    seen.add((d,state)); 
    t=''
    for f in('Kbuild','Makefile'):
        p=os.path.join(ROOT,d,f)
        if os.path.exists(p): t=open(p,errors='replace').read(); break
    t=re.sub(r'\\\n',' ',t); direct=[]; parts=collections.defaultdict(list)
    for l in t.split('\n'):
        l=l.split('#')[0].strip()
        m=re.match(r'([\w.\-/]+?)-(\$\(CONFIG_\w+\)|y|m|objs|objs-\$\(CONFIG_\w+\))\s*[:+]?=\s*(.*)$',l)
        if not m: continue
        name,sym,rest=m.groups(); its=rest.split()
        if name=='obj': direct.append((val(sym),its))
        elif name in('lib',): direct.append((val(sym),its))
        else:
            v='y' if sym=='objs' else val(sym.replace('objs-',''))
            parts[name].append((v,its))
    def put(o,how,mod):
        objs.setdefault(os.path.normpath(os.path.join(d,o)),set()).add((how,mod))
    def expand(name,how,mod,depth=0):
        for v,its in parts.get(name,[]):
            for i in its:
                if i.endswith('.o'):
                    b=i[:-2]; put(b,how if v in('y','m','?') else 'n',mod)
                    if depth<3 and b!=name: expand(b,how if v in('y','m','?') else 'n',mod,depth+1)
    for v,its in direct:
        eff='n' if v=='n' or state=='n' else ('m' if (v=='m') else ('m' if state=='m' else 'y'))
        for i in its:
            if i.endswith('/'): parse(os.path.normpath(os.path.join(d,i)), 'n' if eff=='n' else ('y' if v in('y','?') and state=='y' else 'm' if v=='m' else state))
            elif i.endswith('.o'):
                b=i[:-2]; mod=norm(os.path.basename(b)) if eff=='m' else ''
                put(b,eff,mod); expand(b,eff,mod)
for d in ['init','usr','arch/x86','kernel','certs','mm','fs','ipc','security','crypto','block','io_uring','rust','drivers','sound','net','virt','lib','samples']: parse(d,'y')
sys.setrecursionlimit(5000)
order_names={norm(os.path.basename(o)) for o in order}
print('objects known',len(objs),'modules on disk',len(order))
# ---- the flaws of 6.12.90-2 by Debian's tracker
row=None
for l in gzip.open('../v1fix/dist/bundles/rows/debian-13.jsonl.gz','rt'):
    d=json.loads(l)
    if d.get('package')=='linux': row=d; break
def vk(v):
    m=re.match(r'(\d+)\.(\d+)(?:\.(\d+))?(~rc\d+)?(?:-(\d+))?',v); return (int(m[1]),int(m[2]),int(m[3] or 0),0 if m[4] else 1,int(m[5] or 0)) if m else (0,)
have=vk('6.12.90-2'); need={}
for v,ids in row['fixed'].items():
    if vk(v)>have:
        for i in ids: need['CVE-'+i]=v
nofix=['CVE-'+i for i in row.get('unfixed',[])]
print('row keys',{k:len(v) for k,v in row.items() if hasattr(v,'__len__')},'to fix by update',len(need),'without fix',len(nofix))
RANK={'loaded or built in':0,'on disk, not loaded':1,'not in this kernel':2}
def where(f):
    """What this source file is on this machine."""
    b,ext=os.path.splitext(f)
    if ext in('.c','.S','.rs'):
        o=objs.get(b)
        if o is None: return 'unknown',''
        best=('not in this kernel','')
        for how,mod in o:
            if how=='y': return 'loaded or built in',''
            if how=='m': 
                c=('loaded or built in',mod) if mod in loaded else ('on disk, not loaded',mod)
                if RANK[c[0]]<RANK[best[0]]: best=c
        return best
    return 'unknown',''
def arch_other(f): return bool(re.match(r'(arch/(?!x86)|tools/|Documentation/|scripts/|samples/)',f))
out={}
tally={'update':collections.Counter(),'nofix':collections.Counter()}; tops=collections.defaultdict(collections.Counter)
for grp,ids in(('update',need),('nofix',nofix)):
    for c in ids:
        y=c.split('-')[1]; p=f'vulns/cve/published/{y}/{c}.json'
        if not os.path.exists(p): tally[grp]['no kernel record']+=1; out[c]='no kernel record'; continue
        d=json.load(open(p)); fs=set()
        for a in d['containers']['cna'].get('affected',[]): fs|=set(a.get('programFiles') or [])
        st=[]
        for f in fs: st.append(('not in this kernel','') if arch_other(f) else where(f))
        known=[s for s in st if s[0]!='unknown']
        if not st: r='no file named'
        elif known:
            best=min(known,key=lambda s:RANK[s[0]]); r=best[0]
            # a header beside files that are elsewhere does not decide
        else:
            # only headers or files without a rule: by the folder
            r='header or file without a rule'
        out[c]=r; tally[grp][r]+=1
        tops[r]['/'.join(sorted(fs)[0].split('/')[:2]) if fs else '-']+=1
for g in tally: print(g,sum(tally[g].values()),dict(tally[g]))
for r in tops: print(r,tops[r].most_common(9))
for c in('CVE-2026-53362','CVE-2026-53266','CVE-2026-52910'): print(c,out.get(c), [a.get('programFiles') for a in json.load(open(f'vulns/cve/published/2026/{c}.json'))['containers']['cna']['affected']][:1])
json.dump(out,open('out.json','w'))
print('---- check of the build rules')
pred={mod for o in objs.values() for how,mod in o if how=='m' and mod}
print('modules by the rules',len(pred),'on disk',len(order_names),'both',len(pred&order_names),'only rules',sorted(pred-order_names)[:8],len(pred-order_names),'only disk',sorted(order_names-pred)[:12],len(order_names-pred))
bad=[]
for c,r in out.items():
    if r=='not in this kernel':
        p=f"vulns/cve/published/{c.split('-')[1]}/{c}.json"; d=json.load(open(p))
        for a in d['containers']['cna'].get('affected',[]):
            for f in a.get('programFiles') or []:
                if not arch_other(f) and norm(os.path.basename(os.path.splitext(f)[0])) in order_names: bad.append((c,f))
print('called absent, but a part with this name is on disk:',len(set(bad)),sorted(set(f for _,f in bad))[:12])
import random; random.seed(1); s=[c for c,r in out.items() if r=='not in this kernel' ]
for c in random.sample(s,8):
    d=json.load(open(f"vulns/cve/published/{c.split('-')[1]}/{c}.json")); print(c,sorted({f for a in d['containers']['cna'].get('affected',[]) for f in a.get('programFiles') or []})[:2])
