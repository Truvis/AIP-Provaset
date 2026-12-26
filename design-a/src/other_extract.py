import json,re,gzip,collections
S='/tmp/claude-0/s/972188543131/scratchpad/'
d=json.load(open(S+'cov-pipeline/feeds/debian-tracker.json'))
names="qemu sqlite3 curl busybox python3.13 openssh grub2 libxml2 expat perl krb5 glibc vim binutils systemd util-linux openssl tar glib2.0 gnutls28 ncurses openldap shadow git less wget gnupg2 libgcrypt20 pam coreutils elfutils gawk jq libarchive patch sudo tcpdump apt bzip2 cpio iptables unzip nano libxslt screen slang2 popt p11-kit cyrus-sasl2 cryptsetup acl attr lvm2 initramfs-tools dpkg diffutils iputils libpng1.6 python-pip gcc-14 avahi mtools ntfs-3g".split()
src={}
for n in names:
    s=d.get(n,{})
    o=[i for i,v in s.items() if i.startswith('CVE') and v['releases'].get('trixie',{}).get('status')=='open']
    c=[i for i,v in s.items() if i.startswith('CVE') and i not in o]
    key=lambda i:tuple(map(int,i[4:].split('-')))
    src[n]=sorted(o,key=key,reverse=True)+sorted(c,key=key,reverse=True)[:40]
manual=re.findall(r'CVE-\d+-\d+',open('manual.txt').read())
want=set(manual)|{i for v in src.values() for i in v}
desc={i:(v.get('description') or '') for n in names for i,v in d.get(n,{}).items()}
out={};win={'srv':[], 'w11':[]}
with gzip.open(S+'ways-fix/src/cve-full.jsonl.gz','rt') as f:
    for line in f:
        m=re.search(r'"cveId":"(CVE-[\d-]+)"',line[:600])
        if not m: continue
        i=m[1]; ms='"assignerShortName":"microsoft"' in line[:600] and i.startswith('CVE-2026')
        if i not in want and not ms: continue
        j=json.loads(line);c=j['containers'];cna=c.get('cna',{})
        if ms:
            pub=j['cveMetadata'].get('datePublished','')[:10]
            pr={a.get('product','') for a in cna.get('affected',[])}
            a=any(p.startswith('Windows Server 2022') and '23H2' not in p for p in pr); b=any('Windows 11' in p and '24H2' in p for p in pr)
            if pub[:7]=='2026-12' and (a or b):
                if a: win['srv'].append(i)
                if b: win['w11'].append(i)
            elif i not in want: continue
        sc=[];kev=False
        for p in [cna]+c.get('adp',[]):
            for x in p.get('metrics',[]):
                for k,y in x.items():
                    if k.startswith('cvssV'): sc.append(y.get('baseScore'))
                    if k=='other' and y.get('type')=='kev': kev=True
        ds=next((q['value'] for q in cna.get('descriptions',[]) if q.get('lang','').startswith('en')),'')
        out[i]={'t':cna.get('title') or '','d':(desc.get(i) or ds)[:220],'s':sc,'k':kev,'p':j['cveMetadata'].get('datePublished','')[:10]}
json.dump({'src':src,'cve':out,'win':win},open('other_raw.json','w'))
print(len(want),len(out),len(win['srv']),len(win['w11']),[i for i,v in out.items() if v['k']])
print([m for m in manual if m not in out])
