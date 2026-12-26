# what Debian's own list says beside the version, for the open flaws of Debian 13
import json,re,collections
u=json.load(open('universe.json')); 
cur=None; N={}
for l in open('dl/cvelist.txt',errors='replace'):
    if l.startswith('CVE-'): cur=l.split()[0][4:]; N[cur]=[]
    elif cur and l.startswith('\t'): N[cur].append(l.strip())
def pk(p): return p
pat={
 'names a condition':r'(?i)\b(only (affects|exploitable|if|when|with|relevant|an issue|affected|triggerable|impact)|requires|needs? to be (enabled|configured)|non-default|not enabled by default|disabled by default|by default (off|disabled)|if (enabled|configured|used)|when (using|built|running))',
 'part not built or not there':r'(?i)(not (built|compiled|enabled|shipped|present|included) in|built without|not built|vulnerable code (not|is not) (present|in)|not in (the )?(binary|source)|only (affects|in) (the )?(source|test|examples))',
}
def stat(name,items):
    c=collections.Counter(); ex=collections.defaultdict(list)
    for p,i in items:
        L=N.get(i)
        if L is None: c['no entry']+=1; continue
        notes=[x for x in L if x.startswith('NOTE:')]; c['all']+=1
        txt=[x for x in notes if not re.fullmatch(r'NOTE: *(Fixed by|Introduced|Fixed in|PR|Issue|Patch|Reproducer|Further|See|Upstream)?[^ ]*:? *https?://\S+.*',x)]
        c['any note']+=bool(notes); c['a note in words']+=bool(txt)
        rel=[x for x in L if x.startswith('[trixie] - '+p+' ')]
        c['a line for trixie']+=bool(rel)
        for k,r in pat.items():
            h=[x for x in txt+rel if re.search(r,x)]
            if h: c[k]+=1; ex[k].append((i,p,h[0][:170]))
    print(name,dict(c)); return ex
U=[(p,i) for p,v in u['un'].items() for i in v]
import importlib.util,sys
W=set("qemu sqlite3 curl busybox python3.13 openssh grub2 libxml2 expat perl krb5 gcc-14 vim git wget lmdb util-linux glib2.0 glibc gnupg2 libx11 libtirpc inetutils openssl python-urllib3 gnutls28 dracut cpio tar systemd p11-kit ncurses popt acl libusb-1.0 rtmpdump pam shadow dpkg python-apt nano requests bzip2 less liberror-perl kbd attr cyrus-sasl2 efivar".split())
UU=[(p,i) for p,v in u['ud'].items() for i in v]
ex=stat('server, other packages',[x for x in U+UU if x[0] in W])
for k in ex:
    print('  *',k); [print('    ',e) for e in ex[k][:14]]
stat('server, kernel',[x for x in U+UU if x[0]=='linux'])
stat('all of Debian 13 without the kernel',[x for x in U if x[0]!='linux'])
