import json,gzip,collections
want="qemu 54, sqlite3 48, curl 43, busybox 36, python3.13 24, openssh 20, grub2 18, libxml2 16, expat 13, perl 11, krb5 10, gcc-14 7, vim 6, git 6, wget 6, lmdb 6, util-linux 5, glib2.0 5, glibc 4, gnupg2 4, libx11 4, libtirpc 4, inetutils 4, openssl 3, python-urllib3 3, gnutls28 3, dracut 3, cpio 3, tar 3, systemd 2, p11-kit 2, ncurses 2, popt 2, acl 2, libusb-1.0 2, rtmpdump 2, pam 2, shadow 1, dpkg 1, python-apt 1, nano 1, requests 1, bzip2 1, less 1, liberror-perl 1, kbd 1, attr 1, cyrus-sasl2 1, efivar 1"
W={a.rsplit(' ',1)[0]:int(a.rsplit(' ',1)[1]) for a in want.split(', ')}
print('listed sum',sum(W.values()),len(W))
rows={}
for l in gzip.open('../v1fix/dist/bundles/rows/debian-13.jsonl.gz','rt'):
    d=json.loads(l)
    if d.get('kind')=='rows': head=d; continue
    rows[d['package']]=d
print({k:v for k,v in head.items() if k!='published'})
got=collections.Counter(); ent={}
for f in ['qemu-grub','curl-net','sqlite-lang','busybox-tools','ssh-xml']:
    for e in json.load(open(f+'/entries.json')):
        p=e['package'].split(' ')[0]; ent.setdefault(p,{}); assert e['cve'] not in ent[p]; ent[p][e['cve']]=e; got[p]+=1
for p in sorted(set(W)|set(got)):
    r=rows.get(p,{}); u=set('CVE-'+x for x in r.get('unfixed',[])); un=set('CVE-'+x for x in r.get('undetermined',[]))
    n=len(u)
    if not(W.get(p)==got[p]==n) : print(p,'listed',W.get(p),'entries',got[p],'unfixed',n,'undet',len(un),'missing',sorted(u-set(ent.get(p,{})))[:5],'extra',sorted(set(ent.get(p,{}))-u)[:5])
print('entries',sum(got.values()))
import collections
print(collections.Counter(e['answer_here'] for p in ent.values() for e in p.values()))
allc=[c for p in ent.values() for c in p]; print('distinct cves',len(set(allc)),len(allc))
k=rows['linux']; print('linux unfixed',len(k['unfixed']),'undet',len(k.get('undetermined',[])))
