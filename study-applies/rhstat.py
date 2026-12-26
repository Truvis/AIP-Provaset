import json,re,collections
u=json.load(open('universe.json')); R={}
for l in open('dl/rh.jsonl'):
    d=json.loads(l); R[d['id']]=d
W=set("qemu sqlite3 curl busybox python3.13 openssh grub2 libxml2 expat perl krb5 gcc-14 vim git wget lmdb util-linux glib2.0 glibc gnupg2 libx11 libtirpc inetutils openssl python-urllib3 gnutls28 dracut cpio tar systemd p11-kit ncurses popt acl libusb-1.0 rtmpdump pam shadow dpkg python-apt nano requests bzip2 less liberror-perl kbd attr cyrus-sasl2 efivar".split())
U=[(p,i) for k in('un','ud') for p,v in u[k].items() for i in v]
NOMIT=re.compile(r'(?i)mitigation for this issue is either not available|no mitigation|not available or the currently available options|does not (meet|have)')
CONDS=r'(?i)\b(only (if|when|affects|exploitable|reachable|possible|applies|systems|servers|applications|deployments)|requires?|must be|if .{0,60}(is |are )?(enabled|configured|used)|by default|not (enabled|configured|reachable|affected)|default configuration|disabled)\b'
def stat(name,items):
    c=collections.Counter()
    for p,i in items:
        c['flaws']+=1; r=R.get(i)
        if not r: continue
        c['Red Hat has a document']+=1
        s=r['statement'] or ''
        c['statement']+=bool(s); c['statement with words of a condition']+=bool(re.search(CONDS,s))
        w=[x for x in r['work'] if not NOMIT.search(x)]
        c['mitigation in words']+=bool(w)
        fl=set(r['flags']); c['a reason code (flag)']+=bool(fl)
        for f in fl: c['  '+f]+=1
    print(name); [print('   ',k,v) for k,v in c.items()]
stat('server, other packages',[x for x in U if x[0] in W]); stat('server, kernel',[x for x in U if x[0]=='linux']); stat('Debian 13 without kernel',[x for x in U if x[0]!='linux'])
# vectors
M=u['meta']
def vec(items,name):
    c=collections.Counter(); n=0
    for p,i in items:
        m=M.get(i) or {}; v=m.get('vector')
        if not v: c['no vector']+=1; continue
        d=dict(x.split(':') for x in v.split('/')[1:]); c['vector']+=1
        c['AV:'+d.get('AV','?')]+=1; c['PR:'+d.get('PR','?')]+=1; c['UI:'+d.get('UI','?')]+=1
        if d.get('AV')=='N' and d.get('PR')=='N' and d.get('UI')=='N': c['looks open to all: AV:N PR:N UI:N']+=1
        c['v4' if 'CVSS:4' in v else 'v3']+=1
    print(name,dict(c))
vec([x for x in U if x[0] in W],'other'); vec([x for x in U if x[0]=='linux'],'kernel'); vec([x for x in U if x[0]!='linux'],'all')
