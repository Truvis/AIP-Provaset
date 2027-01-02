#!/usr/bin/env python3
"""knock.py <modules.alias> [nodes]: asks, as an ordinary account, for everything that the kernel loads by itself.

Each call is one that a normal program makes, with normal or empty values, and is taken back at once. What the kernel
loads on the way is the answer, and not what the call returns. With "nodes" it opens the files of devices alone."""
import ctypes,errno,fcntl,os,re,signal,socket,struct,subprocess,sys,tempfile
C=ctypes.CDLL(None,use_errno=True); signal.signal(signal.SIGALRM,lambda *a:(_ for _ in ()).throw(TimeoutError()))
A=[l.split() for l in open(sys.argv[1]) if l.startswith('alias ')]; names=sorted({a[1] for a in A if len(a)==3 and (':' not in a[1] or a[1].startswith(('devname:','ip_set_')))})
n={}
def t(k,f,*a,sec=4):
    n[k]=n.get(k,0)+1; signal.alarm(sec)
    try: f(*a)
    except BaseException as e:
        if isinstance(e,KeyboardInterrupt): raise
    finally: signal.alarm(0)
def nodes():
    for d,_,fs in os.walk('/dev'):
        for x in fs:
            p=os.path.join(d,x)
            if d.startswith(('/dev/pts','/dev/shm','/dev/mqueue')) or x in('watchdog','watchdog0','ttyS0','ttyS1','console'): continue
            for m in(os.O_RDONLY,os.O_RDWR): t('node',lambda:os.close(os.open(p,m|os.O_NONBLOCK|os.O_NOCTTY)))
def sock(f,ty,p):
    s=C.socket(f,ty|0x800,p)
    if s>=0: os.close(s)
def nl(proto,typ,body,flags=5):
    s=socket.socket(16,3,proto); s.settimeout(0.4); s.bind((0,0)); s.sendto(struct.pack('=IHHII',16+len(body),typ,flags,1,0)+body,(0,0)); s.recv(4096); s.close()
at=lambda t,b:struct.pack('=HH',4+len(b),t)+b+b'\0'*(-len(b)%4)
z=lambda s:s.encode()+b'\0'
def sockets():
    for f in range(0,46):
        for ty in(1,2,3,4,5,6,10): t('socket',sock,f,ty,0)
    for f in(2,10):
        for ty in(1,2,3,5,6):
            for p in list(range(0,263)): t('socket',sock,f,ty,p)
    for f in(4,5,16,17,26,29,30,31,35,36,38,39,40,41,42,43,44,45):
        for ty in(1,2,3,4,5):
            for p in range(0,34): t('socket',sock,f,ty,p)
    for p in range(0,32): t('netlink',nl,p,0,b'')
    for f in range(0,46):
        for p in(0,1,6,17,132,136,255): t('diag',nl,4,20,struct.pack('=BB',f,p)+b'\0'*62,0x301)
    for a in names:
        m=re.fullmatch(r'net-pf-16-proto-16-family-(.*)',a)
        if m: t('genl',nl,16,16,struct.pack('=BBH',3,1,0)+at(2,z(m[1])))
    for g in('nl80211','nfsd','IPVS','l2tp','TIPCv2','KSMBD_GENL','SMBD_GENL','wireguard','ovpn','macsec','ethtool','devlink','mptcp_pm','gtp','fou','ila','seg6','thermal_event','net_dm','802.15.4 MAC','nbd','ioam6','team','psample','dpll','handshake','batadv','hsr','openvswitch'): t('genl',nl,16,16,struct.pack('=BBH',3,1,0)+at(2,z(g)))
    for s in range(0,16): t('nfnl',nl,12,s<<8,struct.pack('=BBH',2,0,0))
    s=socket.socket(2,2)
    for c in(0x8940,0x8970,0x8982,0x8983,0x894a,0x8933,0x8921,0x8946,0x89a0,0x8990,0x6180,0x61e2): t('ioctl',fcntl.ioctl,s,c,b'\0'*256)
    for a in names:
        if a.startswith('netdev-'): t('ifname',fcntl.ioctl,s,0x8933,struct.pack('16s24x',a[7:].encode()[:15]))
def ciphers():
    ty=('aead','hash','rng','skcipher','akcipher')
    got=sorted({a[7:] for a in names if a.startswith('crypto-')}|{'xts(aes)','gcm(aes)','ccm(aes)','hmac(sha256)','cbc(aes)','ecb(arc4)','essiv(cbc(aes),sha256)','adiantum(xchacha12,aes)','cmac(aes)','lrw(aes)','rfc4106(gcm(aes))'})
    for a in got:
        for x in ty:
            def f():
                s=socket.socket(38,5,0); s.bind((x,a[:60])); s.close()
            t('cipher',f)
def lines():
    def one(i):
        m,s=os.openpty(); 
        try: fcntl.ioctl(s,0x5423,struct.pack('=i',i))
        finally: os.close(m); os.close(s)
    for i in range(0,40): t('line',one,i)
    for c in sorted({a[4:] for a in names if a.startswith('tcp_')}|{'bbr','cubic','dctcp','vegas','westwood'}):
        t('tcp',lambda:socket.socket().setsockopt(6,13,c.encode()))
    for u in('tls','espintcp','smc','mptcp','ovpn'): 
        def f():
            a=socket.socket(); a.bind(('127.0.0.1',0)); a.listen(); b=socket.socket(); b.connect(a.getsockname()); b.setsockopt(6,31,u.encode())
        t('tcp',f)
def formats():
    d=tempfile.mkdtemp(dir='/tmp')
    for m in(b'\x7fELF\x01\x01\x01'+b'\0'*57,b'\x09\x01\0\0'+b'\0'*60,b'\x07\x01\x64\0'+b'\0'*60,b'bFLT'+b'\0'*60,b'MZ'+b'\0'*62,b'\x01\x02\x03\x04'+b'\0'*60,b'\xca\xfe\xba\xbe'+b'\0'*60):
        p=d+'/x'; open(p,'wb').write(m); os.chmod(p,0o755); t('format',lambda:subprocess.run([p],capture_output=True,timeout=3)); os.remove(p)
def enter():
    u,g=os.getuid(),os.getgid()
    if C.unshare(0x10000000|0x40000000|0x20000|0x08000000|0x04000000)<0: raise OSError('no space of its own '+errno.errorcode[ctypes.get_errno()])
    for p,v in(('setgroups','deny'),('uid_map','0 %d 1'%u),('gid_map','0 %d 1'%g)): open('/proc/self/'+p,'w').write(v)
    C.mount(None,b'/',None,0x4000|(1<<18),None)
def disks():
    fs=sorted({a[3:] for a in names if a.startswith('fs-')}|{'btrfs','xfs','f2fs','ntfs3','erofs','squashfs','overlay','fuse','9p','nfs','cifs','functionfs','configfs','bpf','tracefs'})
    for x in fs:
        for s in(b'none',b'/dev/vda',b'/dev/loop0'): t('mount',lambda:C.mount(s,b'/mnt',x.encode(),0,None)>=0 and C.umount2(b'/mnt',2))
        t('fsopen',lambda:(lambda r:r>=0 and os.close(r))(C.syscall(430,x.encode(),0)))
def links():
    def link(k,i): nl(0,16,struct.pack('=BxHiII',0,0,0,0,0)+at(3,z('k%d'%i))+at(18,at(1,z(k))),0x605)
    kinds=sorted({a[10:] for a in names if a.startswith('rtnl-link-')}|{'dummy','veth','bridge','bond','vlan','vxlan','geneve','gre','ipip','wireguard','macsec','team','vrf','ifb','nlmon','bareudp','hsr','batadv','can','vcan','vxcan','rmnet','amt','gtp','xfrm','ipvlan','macvlan'})
    for i,k in enumerate(kinds): t('link',link,k,i)
    t('link',nl,0,16,struct.pack('=BxHiII',0,0,1,1,1))
    lo=socket.if_nametoindex('lo')
    for q in sorted({a[8:] for a in names if a.startswith('net-sch-')}|{'htb','fq','cake','sfq','netem','ingress','clsact','tbf','red','prio'}): t('sched',nl,0,36,struct.pack('=BxxxiIII',0,lo,0x10000,0xffffffff,0)+at(1,z(q)),0x605)
    t('sched',nl,0,36,struct.pack('=BxxxiIII',0,lo,0xffff0000,0xfffffff1,0)+at(1,z('ingress')),0x605)
    for q in sorted({a[8:] for a in names if a.startswith('net-cls-')}|{'u32','flower','bpf','basic','fw','route','matchall','flow','cgroup'}): t('sched',nl,0,44,struct.pack('=BxxxiIII',0,lo,0,0xffff0000,0x10000300)+at(1,z(q)),0x605)
    for q in sorted({a[8:] for a in names if a.startswith('net-act-')}|{'mirred','gact','pedit','police','nat','ct','tunnel_key','connmark'}): t('sched',nl,0,48,struct.pack('=Bxxx',0)+at(1,at(1,at(1,z(q)))),0x605)
    for p in(50,51,108,4,41):
        for f in(2,10): t('xfrm',nl,6,0x10,b'\0'*40+struct.pack('>I',1)+bytes([p])+b'\0'*(224-45)+b'',0x405)
    for i in range(0,20): t('lwt',nl,0,24,struct.pack('=BBBBBBBBI',2,32,0,0,254,4,0,1,0)+at(1,b'\x7f\0\0\5')+at(4,struct.pack('=i',lo))+at(21,struct.pack('=H',i))+at(22,b''),0x605)
def nftables():
    def nft(*b): 
        s=socket.socket(16,3,12); s.settimeout(3); s.bind((0,0))
        m=lambda typ,fl,body,i:struct.pack('=IHHII',16+len(body),typ,fl,i,0)+body
        h=lambda fam,res=0:struct.pack('=BBH',fam,0,socket.htons(res)); s.sendall(m(16,1,h(0,10),0)+b''.join(m(0xa00|x,fl,h(fam)+y,i+1) for i,(x,fl,fam,y) in enumerate(b))+m(17,1,h(0,10),99)); s.recv(8192); s.close()
    for fam in(1,2,3,5,7,10):
        t('nft',nft,(0,0x405,fam,at(1,z('t'))))
        for k in('filter','nat','route'): t('nft',nft,(0,0x405,fam,at(1,z('t'))),(3,0x405,fam,at(1,z('t'))+at(3,z('c'))+at(7,z(k))+at(4,at(1,struct.pack('>I',3 if k=='route' else 0))+at(2,struct.pack('>i',0)))))
        for e in sorted({re.sub(r'^nft-expr-(\d+-)?','',a) for a in names if a.startswith('nft-expr-')}|{'ct','limit','log','meta','nat','masq','redir','reject','queue','hash','numgen','fib','socket','tproxy','xfrm','osf','synproxy','tunnel','flow_offload','dup','fwd','connlimit','quota','match','target','inner','objref'}):
            t('nft',nft,(0,0x405,fam,at(1,z('t'))),(3,0x405,fam,at(1,z('t'))+at(3,z('c'))),(6,0x405,fam,at(1,z('t'))+at(2,z('c'))+at(4,at(1,at(1,z(e))))))
        for o in range(1,12): t('nft',nft,(0,0x405,fam,at(1,z('t'))),(18,0x405,fam,at(1,z('t'))+at(2,z('o'))+at(3,struct.pack('>I',o))))
        t('nft',nft,(0,0x405,fam,at(1,z('t'))),(22,0x405,fam,at(1,z('t'))+at(2,z('f'))+at(3,at(1,struct.pack('>I',0))+at(2,struct.pack('>i',0)))))
def xtables():
    import glob
    xt=sorted({os.path.basename(p)[5:-3].lstrip('_') for p in glob.glob('/usr/lib/x86_64-linux-gnu/xtables/lib*.so')+glob.glob('/usr/lib64/xtables/lib*.so')})
    for b in('iptables-legacy','ip6tables-legacy','iptables-nft'):
        for tb in('filter','nat','mangle','raw','security'): t('xt',lambda:subprocess.run([b,'-t',tb,'-L','-n'],capture_output=True,timeout=8),sec=9)
    for x in xt:
        x=x.split('_',1)[-1]
        t('xt',lambda:subprocess.run(['iptables-legacy','-A','OUTPUT','-m',x,'-j','ACCEPT'],capture_output=True,timeout=8),sec=9)
        t('xt',lambda:subprocess.run(['iptables-legacy','-A','OUTPUT','-j',x],capture_output=True,timeout=8),sec=9)
part=sys.argv[2] if len(sys.argv)>2 else 'nodes'
def ns(f):
    pid=os.fork()
    if not pid:
        try: enter(); f()
        except BaseException as e: print('inside ended',type(e).__name__,e)
        print('inside asked '+' '.join('%s %d'%x for x in n.items()),flush=True); os._exit(0)
    os.waitpid(pid,0)
if part.startswith('ns-'): ns({'ns-sockets':sockets,'ns-disks':disks,'ns-links':links,'ns-nft':nftables,'ns-xt':xtables}[part])
else: {'nodes':nodes,'sockets':sockets,'ciphers':ciphers,'lines':lambda:(lines(),formats())}[part]()
print(part+': asked '+' '.join('%s %d'%x for x in n.items()),flush=True)
