#!/usr/bin/env python3
"""ask.py: one harmless question to the kernel, as whatever account runs it.

  ask.py [--ns] <question> [words ...] [ + <question> ... ]

--ns first makes a user, network and mount namespace of its own (what every account may do on Debian) and becomes
administrator of it. Every question prints one line:   <question>|in or no|detail
"in" means that the kernel took the call. "no" means refused, or not there. Nothing here attacks: every call is one
that a normal program makes, with normal values, and is taken back at once."""
import ctypes,ctypes.util,errno,fcntl,os,signal,socket,struct,sys,mmap,time
C=ctypes.CDLL(None,use_errno=True); C.syscall.restype=ctypes.c_long
class No(Exception): pass
def sysc(n,*a):
    r=C.syscall(ctypes.c_long(n),*[ctypes.c_void_p(x) if isinstance(x,int) and x>2**31 else x for x in a])
    if r<0: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    return r
def name(e): return errno.errorcode.get(e,str(e))
def has(m):
    m=m.replace('-','_')
    return any(l.split()[0]==m for l in open('/proc/modules'))
# --- sockets and netlink
def sock(f,t,p=0):
    s=C.socket(int(f),int(t),int(p))
    if s<0: raise OSError(ctypes.get_errno(),'')
    os.close(s); return 'socket'
def nl(proto,typ,body,flags=1,wait=15):
    s=socket.socket(16,3,proto); s.settimeout(wait); s.bind((0,0))
    s.sendto(struct.pack('=IHHII',16+len(body),typ,flags,1,0)+body,(0,0)); r=s.recv(65536); s.close()
    if struct.unpack_from('=H',r,4)[0]==2:
        e=-struct.unpack_from('=i',r,16)[0]
        if e: raise OSError(e,'')
        return b''
    return r
def attr(t,b): return struct.pack('=HH',4+len(b),t)+b+b'\0'*(-len(b)%4)
def genl(n):
    r=nl(16,16,struct.pack('=BBH',3,1,0)+attr(2,n.encode()+b'\0'))
    i=20
    while i+4<=len(r):
        l,t=struct.unpack_from('=HH',r,i)
        if t==1: return 'family %d'%struct.unpack_from('=H',r,i+4)[0]
        i+=(l+3)&~3 or 4
    raise No('no id')
def genlcmd(n,cmd,ver=1,dump=''):
    fam=int(genl(n).split()[1])
    nl(16,fam,struct.pack('=BBH',int(cmd),int(ver),0),flags=0x301 if dump else 5); return 'command %s taken'%cmd
def rdmaclient(n): # RDMA_NLDEV_CMD_GET_CHARDEV
    nl(20,(5<<10)|15,attr(45,n.encode()+b'\0'),flags=5); return 'answered'
def rdmanew(kind,dev): # RDMA_NLDEV_CMD_NEWLINK, what "rdma link add" sends
    nl(20,(5<<10)|3,attr(2,b'ap0\0')+attr(41,kind.encode()+b'\0')+attr(51,dev.encode()+b'\0'),flags=5); return 'made'
def sockdiag(fam,proto=0):
    nl(4,20,struct.pack('=BB',int(fam),int(proto))+b'\0'*62,flags=0x301); return 'answered'
def subsys(n,proto=12):
    nl(int(proto),int(n)<<8,struct.pack('=BBH',0,0,0),flags=5); return 'answered'
def newlink(kind,nm='ap0',lower=''):
    b=struct.pack('=BxHiII',0,0,0,0,0)+attr(3,nm.encode()+b'\0')+(attr(5,struct.pack('=I',socket.if_nametoindex(lower))) if lower else b'')+attr(18,attr(1,kind.encode()+b'\0'))
    nl(0,16,b,flags=0x605); return 'made'
def alg(t,n):
    s=socket.socket(38,5,0); s.bind((t,n)); s.close(); return 'cipher'
def ulp(n):
    a=socket.socket(); a.bind(('127.0.0.1',0)); a.listen(); b=socket.socket(); b.connect(a.getsockname()); b.setsockopt(6,31,n.encode()); return 'set'
def cc(n):
    a=socket.socket(); a.setsockopt(6,13,n.encode()); return 'set'
def ifname(n):
    s=socket.socket(2,2); fcntl.ioctl(s,0x8933,struct.pack('16s24x',n.encode())); return 'there'
# --- BPF
def bpf(cmd,b):
    buf=ctypes.create_string_buffer(b.ljust(144,b'\0'),144); return sysc(321,cmd,buf,144)
PT=dict(socket_filter=1,kprobe=2,sched_cls=3,sched_act=4,tracepoint=5,xdp=6,perf_event=7,cgroup_skb=8,cgroup_sock=9,sock_ops=13,sk_skb=14,cgroup_device=15,sk_msg=16,tracing=26,struct_ops=27,lsm=29,syscall=31)
MT=dict(hash=1,array=2,prog_array=3,perf_event_array=4,percpu_array=6,lru_hash=9,lpm_trie=11,array_of_maps=12,sockmap=15,sockhash=18,struct_ops=26,ringbuf=27,sk_storage=24,inode_storage=28,task_storage=29,arena=33)
def bpfprog(t='socket_filter'):
    ins=ctypes.create_string_buffer(struct.pack('=BBhi',0xb7,0,0,0)+struct.pack('=BBhi',0x95,0,0,0)); lic=ctypes.create_string_buffer(b'GPL')
    os.close(bpf(5,struct.pack('=IIQQ',PT[t],2,ctypes.addressof(ins),ctypes.addressof(lic)))); return 'program loaded'
def bpfmap(t='array'):
    k,v,n,f={'ringbuf':(0,0,4096,0),'lpm_trie':(8,4,1,1),'arena':(0,0,1,1<<10)}.get(t,(4,4,1,0)); os.close(bpf(0,struct.pack('=IIIII',MT[t],k,v,n,f))); return 'map made'
def bpfids(what='prog'): # BPF_PROG_GET_NEXT_ID, BPF_MAP_GET_NEXT_ID
    bpf({'prog':11,'map':12,'btf':23}[what],struct.pack('=I',0)); return 'list read'
def bpftoken():
    fs=sysc(430,b'bpf',0)
    try: sysc(431,fs,1,b'delegate_cmds',b'any',0); sysc(431,fs,6,None,None,0)
    finally: os.close(fs)
    return 'file system with rights to give away'
class sock_fprog(ctypes.Structure): _fields_=[('len',ctypes.c_ushort),('filter',ctypes.c_void_p)]
def cbpf():
    f=ctypes.create_string_buffer(struct.pack('=HBBI',6,0,0,0xffff)); p=sock_fprog(1,ctypes.addressof(f)); s=socket.socket(2,2)
    if C.setsockopt(s.fileno(),1,26,ctypes.byref(p),ctypes.sizeof(p))<0: raise OSError(ctypes.get_errno(),'')
    return 'classic filter set'
def seccomp():
    pid=os.fork()
    if not pid:
        f=ctypes.create_string_buffer(struct.pack('=HBBI',6,0,0,0x7fff0000)); p=sock_fprog(1,ctypes.addressof(f)); C.prctl(38,1,0,0,0); os._exit(0 if C.prctl(22,2,ctypes.byref(p),0,0)==0 else ctypes.get_errno())
    e=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    if e: raise OSError(e,'')
    return 'classic filter set'
# --- perf, breakpoints, tracing
def perf(what='own'):
    t,c,flag,pid,cpu=1,1,(1<<0)|(1<<5)|(1<<6),0,-1 # software, task clock, switched off, without kernel and hypervisor
    if what=='own-kernel': flag=1
    if what=='cpu': pid,cpu,flag=-1,0,1
    if what=='hardware': t,c=0,0
    if what=='breakpoint': t,c=5,0
    if what=='tracepoint': t,c=2,1
    if what=='uprobe': t=int(open('/sys/bus/event_source/devices/uprobe/type').read())
    if what=='kprobe': t=int(open('/sys/bus/event_source/devices/kprobe/type').read())
    a=bytearray(112); struct.pack_into('=IIQQQQQ',a,0,t,112,c,0,0,0,flag)
    x=ctypes.create_string_buffer(8)
    if what=='breakpoint': struct.pack_into('=I',a,52,3); struct.pack_into('=QQ',a,56,ctypes.addressof(x),4)
    os.close(sysc(298,ctypes.create_string_buffer(bytes(a),112),pid,cpu,-1,0)); return 'counter opened'
def hwbp(): # what a debugger does for "watch": a hardware breakpoint in the own child
    pid=os.fork()
    if not pid: C.ptrace(0,0,0,0); os.kill(os.getpid(),19); os._exit(0)
    os.waitpid(pid,0); x=ctypes.create_string_buffer(8); C.ptrace.restype=ctypes.c_long
    def poke(off,v):
        if C.ptrace(6,pid,ctypes.c_void_p(off),ctypes.c_void_p(v))<0: raise OSError(ctypes.get_errno(),'')
    try: poke(848,ctypes.addressof(x)); poke(848+56,0xd0001); poke(848+56,0)
    finally: os.kill(pid,9); os.waitpid(pid,0)
    return 'breakpoint set and taken back'
# --- files, devices
def opened(p,mode='rw'):
    os.close(os.open(p,{'r':os.O_RDONLY,'rw':os.O_RDWR,'w':os.O_WRONLY}[mode]|os.O_NONBLOCK|os.O_CLOEXEC)); return 'open'
def ls(p): return '%d entries'%len(os.listdir(p))
def ioc(p,req,size):
    f=os.open(p,os.O_RDWR|os.O_NONBLOCK); b=bytearray(int(size)); r=fcntl.ioctl(f,int(req,0),b if int(size) else 0); os.close(f); t=bytes(b).split(b'\0')
    return 'answer %s %s'%(r,' '.join(x.decode('ascii','replace') for x in t if len(x)>2 and x.isascii())[:60])
def kvm(): return 'version %d'%fcntl.ioctl(os.open('/dev/kvm',os.O_RDWR),0xAE00,0)
def drm(p):
    b=ctypes.create_string_buffer(64); v=bytearray(struct.pack('=iiixxxxQQQQQQ',0,0,0,63,ctypes.addressof(b),0,0,0,0)); f=os.open(p,os.O_RDWR); fcntl.ioctl(f,0xC0406400,v); os.close(f); return 'driver '+b.value.decode()
def sndseq():
    f=os.open('/dev/snd/seq',os.O_RDWR); b=bytearray(4); fcntl.ioctl(f,0x80045301,b); os.close(f); return 'client %d'%struct.unpack('=i',b)
def ldisc(n):
    m,s=os.openpty(); fcntl.ioctl(s,0x5423,struct.pack('=i',int(n))); fcntl.ioctl(s,0x5423,struct.pack('=i',0)); return 'line type set'
def mount(t,src='none',d='/mnt',opt=''):
    if C.mount(src.encode(),d.encode(),t.encode(),0,opt.encode() or None)<0: raise OSError(ctypes.get_errno(),'')
    C.umount2(d.encode(),2); return 'mounted'
def fuse(): # in a space of its own: a disk of FUSE, whose program this is
    f=os.open('/dev/fuse',os.O_RDWR); return mount('fuse','apfuse','/mnt','fd=%d,rootmode=40000,user_id=0,group_id=0'%f)
def fusermount(d): # with the tool of the package fuse3, which has the rights of root. It hands the device back over a socket
    import subprocess
    a,b=socket.socketpair(); os.makedirs(d,exist_ok=True)
    r=subprocess.run(['fusermount3','--',d],env={**os.environ,'_FUSE_COMMFD':str(b.fileno())},pass_fds=[b.fileno()],capture_output=True,text=True,timeout=30)
    if r.returncode: raise No((r.stderr or 'refused').strip()[:80])
    got=socket.recv_fds(a,1,1)[1]; here=any(l.split()[1]==d for l in open('/proc/mounts'))
    subprocess.run(['fusermount3','-u','-z','--',d],capture_output=True,timeout=30)
    if not (got and here): raise No('not mounted')
    return 'mounted'
def ipv6(): # one packet to itself over IPv6, after the own card was switched on where that is allowed
    s=socket.socket(10,2)
    try: fcntl.ioctl(s,0x8914,struct.pack('16sH22x',b'lo',0x49)); time.sleep(1)
    except OSError: pass
    s.bind(('::1',0)); s.sendto(b'x',s.getsockname()); return 'packet sent'
def fsopen(t): os.close(sysc(430,t.encode(),0)); return 'type opened'
def write(p,v):
    f=os.open(p,os.O_WRONLY); os.write(f,v.encode()); os.close(f); return 'written'
def read(p): return open(p,errors='replace').read(80).strip().replace('\n',' ')
def run(*a):
    import subprocess
    r=subprocess.run(a,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=60); t=(r.stdout+r.stderr).strip().replace('\n',' ')[:160]
    if r.returncode: raise No('ends with %d: %s'%(r.returncode,t))
    return t or 'done'
# --- scheduler, memory
def iouring():
    p=ctypes.create_string_buffer(120); os.close(sysc(425,4,p)); return 'ring made'
def coresched():
    v=ctypes.c_ulong(0)
    if C.prctl(62,0,0,0,ctypes.byref(v))<0: raise OSError(ctypes.get_errno(),'') # PR_SCHED_CORE_GET
    return 'cookie %d'%v.value
def corecreate():
    pid=os.fork()
    if not pid: os._exit(0 if C.prctl(62,1,0,0,0)==0 else ctypes.get_errno()) # PR_SCHED_CORE_CREATE for itself
    e=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    if e: raise OSError(e,'')
    return 'own group made'
def policy(n):
    p=struct.pack('=i',0); b=ctypes.create_string_buffer(p,4)
    if C.sched_setscheduler(0,int(n),b)<0: raise OSError(ctypes.get_errno(),'')
    C.sched_setscheduler(0,0,b); return 'policy set'
def huge():
    m=mmap.mmap(-1,2<<20,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|0x40000); m[0]=1; m.close(); return 'huge page used'
def fork_huge():
    m=mmap.mmap(-1,2<<20,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|0x40000); m[0]=1; pid=os.fork()
    if not pid: os._exit(0)
    os.waitpid(pid,0); m.close(); return 'huge page used and copied at fork'
def cachestat(p):
    f=os.open(p,os.O_RDWR); r=ctypes.create_string_buffer(struct.pack('=QQ',0,0),16); o=ctypes.create_string_buffer(40); sysc(451,f,r,o,0); return 'cached %d'%struct.unpack_from('=Q',o)[0]
def bt(what):
    if what=='hci':
        s=socket.socket(31,3,1); b=bytearray(4+16*8); struct.pack_into('=H',b,0,16); fcntl.ioctl(s,0x800448d2,b); return 'adapters %d'%struct.unpack_from('=H',b)[0]
    p,t={'l2cap':(0,5),'sco':(2,5),'rfcomm':(3,1),'iso':(8,5)}[what]; s=C.socket(31,t|0x800,p)
    if s<0: raise OSError(ctypes.get_errno(),'')
    a={'l2cap':struct.pack('=HH6sHBx',31,0x1001,b'\1\2\3\4\5\6',0,0),'sco':struct.pack('=H6s',31,b'\1\2\3\4\5\6'),'rfcomm':struct.pack('=H6sBx',31,b'\1\2\3\4\5\6',1),'iso':struct.pack('=H6sB',31,b'\1\2\3\4\5\6',1)}[what]
    try:
        if C.connect(s,a,len(a))<0 and ctypes.get_errno() not in(115,): raise OSError(ctypes.get_errno(),'')
    finally: os.close(s)
    return 'on its way'
def module(m): 
    if has(m): return 'loaded'
    raise No('not loaded')
def there(p):
    import glob; g=glob.glob(p)
    if g: return ' '.join(g[:4])+(' and %d more'%(len(g)-4) if len(g)>4 else '')
    raise No('not there')
Q=dict(fuse=fuse,fusermount=fusermount,ipv6=ipv6,iouring=iouring,sock=sock,genl=genl,genlcmd=genlcmd,rdmaclient=rdmaclient,rdmanew=rdmanew,sockdiag=sockdiag,subsys=subsys,newlink=newlink,alg=alg,ulp=ulp,cc=cc,ifname=ifname,bpfprog=bpfprog,bpfmap=bpfmap,bpfids=bpfids,bpftoken=bpftoken,cbpf=cbpf,seccomp=seccomp,perf=perf,hwbp=hwbp,open=opened,ls=ls,ioc=ioc,kvm=kvm,drm=drm,sndseq=sndseq,ldisc=ldisc,mount=mount,fsopen=fsopen,write=write,read=read,run=run,coresched=coresched,corecreate=corecreate,policy=policy,huge=huge,fork_huge=fork_huge,cachestat=cachestat,bt=bt,module=module,there=there)
def ask(q,*a):
    try: return True,str(Q[q](*a))
    except OSError as e: return False,name(e.errno) if e.errno else type(e).__name__
    except No as e: return False,str(e)
    except Exception as e: return False,type(e).__name__+' '+str(e)[:80]
def enter():
    u,g=os.getuid(),os.getgid()
    if C.unshare(0x10000000|0x40000000|0x20000)<0: raise OSError(ctypes.get_errno(),'')
    for p,v in(('setgroups','deny'),('uid_map','0 %d 1'%u),('gid_map','0 %d 1'%g)):
        with open('/proc/self/'+p,'w') as f: f.write(v)
    C.mount(None,b'/',None,0x4000|(1<<18),None)
def main(v):
    ns=v[:1]==['--ns']; v=v[ns:]
    if ns:
        try: enter()
        except OSError as e: print('own namespace|no|'+name(e.errno)); return
    q=[]
    for w in v+['+']:
        if w!='+': q.append(w); continue
        if q: ok,d=ask(*q); print('%s|%s|%s'%((('--ns ' if ns else '')+' '.join(q)),'in' if ok else 'no',d),flush=True)
        q=[]
if __name__=='__main__': main(sys.argv[1:])
