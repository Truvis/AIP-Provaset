# root attaches a program of BPF to the group of every process: it refuses each packet that leaves. Then it takes it away.
import ctypes,os,struct,sys
L=ctypes.CDLL(None,use_errno=True)
def bpf(cmd,b):
    b=ctypes.create_string_buffer(b.ljust(144,b'\0'),144); r=L.syscall(321,cmd,b,144)
    if r<0: raise OSError(ctypes.get_errno(),'bpf %d'%cmd)
    return r
cg=os.open('/sys/fs/cgroup',os.O_RDONLY|os.O_DIRECTORY)
if sys.argv[1]=='on':
    ins=ctypes.create_string_buffer(struct.pack('=BBhi',0xb7,0,0,0)+struct.pack('=BBhi',0x95,0,0,0)); lic=ctypes.create_string_buffer(b'GPL')
    fd=bpf(5,struct.pack('=IIQQIIQII16sII',8,2,ctypes.addressof(ins),ctypes.addressof(lic),0,0,0,0,0,b'ap_watch',0,1))
    bpf(8,struct.pack('=IIII',cg,fd,1,2)); print('attached, and no process holds it')
else:
    last=0; n=0
    while True:
        try: b=ctypes.create_string_buffer(struct.pack('=III',last,0,0).ljust(144,b'\0'),144); r=L.syscall(321,11,b,144)
        except OSError: break
        if r<0: break
        last=struct.unpack('=III',b.raw[:12])[1]; fd=bpf(13,struct.pack('=II',last,0))
        try: bpf(9,struct.pack('=IIII',cg,fd,1,0)); n+=1
        except OSError: pass
        os.close(fd)
    print('taken away',n)
