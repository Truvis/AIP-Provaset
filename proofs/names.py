#!/usr/bin/env python3
"""names.py <request_module.txt> <folder of modules.*> <module> ...
For each module: every name by which kernel code could ask for it. request_module.txt holds each place in the kernel
source that asks for a module by name (made by grepsrc.py). A module without a line here can only come in by a device
or by root (modprobe)."""
import re,sys
sys.path.insert(0,sys.path[0]); import loadable
FREE={'net/core/dev_ioctl.c':'asks CAP_SYS_MODULE','drivers/mtd/chips/chipreg.c':'flash memory drivers','drivers/mtd/mtdpart.c':'flash memory drivers','lib/test_kmod.c':'test module, root','net/netfilter/nft_compat.c':'xt_ names','net/netfilter/nf_tables_api.c':'fixed names of netfilter','net/netfilter/nf_conntrack_helper.c':'nf_nat_ names'}
# forms that begin with a constant from another line of the source
FIX={'%s-%u':['nfs-layouttype4-%u'],'%st_%s':[x+'t_%s' for x in('x','ip','ip6','arp','eb')],'%stable_%s':[x+'table_%s' for x in('ip','ip6','arp','eb')],'%sid-%d':['dsa_tag:id-%d'],'%s%s':['mdio:%s','i2c:%s','dsa_tag:%s','net-act-%s','net-cls-%s','net-sch-%s']}
def forms(p):
    F=[]
    for l in open(p):
        m=re.match(r'([^:]+):(\d+): (.*)',l)
        if not m or re.match(r'(Documentation|tools|arch/(?!x86))',m[1]) or l.split(': ',1)[1].lstrip().startswith(('*','/*','//')): continue
        for s in re.findall(r'"([^"]+)"',m[3]):
            if s=='%s' : continue
            for s in FIX.get(s,[s]):
                r=re.sub(r'%-?[0-9.*]*l*[a-zA-Z]','\0',s)
                if r.strip('\0')=='' or '\\n' in s or ' ' in s: continue
                F.append((re.compile('.+'.join(re.escape(x) for x in r.replace('-','_').split('\0'))+'$'),s,m[1]))
    return F
def main(rq,d,mods):
    F=forms(rq); dep,names,pull,_,_=loadable.read(d); out={}
    users={}
    for m,dd in dep.items():
        for x in dd|{m}: users.setdefault(x,set()).add(m)
    for t in mods:
        t=t.replace('-','_'); hit=[]
        for m in sorted(users.get(t,{t})):
            for n in {m}|{a.replace('-','_') for a in names.get(m,())}:
                for r,s,f in F:
                    if r.match(n): hit.append((m,s,f))
        out[t]=hit
    return out
if __name__=='__main__':
    for t,h in main(sys.argv[1],sys.argv[2],sys.argv[3:]).items(): print(t,'|',sorted(set(h))[:6] or 'no name: only a device or root')
