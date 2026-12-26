#!/usr/bin/env python3
"""loadable.py <folder with modules.alias, modules.dep, modules.builtin, modprobe.conf>
Upper bound of what can be loaded WITHOUT a device: every module that has a name which is not the name of a device
(pci:, usb:, acpi: and so on), and everything that such a module pulls in. A module that is not in this list has no
name by which a program could make the kernel ask for it. Who may ask is measured in the machine (autoload.py)."""
import re,json,sys,collections,os
BUS={'pci','usb','acpi','of','i2c','platform','spi','dmi','cpu','virtio','hid','sdio','serio','input','pnp','pcmcia','vmbus','xen','xen-backend','ssb','bcma','mdio','hdaudio','ac97','scsi','wmi','typec','rapidio','parport','ipack','mei','auxiliary','mhi','mhi_ep','mcb','slim','sdw','tbsvc','dfl','ishtp','surface','thermal','isapnp','eisa','zorro','gameport','ulpi','rpmsg','fsl-mc','spmi','apr','cdx','mips-cdmm','counter','tee','amba','css','ap','ccw','vio','firewire','ieee1394','iucv','memstick','rio','hv','mmc','nubus','visorbus','coreboot','siox','greybus','moxtet','i3c','peci','w1','w1-family','rc','ntb_hw','vfio_pci','rbtree'}
def read(d):
    n=lambda s:re.sub(r'\.ko.*$','',s.split('/')[-1]).replace('-','_')
    dep={}
    for l in open(os.path.join(d,'modules.dep')):
        a,b=l.split(':',1); dep[n(a)]={n(x) for x in b.split()}
    names=collections.defaultdict(set); dead=set(); off={}
    if os.path.exists(os.path.join(d,'modprobe.conf')):
        for l in open(os.path.join(d,'modprobe.conf'),errors='replace'):
            p=l.split()
            if len(p)>1 and p[0]=='blacklist': dead.add(p[1].replace('-','_'))
            if len(p)>2 and p[0]=='install' and p[2] in('/bin/true','/bin/false','/usr/bin/true','/usr/bin/false'): dead.add(p[1].replace('-','_'))
            if len(p)>2 and p[0]=='alias' and p[2]=='off': off[p[1].replace('-','_')]=1
    kinds=collections.Counter()
    for l in open(os.path.join(d,'modules.alias')):
        p=l.split()
        if len(p)!=3 or p[0]!='alias': continue
        a,m=p[1],n(p[2]); k=re.split(r'[:*]',a)[0]
        if ':' in a and k.lower() in BUS: continue
        if a.replace('-','_') in off or m in dead: continue
        names[m].add(a); kinds[re.split(r'[:\-_*0-9]',a)[0]]+=1
    pull=collections.defaultdict(dict)
    for m,s in names.items():
        for x in {m}|dep.get(m,set()):
            pull[x][m]=sorted(s)[:4]
    return dep,names,pull,kinds,dead
if __name__=='__main__':
    dep,names,pull,kinds,dead=read(sys.argv[1])
    print(len(dep),'modules,',len(names),'with a name that is no device,',len(pull),'with what they pull in'); print(kinds.most_common(60))
    if len(sys.argv)>2:
        S=json.load(open(sys.argv[2])); P=json.load(open(sys.argv[3]))['flaws']
        for f in P:
            if f['package']!='linux' or f['answer']!='not here': continue
            for m in S[f['cve']]['modules']:
                m=m.replace('-','_')
                if m in pull: print(f['door'],f['cve'],m,'<-',dict(list(pull[m].items())[:3]))
