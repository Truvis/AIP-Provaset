# every place in the source of 6.12.122 that asks for a module by name, and the full text of the files named after "--"
import tarfile,re,sys,os
t=tarfile.open(sys.argv[1],'r|xz'); out=open(sys.argv[2],'w'); want=set(sys.argv[4:]) ; d=sys.argv[3]
pat=re.compile(r'(request_module(_nowait)?|try_then_request_module|__request_module)\s*\(')
for m in t:
    if not m.isfile() or not m.name.endswith(('.c','.h','Kconfig','Makefile')): continue
    n=m.name.split('/',1)[1]
    b=t.extractfile(m).read()
    if n in want:
        p=os.path.join(d,n); os.makedirs(os.path.dirname(p),exist_ok=True); open(p,'wb').write(b)
    if b'request_module' in b and n.endswith(('.c','.h')):
        L=b.decode('latin1').split('\n')
        for i,l in enumerate(L):
            if pat.search(l): out.write(f"{n}:{i+1}: {' '.join(x.strip() for x in L[i:i+2])}\n")
