import re,sys
# usage: ctx.py file before after pattern [pattern...]
f=sys.argv[1]; b=int(sys.argv[2]); a=int(sys.argv[3])
t=open(f,errors='replace').read()
flat=re.sub(r'\s+',' ',t)
for p in sys.argv[4:]:
    ms=list(re.finditer(p,flat,flags=re.I))
    print(f'### /{p}/ hits={len(ms)}')
    last=-10**9
    for m in ms:
        if m.start()-last < a: continue
        last=m.start()
        print('  >>',flat[max(0,m.start()-b):m.end()+a],'\n')
