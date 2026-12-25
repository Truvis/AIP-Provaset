import json,sys,re,collections
d=json.load(open(sys.argv[1]))
t=d['tags']
print('name',d.get('name'),'tags',len(t),'unique',len(set(t)))
exact=[x for x in t if re.fullmatch(r'10\.0\.\d+\.\d+',x)]
exact_any=[x for x in t if re.match(r'10\.0\.\d+\.\d+',x)]
kb=[x for x in t if re.search(r'-KB\d+',x)]
kb_ci=[x for x in t if re.search(r'kb\d+',x,re.I)]
print('exact 10.0.b.u',len(exact),'startswith 10.0.b.u',len(exact_any),'-KB',len(kb),'kb ci',len(kb_ci))
by=collections.defaultdict(set)
for x in exact_any:
    m=re.match(r'10\.0\.(\d+)\.(\d+)',x); by[m.group(1)].add(m.group(2))
for b in sorted(by,key=int): print(' build',b,'distinct UBR',len(by[b]))
by2=collections.defaultdict(set)
for x in exact:
    m=re.match(r'10\.0\.(\d+)\.(\d+)',x); by2[m.group(1)].add(m.group(2))
print('exact-only distinct:',{b:len(v) for b,v in by2.items()})
for s in ('10.0.20348.2655','ltsc2022-KB5041160','ltsc2025-KB5143580-arm64'):
    print(s, s in t)
print([x for x in t if '2655' in x][:10])
print('sample exact_any not exact',[x for x in exact_any if x not in exact][:8])
