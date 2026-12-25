import gzip,json,glob,sys
S=sys.argv[1]
def rd(meta):
  un=set();fx=set();sb=set();ud=set();allp=set()
  for f in glob.glob(S+'/rows/*.gz'):
    if 'sid' in f or 'edge' in f: continue
    with gzip.open(f,'rt') as h:
        next(h)
        for l in h:
            d=json.loads(l)
            for v in d.get('fixed',{}).values(): fx.update(v)
            for v in d.get('fixed_subscription',{}).values(): sb.update(v)
            un.update(d.get('unfixed',[])); ud.update(d.get('undetermined',[]))
            for r in d.get('ranges',[]): fx.update(r['ids'])
  return fx,sb,un,ud
fx,sb,un,ud=rd(0)
print('fixed',len(fx),'sub',len(sb),'unfixed',len(un),'undet',len(ud),'fix|sub',len(fx|sb),'affected',len(fx|sb|un))
m=0
for f in glob.glob(S+'/meta/*.gz'):
    with gzip.open(f,'rt') as h: m+=sum(1 for _ in h)-1
print('meta',m)
json.dump({'fixed':sorted(fx|sb),'all':sorted(fx|sb|un)},open(sys.argv[2],'w'))
