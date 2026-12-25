import sys,pickle
sys.path.insert(0,'/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/src')
sys.setrecursionlimit(20000)
from collections import Counter
ws=pickle.load(open('/tmp/claude-0/s/972188543131/scratchpad/ui-frame/w.pkl','rb'))
w=ws[2]
print(Counter(x['verdict'] for x in w.open))
print({k:(v if len(str(v))<200 else '...') for k,v in w.fs[0].items() if k not in('machine','det')}); print({k:v for k,v in w.ms[0].items() if k not in('fx','facts','findings')})
print('KEV');
for x in w.kev: print(x['id'],x['machine']['name'][:30],x['machine']['owner'],x['machine']['os'],x['due'],x['days'],x['machine']['fail'] and x['machine']['fail']['cause'])
print('FIX')
for f in w.fix: print(f["os"],'|', f["pkg"], f["ver"], "ex", len(f["ex"]), "byv", f["nv"], "m", len(f["machines"]), "cves", len(f["cves"]), "kev", f["kev"], f["due"],dict(f['owners']))
print(Counter(m['owner'] for m in w.ms), Counter(m['os'] for m in w.ms))
print('KEVFEED')
for g in w.feed:
    k=[c for c in g['cves'] if c['kev']]
    if k: print(g['os'],g['pkg'],g['installed'],len(g['machines']),g['due'],[(c['id'],c['cvss'],c['title'][:90],c['fixed']) for c in k])
print(w.hist)
