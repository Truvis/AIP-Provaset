import sys,pickle
sys.path.insert(0,'/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/src')
sys.setrecursionlimit(20000)
from collections import Counter
ws=pickle.load(open('/tmp/claude-0/s/972188543131/scratchpad/ui-frame/w.pkl','rb'))
for w in ws: print(repr(w.suf),len(w.ms),len(w.fs),'exp',len(w.exp),'on',len(w.expm()),'kev',len(w.kev),'feed',w.nfeed,'kevfeed',w.kevfeed,'fix',len(w.fix),'no',len(w.no),'tot',w.total,'late',len(w.late),'acc',len(w.accepted))
w=ws[2]
print(Counter(x['id'] for x in w.exp)); print(Counter(x['verdict'] for x in w.open))
print(w.fs[0]); print({k:v for k,v in w.ms[0].items() if k!='fx'})
for x in w.kev: print(x['id'],x['machine']['name'],x['machine']['owner'],x['due'],x['days'])
for f in w.fix[:22]: print(f["os"], f["pkg"], f["ver"], "ex", len(f["ex"]), "byv", f["nv"], "m", len(f["machines"]), "cves", len(f["cves"]), "kev", f["kev"], f["due"],dict(f['owners']))
print(Counter(m['owner'] for m in w.ms), Counter(m['tag'] for m in w.ms))
for g in w.feed: print(g['os'],g['pkg'],g['installed'],len(g['cves']),len(g['machines']),[ (c['id'],c['cvss'],c['kev'],c['title'][:60]) for c in g['cves'][:2]])
