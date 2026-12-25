import sys,pickle
sys.path.insert(0,'/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/src')
sys.setrecursionlimit(20000)
from collections import Counter
w=pickle.load(open('/tmp/claude-0/s/972188543131/scratchpad/ui-frame/w.pkl','rb'))[2]
kv={x['machine']['name'] for x in w.kev}; g=[g for g in w.feed if g['pkg']=='git'][0]; gm={m['name'] for m in g['machines']}
print(len(kv|gm),len(kv&gm),sorted(gm)[:14])
print('4911',Counter((x['verdict'],x['machine']['os']) for x in w.fs if x['id']=='CVE-2023-4911'),[x['machine']['name'] for x in w.fs if x['id']=='CVE-2023-4911'])
print('late',sorted([(x['due'].isoformat(),x['id'],x['machine']['name'][:20],x['machine']['owner']) for x in w.late]))
print(Counter(x['due'].isoformat() for x in w.exp))
print('no',Counter((m['fail']['cause'],m['owner']) for m in w.no), 'red',[(m['name'],m['reduced']) for m in w.reduced][:4])
pay=[m for m in w.ms if m['owner']=='Payments']; print([m['name'] for m in pay][:36])
for f in w.fix:
    n=[m for m in f['machines'].values() if m['owner']=='Payments']
    if n: print(f['os'],f['pkg'],f['ver'],len(n),[m['name'][:28] for m in n][:5],f['due'],[c for c in list(f['cves'])[:3]], sorted({g['installed'] for g in f['feed']}|{x['installed_version'] for x in f['xs']})[:2])
L=[m for m in w.ms if m['name'].startswith('payments-ledger')][0]; print([ (x['id'],x['verdict'],x['pkgsrc'],x['installed_version'],x['fixed_version'],x['missing_facts'],x['basis']) for x in L['fx']],L['feedn'])
P=[m for m in w.ms if m['name']=='print-gw-01'][0]; print([ (x['id'],x['verdict'],x['pkgsrc'],x['installed_version'],x['fixed_version'],x['missing_facts'],x['basis']) for x in P['fx']],P['feedn'],P['reduced'])
print(Counter((x['first'].isoformat()) for x in w.open).most_common(30))
