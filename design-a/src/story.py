"""Checks the story: nothing happens to a machine before it was added, nobody does something without a login on that day, and all pages tell the same numbers."""
import data as D,re,os
bad=0
def no(*a):
    global bad; bad+=1; print('BAD',*a)
log=lambda p,d:d<=D.LAST[p] and (d.weekday()<5 or d==D.LAST[p] or p=='JH')
for t in D.ALL:
    for m in t['on']:
        if t['ft']<D.FIRSTSCAN[m]: no(t['key'],'found before the first scan of',m,t['ft'])
    if t['taken']:
        p,x=t['taken']
        if x<t['ft']: no(t['key'],'taken before found')
        if not log(p,x.date()): no(t['key'],p,'was not there on',x)
    if t['closed'] and t['closed']<=t['fd']: no(t['key'],'fixed before found')
    if t['todo'] and t['dd'] and t['late']==0 and t['dd']<D.TODAY: no(t['key'],'late and not said')
    c=t['cves']; on=[r[2] for r in c if r[4] in(0,3)]
    if c and on and t['sev']!=min(on): no(t['key'],'severity')
for m,a in D.ADDED.items():
    if not log(D.ADDBY.get(m,'JH'),a.date()): no(m,'added without a login')
    if D.FIRSTSCAN[m]<a: no(m,'scanned before it was added')
H={f:open('../site/'+f).read() for f in os.listdir('../site') if f.endswith('.html')}
new=len(D.newon(D.TODAY)); fx=len(D.fixon(D.TODAY))
if f'<b>{new}</b> new, <b>{fx}</b> fixed' not in H['index.html']: no('dashboard: new and fixed')
if D.TREND[0][-1]-0!=D.TOTAL[0] or sum(x[-1] for x in D.TREND)!=len(D.TODO): no('trend')
for w in ('Only installed','Every night"','Repair','Person<','Search by itself','As the computer','took it</b>'):
    for f,h in H.items():
        if w in h.replace('Runs now or was used','').replace('<th>Person<','').replace('<legend>Person<',''): no('old word',w,f)
print('story: problems',bad)
